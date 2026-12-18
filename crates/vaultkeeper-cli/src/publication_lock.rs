//! Nonempty-directory publication lock shared with the TypeScript and WASM hosts.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use vaultkeeper_core::backend::FileStoreGuard;
use vaultkeeper_core::errors::VaultError;

use crate::host::io_error_code;

const LOCK: &str = ".vkl";

/// Wall-clock budget for acquiring the lock. Matches the revocation-state
/// lock's `LOCK_WAIT_BUDGET_MS` in `vaultkeeper-custody/src/marker_lock.rs`.
const LOCK_WAIT_BUDGET: Duration = Duration::from_millis(10_000);
/// Ceiling of the pause after the first contended attempt.
const RETRY_PAUSE_MS: u64 = 2;
/// Upper bound on a single pause between attempts.
const RETRY_PAUSE_MAX_MS: u64 = 16;
/// Longest marker a reader accepts; a real marker is far shorter.
const MARKER_READ_LIMIT: u64 = 256;

/// Equal jitter under an exponential ceiling, as in the revocation-state
/// lock: the ceiling doubles from [`RETRY_PAUSE_MS`] up to
/// [`RETRY_PAUSE_MAX_MS`] and the pause is drawn from `[ceiling / 2, ceiling]`.
fn retry_pause_ms(attempt: u32, random: u64) -> u64 {
    let ceiling = (RETRY_PAUSE_MS << attempt.min(16)).min(RETRY_PAUSE_MAX_MS);
    let floor = ceiling / 2;
    floor + random % (ceiling - floor + 1)
}

/// Random bits for jitter. A failed OS source must not fail acquisition, nor
/// fall back to a constant that would put every waiter back in lockstep.
fn jitter_random() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        return u64::from_le_bytes(bytes);
    }
    use std::hash::{BuildHasher, Hash, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    Instant::now().hash(&mut hasher);
    std::thread::current().id().hash(&mut hasher);
    hasher.finish()
}

/// Owns a complete marker that makes the lock directory nonreplaceable.
pub(crate) struct PublicationLock {
    dir: LockDirectory,
    name: String,
    owner: String,
}

impl PublicationLock {
    /// Coordinate publication through stage cleanup. Checked readers that
    /// observe a staging link wait for the owner before retrying.
    pub(crate) fn acquire(
        path: &Path,
        map_io: impl Fn(io::Error) -> VaultError,
    ) -> Result<Self, VaultError> {
        Self::acquire_within(path, LOCK_WAIT_BUDGET, map_io)
    }

    fn acquire_within(
        path: &Path,
        budget: Duration,
        map_io: impl Fn(io::Error) -> VaultError,
    ) -> Result<Self, VaultError> {
        Self::acquire_named(path, LOCK, Some(budget), map_io)
    }

    /// Protect a whole file-store transaction, which may also take the
    /// publication lock when creating a store key or recovery copy.
    pub(crate) fn acquire_file_store(
        path: &Path,
        wait: bool,
        map_io: impl Fn(io::Error) -> VaultError,
    ) -> Result<Self, VaultError> {
        Self::acquire_named(
            path,
            ".vkg",
            Some(if wait {
                LOCK_WAIT_BUDGET
            } else {
                Duration::ZERO
            }),
            map_io,
        )
    }

    fn acquire_named(
        path: &Path,
        lock: &str,
        budget: Option<Duration>,
        map_io: impl Fn(io::Error) -> VaultError,
    ) -> Result<Self, VaultError> {
        let dir = LockDirectory::open(path).map_err(&map_io)?;
        let scope = local_owner_scope();
        let mut stage = loop {
            let mut nonce = [0u8; 12];
            getrandom::fill(&mut nonce)
                .map_err(|error| map_io(io::Error::other(error.to_string())))?;
            use base64ct::{Base64UrlUnpadded, Encoding};
            let owner = Base64UrlUnpadded::encode_string(&nonce);
            let name = format!(".vkt-{}", &owner[..6]);
            match dir.mkdir(&name) {
                Ok(()) => break Self { dir, name, owner },
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(map_io(error)),
            }
        };
        stage
            .dir
            .write_marker(
                &stage.name,
                &stage.owner,
                &format!(
                    "{}\n{scope}\n{}",
                    std::process::id(),
                    process_identity(std::process::id() as i32).unwrap_or_default()
                ),
            )
            .map_err(&map_io)?;
        let mut started = Instant::now();
        let mut holder = None;
        let mut attempt: u32 = 0;
        loop {
            match stage.dir.rename(&stage.name, lock) {
                Ok(()) => {
                    stage.name = lock.to_owned();
                    return Ok(stage);
                }
                Err(error) if dir_occupied(&error) => {
                    reclaim_named_lock(&stage.dir, lock, scope).map_err(&map_io)?;
                    // A new owner is progress through the queue, so each owner
                    // gets its own budget rather than charging earlier writers.
                    if lock == ".vkg" && budget != Some(Duration::ZERO) {
                        let current =
                            fs::read_dir(stage.dir.path.join(lock))
                                .ok()
                                .and_then(|entries| {
                                    let names: Vec<_> = entries
                                        .filter_map(Result::ok)
                                        .map(|entry| entry.file_name())
                                        .collect();
                                    (names.len() == 1).then(|| names[0].clone())
                                });
                        if let Some(current) = current
                            && holder.as_ref() != Some(&current)
                        {
                            holder = Some(current);
                            started = Instant::now();
                        }
                    }
                    let waited = started.elapsed();
                    // Try once again after checking whether the holder died.
                    if budget.is_some_and(|budget| waited >= budget)
                        && (budget != Some(Duration::ZERO) || attempt != 0)
                    {
                        return Err(stage.dir.timeout_error(lock, waited));
                    }
                    std::thread::sleep(Duration::from_millis(retry_pause_ms(
                        attempt,
                        jitter_random(),
                    )));
                    attempt = attempt.saturating_add(1);
                }
                Err(error) => return Err(map_io(error)),
            }
        }
    }
}

impl Drop for PublicationLock {
    fn drop(&mut self) {
        self.dir.remove_owned_lock(&self.name, &self.owner);
    }
}

#[async_trait::async_trait]
impl FileStoreGuard for PublicationLock {
    async fn release(self: Box<Self>) -> Result<(), VaultError> {
        let path = self.dir.path.join(&self.name);
        self.dir
            .remove(&format!("{}/{}", self.name, self.owner), false)
            .map_err(|error| VaultError::Filesystem {
                message: format!(
                    "Failed to release file store lock at {}: {error}",
                    path.display()
                ),
                path: path.display().to_string(),
                permission: "lock".into(),
                code: io_error_code(&error),
            })?;
        self.dir
            .remove(&self.name, true)
            .or_else(|error| {
                // A successor may have installed its nonempty lock already.
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty | ErrorKind::AlreadyExists
                ) {
                    Ok(())
                } else {
                    Err(error)
                }
            })
            .map_err(|error| VaultError::Filesystem {
                message: format!(
                    "Failed to release file store lock at {}: {error}",
                    path.display()
                ),
                path: path.display().to_string(),
                permission: "lock".into(),
                code: io_error_code(&error),
            })?;
        Ok(())
    }
}

/// A rename onto `.vkl` failed because something already occupies the name:
/// another owner's directory, or a non-directory entry (`NotADirectory`).
fn dir_occupied(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty | ErrorKind::NotADirectory
    ) || (cfg!(windows) && error.kind() == ErrorKind::PermissionDenied)
}

/// Parse a marker's PID, scope and incarnation lines.
fn parse_marker(details: &str) -> Option<(i32, &str, &str)> {
    let mut lines = details.lines();
    let pid = lines.next()?.parse::<i32>().ok().filter(|pid| *pid > 0)?;
    let scope = lines.next()?;
    Some((pid, scope, lines.next().unwrap_or_default()))
}

fn valid_owner_name(owner: &str) -> bool {
    owner.len() == 16
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

impl LockDirectory {
    /// Best-effort description of whoever holds `.vkl`, for the timeout message.
    fn describe_owner(&self, lock: &str) -> String {
        let lock_path = self.path.join(lock);
        match fs::symlink_metadata(&lock_path) {
            Ok(metadata) if !metadata.is_dir() => return "a non-directory entry".to_owned(),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return "an owner that has just released it".to_owned();
            }
            Err(_) => return "an owner that could not be inspected".to_owned(),
            Ok(_) => (),
        }
        let Ok(entries) = fs::read_dir(&lock_path) else {
            return "an owner that could not be inspected".to_owned();
        };
        let names: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        let [name] = names.as_slice() else {
            return format!("a lock directory with {} entries", names.len());
        };
        let Some(owner) = name.to_str().filter(|owner| valid_owner_name(owner)) else {
            return "an entry vaultkeeper did not create".to_owned();
        };
        match self.read_marker(lock, owner) {
            Ok(details) => match parse_marker(&details) {
                Some((pid, scope, _)) => format!("held by PID {pid} in scope \"{scope}\""),
                None => "an unreadable owner marker".to_owned(),
            },
            Err(_) => "an unreadable owner marker".to_owned(),
        }
    }

    /// The typed error for a `.vkl` that stayed occupied for the whole budget,
    /// modeled on the revocation-state lock's timeout message.
    fn timeout_error(&self, lock: &str, waited: Duration) -> VaultError {
        let lock_path = self.path.join(lock);
        VaultError::Filesystem {
            message: format!(
                "Timed out waiting for the publication lock at {} after {}ms ({}). \
                 Another vaultkeeper process may be holding it; if no vaultkeeper process is \
                 using {}, the lock was abandoned and can be deleted",
                lock_path.display(),
                waited.as_millis(),
                self.describe_owner(lock),
                self.path.display()
            ),
            path: lock_path.display().to_string(),
            permission: "lock".to_string(),
            code: Some("EEXIST".to_string()),
        }
    }
}

/// Reclaim only an empty directory or the exact marker of a verified-dead local process.
fn reclaim_named_lock(dir: &LockDirectory, lock: &str, scope: &str) -> io::Result<()> {
    let lock_path = dir.path.join(lock);
    match fs::symlink_metadata(&lock_path) {
        Ok(metadata) if !metadata.is_dir() => return Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(_) => (),
    }
    let mut entries = match fs::read_dir(lock_path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let Some(entry) = entries.next().transpose()? else {
        let _ = dir.remove(lock, true);
        return Ok(());
    };
    if entries.next().is_some() || scope.is_empty() {
        return Ok(());
    }
    let name = entry.file_name();
    let Some(owner) = name.to_str() else {
        return Ok(());
    };
    if !valid_owner_name(owner) {
        return Ok(());
    }
    // A marker that cannot be read (gone, a planted symlink, unreadable) never
    // proves its owner dead. A stuck lock surfaces as the typed timeout error.
    let Ok(details) = dir.read_marker(lock, owner) else {
        return Ok(());
    };
    if let Some((pid, owner_scope, owner_identity)) = parse_marker(&details)
        && owner_can_be_reclaimed(pid, owner_scope, owner_identity, scope)
    {
        dir.remove_owned_lock(lock, owner);
    }
    Ok(())
}

/// Owner scope must match across runtimes before consulting local PID liveness.
fn local_owner_scope() -> &'static str {
    static SCOPE: OnceLock<String> = OnceLock::new();
    SCOPE.get_or_init(identify_owner_scope)
}

#[cfg(target_os = "linux")]
fn identify_owner_scope() -> String {
    match (
        fs::read_to_string("/etc/machine-id")
            .or_else(|_| fs::read_to_string("/var/lib/dbus/machine-id")),
        fs::read_link("/proc/self/ns/pid"),
        fs::read_to_string("/proc/sys/kernel/random/boot_id"),
    ) {
        (Ok(machine), Ok(namespace), Ok(boot))
            if valid_linux_machine_id(machine.trim()) && !boot.trim().is_empty() =>
        {
            format!(
                "linux|{}|{}|{}",
                machine.trim().to_ascii_lowercase(),
                namespace.display(),
                boot.trim()
            )
        }
        (_, Ok(namespace), Ok(boot)) if !boot.trim().is_empty() => {
            format!("linux:{}:{}", namespace.display(), boot.trim())
        }
        _ => String::new(),
    }
}

#[cfg(target_os = "linux")]
fn valid_linux_machine_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "macos")]
fn identify_owner_scope() -> String {
    let output = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output();
    let machine = machine_scope(output, "\"IOPlatformUUID\" = ", "darwin");
    let boot = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    with_boot_session(machine, &boot)
}

/// A machine ID alone cannot tell cloned VMs apart, so a macOS scope also
/// names the boot session: `darwin:<IOPlatformUUID>:<kern.bootsessionuuid>`,
/// identical to the TypeScript runtimes. Without both parts no owner is ever
/// treated as local, and a marker in the earlier machine-only format never
/// compares equal, so it is never reclaimed automatically.
#[cfg(any(target_os = "macos", test))]
fn with_boot_session(machine: String, boot: &str) -> String {
    let boot = boot.trim().to_ascii_lowercase();
    let valid = boot.len() == 36
        && boot
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-');
    if machine.is_empty() || !valid {
        return String::new();
    }
    format!("{machine}:{boot}")
}

#[cfg(windows)]
fn identify_owner_scope() -> String {
    let Some(root) = std::env::var_os("SystemRoot") else {
        return String::new();
    };
    let output = std::process::Command::new(PathBuf::from(root).join("System32").join("reg.exe"))
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .output();
    machine_scope(output, "REG_SZ", "win32")
}

#[cfg(any(target_os = "macos", windows))]
fn machine_scope(output: io::Result<std::process::Output>, label: &str, platform: &str) -> String {
    let Ok(output) = output else {
        return String::new();
    };
    if !output.status.success() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(machine) = text.lines().find_map(|line| {
        line.split_once(label)
            .map(|(_, machine)| machine.trim().trim_matches('"'))
    }) else {
        return String::new();
    };
    if machine.len() != 36
        || !machine
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return String::new();
    }
    format!("{platform}:{}", machine.to_ascii_lowercase())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn identify_owner_scope() -> String {
    String::new()
}

/// Comparable Linux runtime identity: the PID namespace and boot. The machine
/// ID in a current-format scope is recorded for diagnostics only.
struct LinuxOwnerScope<'a> {
    namespace: &'a str,
    boot: &'a str,
}

/// Decode machine-aware scopes and markers written by the earlier boot-only format.
fn parse_linux_owner_scope(scope: &str) -> Option<LinuxOwnerScope<'_>> {
    if let Some(rest) = scope.strip_prefix("linux|") {
        let mut parts = rest.split('|');
        let _machine = parts.next()?;
        let parsed = LinuxOwnerScope {
            namespace: parts.next()?,
            boot: parts.next()?,
        };
        return parts.next().is_none().then_some(parsed);
    }
    let rest = scope.strip_prefix("linux:")?;
    let namespace_end = rest.find("]:")? + 1;
    Some(LinuxOwnerScope {
        namespace: &rest[..namespace_end],
        boot: &rest[namespace_end + 1..],
    })
}

/// Identify a process incarnation so a reused PID cannot impersonate the owner.
#[cfg(target_os = "linux")]
fn process_identity(pid: i32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_name = stat.get(stat.rfind(')')? + 1..)?;
    after_name.split_whitespace().nth(19).map(str::to_owned)
}

#[cfg(target_os = "macos")]
fn process_identity(pid: i32) -> Option<String> {
    let output = process_identity_command(pid).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|identity| !identity.is_empty())
}

/// Build the macOS start-time probe in a locale- and timezone-stable environment.
#[cfg(target_os = "macos")]
fn process_identity_command(pid: i32) -> std::process::Command {
    let mut command = std::process::Command::new("/bin/ps");
    command
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .env("TZ", "UTC")
        .env("LC_ALL", "C");
    command
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_identity(_pid: i32) -> Option<String> {
    None
}

/// An exited process stays visible to signal zero until its parent reaps it.
/// Its PID cannot be reused before then, so a defunct PID never names a live owner.
#[cfg(target_os = "linux")]
fn process_is_defunct(pid: i32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| {
            let after_name = stat.get(stat.rfind(')')? + 1..)?;
            after_name
                .split_whitespace()
                .next()
                .map(|state| state == "Z" || state == "X")
        })
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn process_is_defunct(pid: i32) -> bool {
    std::process::Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .trim()
                    .starts_with('Z')
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_is_defunct(_pid: i32) -> bool {
    false
}

/// Reclaim only a verified-dead incarnation in this PID namespace and boot.
/// A matching machine ID proves nothing (cloned VMs and baked container
/// images share one), so an owner from another boot or namespace is never
/// reclaimed automatically; the timeout error tells the user how to clear it.
fn owner_can_be_reclaimed(pid: i32, owner_scope: &str, owner_identity: &str, scope: &str) -> bool {
    let owner_linux = parse_linux_owner_scope(owner_scope);
    let local_linux = parse_linux_owner_scope(scope);
    let same_runtime = owner_scope == scope
        || owner_linux.as_ref().is_some_and(|owner| {
            local_linux
                .as_ref()
                .is_some_and(|local| owner.namespace == local.namespace && owner.boot == local.boot)
        });
    if same_runtime {
        if process_is_defunct(pid) {
            return true;
        }
        let current = process_identity(pid);
        return incarnation_can_be_reclaimed(
            owner_identity,
            current.as_deref(),
            owner_has_exited(pid),
        );
    }
    false
}

/// Decide liveness from an independently observed incarnation and PID state.
fn incarnation_can_be_reclaimed(
    owner_identity: &str,
    current_identity: Option<&str>,
    pid_has_exited: bool,
) -> bool {
    match current_identity {
        Some(current) if !owner_identity.is_empty() => current != owner_identity,
        Some(_) => false,
        None => pid_has_exited,
    }
}

#[cfg(unix)]
fn owner_has_exited(pid: i32) -> bool {
    // SAFETY: pid is positive. Signal zero checks existence without sending a signal.
    let failed = unsafe { libc::kill(pid, 0) != 0 };
    failed && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(windows)]
fn owner_has_exited(pid: i32) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "OpenProcess"]
        fn open_process(access: u32, inherit: i32, process_id: u32) -> *mut c_void;
        #[link_name = "WaitForSingleObject"]
        fn wait_for_single_object(handle: *mut c_void, milliseconds: u32) -> u32;
        #[link_name = "CloseHandle"]
        fn close_handle(handle: *mut c_void) -> i32;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    let Ok(pid) = u32::try_from(pid) else {
        return false;
    };
    // SAFETY: wait and close use only a handle returned by OpenProcess.
    unsafe {
        let handle = open_process(SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_PARAMETER);
        }
        let exited = wait_for_single_object(handle, 0) == 0;
        close_handle(handle);
        exited
    }
}

#[cfg(not(any(unix, windows)))]
fn owner_has_exited(_pid: i32) -> bool {
    false
}

/// Resolve lock operations relative to the vault, preserving the OS path budget.
struct LockDirectory {
    path: PathBuf,
    #[cfg(unix)]
    handle: fs::File,
}

impl LockDirectory {
    fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            #[cfg(unix)]
            handle: open_searchable_directory(path)?,
        })
    }

    fn write_marker(&self, stage: &str, owner: &str, scope: &str) -> io::Result<()> {
        let path = Path::new(stage).join(owner);
        let mut file = self.open_marker(&path, true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(scope.as_bytes())
    }

    fn read_marker(&self, stage: &str, owner: &str) -> io::Result<String> {
        let mut scope = String::new();
        self.open_marker(&Path::new(stage).join(owner), false)?
            .take(MARKER_READ_LIMIT)
            .read_to_string(&mut scope)?;
        Ok(scope)
    }

    fn remove_owned_lock(&self, lock: &str, owner: &str) {
        let _ = self.remove(&format!("{lock}/{owner}"), false);
        // A delayed cleaner cannot remove a successor's nonempty directory.
        let _ = self.remove(lock, true);
    }
}

/// Open a directory for relative mutation without requiring listing permission.
#[cfg(unix)]
pub(crate) fn open_searchable_directory(path: &Path) -> io::Result<fs::File> {
    use std::os::fd::FromRawFd;

    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(target_vendor = "apple")]
    let flags = libc::O_SEARCH | libc::O_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

    // SAFETY: `path` is NUL-terminated and the returned descriptor is checked
    // before ownership transfers to `File`.
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` returned a live descriptor uniquely owned here.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn io_error(error: io::Error) -> VaultError {
        VaultError::Other(error.to_string())
    }

    /// Acquire with a short budget so a stuck-lock test fails fast.
    fn acquire_briefly(path: &Path) -> Result<PublicationLock, VaultError> {
        PublicationLock::acquire_within(path, Duration::from_millis(50), io_error)
    }

    /// A release failure reports a symbolic code, never a platform number.
    #[tokio::test]
    async fn a_release_failure_reports_a_symbolic_code() {
        let dir = tempfile::tempdir().unwrap();
        let lock = PublicationLock::acquire_file_store(dir.path(), true, io_error).unwrap();
        fs::remove_file(dir.path().join(".vkg").join(&lock.owner)).unwrap();
        let error = Box::new(lock).release().await.unwrap_err();
        assert!(matches!(
            error,
            VaultError::Filesystem { code: Some(code), .. } if code == "ENOENT"
        ));
    }

    /// Progress by other writers renews the wait for a store transaction.
    #[test]
    fn store_wait_budget_tracks_each_holder() {
        let dir = tempfile::tempdir().unwrap();
        let first = PublicationLock::acquire_file_store(dir.path(), true, io_error).unwrap();
        let path = dir.path().to_owned();
        let waiter = std::thread::spawn(move || {
            PublicationLock::acquire_named(
                &path,
                ".vkg",
                Some(Duration::from_millis(150)),
                io_error,
            )
        });
        std::thread::sleep(Duration::from_millis(90));
        fs::write(dir.path().join(".vkg").join("successorMarkerX"), "unknown").unwrap();
        fs::remove_file(dir.path().join(".vkg").join(&first.owner)).unwrap();
        std::thread::sleep(Duration::from_millis(90));
        fs::remove_file(dir.path().join(".vkg").join("successorMarkerX")).unwrap();
        drop(first);
        assert!(waiter.join().unwrap().is_ok());
    }

    /// An unprovable owner is retained and reported with a safe recovery path.
    #[test]
    fn store_wait_reports_an_unprovable_owner() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(".vkg");
        fs::create_dir(&lock).unwrap();
        fs::write(lock.join("foreignOwnerMark"), "1\nforeign-scope").unwrap();
        let result = PublicationLock::acquire_named(
            dir.path(),
            ".vkg",
            Some(Duration::from_millis(50)),
            io_error,
        );
        match result {
            Err(VaultError::Filesystem { path, message, .. }) => {
                assert_eq!(path, lock.display().to_string());
                assert!(message.contains("can be deleted"));
                assert!(lock.exists());
            }
            _ => panic!("expected a store-lock timeout"),
        }
    }

    /// A failed owner removal must be reported to a completed transaction.
    #[tokio::test]
    async fn file_store_release_reports_owner_removal_failure() {
        let dir = tempfile::tempdir().unwrap();
        let guard = PublicationLock::acquire_file_store(dir.path(), true, io_error).unwrap();
        let marker = dir.path().join(".vkg").join(&guard.owner);
        fs::remove_file(&marker).unwrap();
        fs::create_dir(&marker).unwrap();
        assert!(Box::new(guard).release().await.is_err());
    }

    /// Assert the typed, actionable error for a `.vkl` that never clears.
    fn assert_stuck(result: Result<PublicationLock, VaultError>, dir: &Path, holder: &str) {
        match result {
            Err(VaultError::Filesystem {
                message,
                path,
                permission,
                code,
            }) => {
                assert_eq!(path, dir.join(LOCK).display().to_string());
                assert_eq!(permission, "lock");
                assert_eq!(code.as_deref(), Some("EEXIST"));
                assert!(message.contains(holder), "{message}");
                assert!(message.contains("can be deleted"), "{message}");
                assert!(message.contains(&dir.display().to_string()), "{message}");
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("a live owner's lock was reclaimed"),
        }
    }

    #[test]
    fn a_dead_local_owner_does_not_block_native_publication() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        let scope = local_owner_scope();
        assert!(!scope.is_empty());
        fs::create_dir(&lock).unwrap();
        fs::write(
            lock.join("priorOwnerMarker"),
            format!("2147483647\n{scope}"),
        )
        .unwrap();
        let acquired = PublicationLock::acquire(dir.path(), io_error).unwrap();
        assert!(lock.join(&acquired.owner).is_file());
        drop(acquired);
        assert!(!lock.exists());
    }

    #[test]
    fn cleanup_of_an_earlier_owner_cannot_remove_a_successor() {
        let dir = tempfile::tempdir().unwrap();
        let original = PublicationLock::acquire(dir.path(), io_error).unwrap();
        let old_owner = original.owner.clone();
        drop(original);
        let successor = PublicationLock::acquire(dir.path(), io_error).unwrap();
        successor.dir.remove_owned_lock(LOCK, &old_owner);
        reclaim_named_lock(&successor.dir, LOCK, local_owner_scope()).unwrap();
        assert!(dir.path().join(LOCK).join(&successor.owner).is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reused_local_pid_does_not_pin_native_publication() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        let scope = local_owner_scope();
        assert!(!scope.is_empty());
        fs::create_dir(&lock).unwrap();
        fs::write(
            lock.join("priorOwnerMarker"),
            format!("{}\n{scope}\nnot-the-current-process", std::process::id()),
        )
        .unwrap();
        let acquired = PublicationLock::acquire(dir.path(), io_error).unwrap();
        assert!(lock.join(&acquired.owner).is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreaped_local_owner_does_not_pin_native_publication() {
        use std::io::BufRead;
        // `sh` backgrounds a short-lived child, then becomes `sleep`, which never
        // reaps it. The child outlives the `exec`, so `sh` cannot reap it first.
        let mut parent = std::process::Command::new("sh")
            .args(["-c", "sleep 0.2 & echo $!; exec sleep 30"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        io::BufReader::new(parent.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let pid: i32 = line.trim().parse().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !process_is_defunct(pid) {
            assert!(
                std::time::Instant::now() < deadline,
                "child never became defunct"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let identity = process_identity(pid).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        fs::create_dir(&lock).unwrap();
        fs::write(
            lock.join("priorOwnerMarker"),
            format!("{pid}\n{}\n{identity}", local_owner_scope()),
        )
        .unwrap();
        let acquired = PublicationLock::acquire(dir.path(), io_error);
        parent.kill().unwrap();
        parent.wait().unwrap();
        assert!(lock.join(&acquired.unwrap().owner).is_file());
    }

    #[test]
    fn a_different_process_incarnation_is_reclaimable() {
        assert!(incarnation_can_be_reclaimed(
            "recorded-start",
            Some("reused-pid-start"),
            false
        ));
        assert!(!incarnation_can_be_reclaimed(
            "recorded-start",
            Some("recorded-start"),
            false
        ));
    }

    /// A matching machine ID is not proof that the owner's boot is over: cloned
    /// VMs and baked container images share one. A live owner recorded with
    /// another boot ID must keep its lock.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_live_owner_from_another_boot_id_is_not_reclaimed() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        let machine = fs::read_to_string("/etc/machine-id").unwrap();
        let namespace = fs::read_link("/proc/self/ns/pid").unwrap();
        let other_boot_scope = format!(
            "linux|{}|{}|another-boot",
            machine.trim(),
            namespace.display()
        );
        fs::create_dir(&lock).unwrap();
        let pid = std::process::id();
        fs::write(
            lock.join("priorOwnerMarker"),
            format!("{pid}\n{other_boot_scope}\nother-start"),
        )
        .unwrap();

        assert_stuck(
            acquire_briefly(dir.path()),
            dir.path(),
            &format!("held by PID {pid} in scope \"{other_boot_scope}\""),
        );
        assert!(lock.join("priorOwnerMarker").is_file());
    }

    #[test]
    fn a_live_local_owner_times_out_with_a_typed_actionable_error() {
        let dir = tempfile::tempdir().unwrap();
        let held = PublicationLock::acquire(dir.path(), io_error).unwrap();
        let started = Instant::now();
        assert_stuck(
            acquire_briefly(dir.path()),
            dir.path(),
            &format!("held by PID {}", std::process::id()),
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(dir.path().join(LOCK).join(&held.owner).is_file());
    }

    #[test]
    fn a_planted_lock_entry_times_out_with_a_typed_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(LOCK), b"planted").unwrap();
        assert_stuck(
            acquire_briefly(dir.path()),
            dir.path(),
            "a non-directory entry",
        );
        let planted = tempfile::tempdir().unwrap();
        fs::create_dir(planted.path().join(LOCK)).unwrap();
        fs::write(planted.path().join(LOCK).join("x"), b"").unwrap();
        assert_stuck(
            acquire_briefly(planted.path()),
            planted.path(),
            "an entry vaultkeeper did not create",
        );
    }

    #[test]
    fn a_symlinked_marker_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        fs::create_dir(&lock).unwrap();
        let target = dir.path().join("target");
        fs::write(&target, format!("2147483647\n{}", local_owner_scope())).unwrap();
        std::os::unix::fs::symlink(&target, lock.join("priorOwnerMarker")).unwrap();
        assert_stuck(
            acquire_briefly(dir.path()),
            dir.path(),
            "an unreadable owner marker",
        );
        assert!(lock.join("priorOwnerMarker").exists());
    }

    /// A planted FIFO in place of the owner marker would block a blocking
    /// open (and then a read) forever. It must be refused promptly instead.
    #[test]
    fn a_fifo_marker_does_not_block_acquisition() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        fs::create_dir(&lock).unwrap();
        let fifo =
            std::ffi::CString::new(lock.join("priorOwnerMarker").as_os_str().as_encoded_bytes())
                .unwrap();
        // SAFETY: the NUL-terminated pathname remains live for the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let started = Instant::now();
        assert_stuck(
            acquire_briefly(dir.path()),
            dir.path(),
            "an unreadable owner marker",
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A macOS scope names the boot session, so a clone of the same machine
    /// (or a marker in the earlier machine-only format) is never local.
    #[test]
    fn macos_scope_names_the_boot_session_and_rejects_legacy_markers() {
        let machine = "darwin:00000000-0000-0000-0000-0000000000aa".to_owned();
        let boot = "11111111-2222-3333-4444-555555555555";
        let scope = with_boot_session(machine.clone(), &format!("{}\n", boot.to_uppercase()));
        assert_eq!(scope, format!("{machine}:{boot}"));
        assert_eq!(with_boot_session(machine.clone(), "garbage"), "");
        assert_eq!(with_boot_session(String::new(), boot), "");
        // A PID beyond the allocation range is never live, yet a legacy or
        // other-boot owner still is not reclaimed.
        for owner in [
            machine.clone(),
            format!("{machine}:99999999-2222-3333-4444-555555555555"),
        ] {
            assert!(!owner_can_be_reclaimed(i32::MAX, &owner, "", &scope));
        }
    }

    #[test]
    fn retry_pause_uses_equal_jitter_under_an_exponential_ceiling() {
        assert_eq!(retry_pause_ms(0, 0), RETRY_PAUSE_MS / 2);
        assert_eq!(retry_pause_ms(0, 1), RETRY_PAUSE_MS);
        assert_eq!(retry_pause_ms(u32::MAX, 0), RETRY_PAUSE_MAX_MS / 2);
        assert_eq!(
            retry_pause_ms(u32::MAX, RETRY_PAUSE_MAX_MS / 2),
            RETRY_PAUSE_MAX_MS
        );
        for attempt in 0..32 {
            let ceiling = (RETRY_PAUSE_MS << attempt.min(16)).min(RETRY_PAUSE_MAX_MS);
            for random in [0, 1, 7, 12345, u64::MAX] {
                let pause = retry_pause_ms(attempt, random);
                assert!(pause >= ceiling / 2 && pause <= ceiling);
            }
        }
    }

    /// macOS renders `lstart` through locale and timezone settings. Every
    /// client must probe it in the same canonical environment before using a
    /// string difference as proof that a PID belongs to another incarnation.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_process_identity_uses_a_canonical_environment() {
        use std::ffi::OsStr;

        let command = process_identity_command(std::process::id() as i32);
        let environments = command.get_envs().collect::<Vec<_>>();
        assert!(
            environments
                .iter()
                .any(|(key, value)| *key == OsStr::new("TZ") && *value == Some(OsStr::new("UTC")))
        );
        assert!(environments
            .iter()
            .any(|(key, value)| *key == OsStr::new("LC_ALL") && *value == Some(OsStr::new("C"))));
    }
}

#[cfg(unix)]
impl LockDirectory {
    fn open_marker(&self, path: &Path, write: bool) -> io::Result<fs::File> {
        use std::os::fd::FromRawFd;
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        let flags = if write {
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL
        } else {
            // A planted FIFO must not block the open; the type check below
            // then refuses it before any read.
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK
        };
        // SAFETY: the parent descriptor and NUL-terminated pathname remain live.
        let fd =
            unsafe { libc::openat(self.fd(), path.as_ptr(), flags | libc::O_CLOEXEC, 0o600_i32) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a live, uniquely owned file descriptor.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        if !write && !file.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "lock marker is not a regular file",
            ));
        }
        Ok(file)
    }

    fn fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.handle.as_raw_fd()
    }

    fn mkdir(&self, name: &str) -> io::Result<()> {
        let path = std::ffi::CString::new(name)?;
        // SAFETY: the parent descriptor and NUL-terminated pathname remain live.
        if unsafe { libc::mkdirat(self.fd(), path.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Restore the requested permissions under a restrictive umask.
        if unsafe { libc::fchmodat(self.fd(), path.as_ptr(), 0o700, 0) } != 0 {
            let error = io::Error::last_os_error();
            let _ = self.remove(name, true);
            return Err(error);
        }
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let from = std::ffi::CString::new(from)?;
        let to = std::ffi::CString::new(to)?;
        // SAFETY: both descriptors and NUL-terminated pathnames remain live.
        let result = unsafe { libc::renameat(self.fd(), from.as_ptr(), self.fd(), to.as_ptr()) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn remove(&self, path: &str, directory: bool) -> io::Result<()> {
        let path = std::ffi::CString::new(path)?;
        let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: the parent descriptor and NUL-terminated pathname remain live.
        let result = unsafe { libc::unlinkat(self.fd(), path.as_ptr(), flags) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(unix))]
impl LockDirectory {
    fn open_marker(&self, path: &Path, write: bool) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .read(!write)
            .write(write)
            .create_new(write)
            .open(self.path.join(path))
    }
    fn mkdir(&self, name: &str) -> io::Result<()> {
        fs::create_dir(self.path.join(name))
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(self.path.join(from), self.path.join(to))
    }
    fn remove(&self, path: &str, directory: bool) -> io::Result<()> {
        if directory {
            fs::remove_dir(self.path.join(path))
        } else {
            fs::remove_file(self.path.join(path))
        }
    }
}
