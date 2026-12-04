//! Nonempty-directory publication lock shared with the TypeScript and WASM hosts.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const LOCK: &str = ".vkl";

/// Owns a complete marker that makes the lock directory nonreplaceable.
pub(crate) struct PublicationLock {
    dir: LockDirectory,
    name: String,
    owner: String,
}

impl PublicationLock {
    pub(crate) fn acquire(path: &Path) -> io::Result<Self> {
        let dir = LockDirectory::open(path)?;
        let scope = local_owner_scope();
        let mut stage = loop {
            let mut nonce = [0u8; 12];
            getrandom::fill(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
            use base64ct::{Base64UrlUnpadded, Encoding};
            let owner = Base64UrlUnpadded::encode_string(&nonce);
            let name = format!(".vkt-{}", &owner[..6]);
            match dir.mkdir(&name) {
                Ok(()) => break Self { dir, name, owner },
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        };
        stage.dir.write_marker(
            &stage.name,
            &stage.owner,
            &format!(
                "{}\n{scope}\n{}",
                std::process::id(),
                process_identity(std::process::id() as i32).unwrap_or_default()
            ),
        )?;
        for attempt in 0..=100 {
            match stage.dir.rename(&stage.name, LOCK) {
                Ok(()) => {
                    stage.name = LOCK.to_owned();
                    return Ok(stage);
                }
                Err(error) if dir_occupied(&error) && attempt < 100 => {
                    reclaim_lock(&stage.dir, scope)?;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the last acquisition attempt returns its result")
    }
}

impl Drop for PublicationLock {
    fn drop(&mut self) {
        self.dir.remove_owned_lock(&self.name, &self.owner);
    }
}

fn dir_occupied(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
    ) || (cfg!(windows) && error.kind() == ErrorKind::PermissionDenied)
}

/// Reclaim only an empty directory or the exact marker of a verified-dead local process.
fn reclaim_lock(dir: &LockDirectory, scope: &str) -> io::Result<()> {
    let lock_path = dir.path.join(LOCK);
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
        let _ = dir.remove(LOCK, true);
        return Ok(());
    };
    if entries.next().is_some() || scope.is_empty() {
        return Ok(());
    }
    let name = entry.file_name();
    let Some(owner) = name.to_str() else {
        return Ok(());
    };
    if owner.len() != 16
        || !owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Ok(());
    }
    let details = match dir.read_marker(LOCK, owner) {
        Ok(details) => details,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let mut lines = details.lines();
    if let (Some(pid), Some(owner_scope)) = (lines.next(), lines.next())
        && let Ok(pid) = pid.parse::<i32>()
        && pid > 0
        && owner_can_be_reclaimed(pid, owner_scope, lines.next().unwrap_or_default(), scope)
    {
        dir.remove_owned_lock(LOCK, owner);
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
    machine_scope(output, "\"IOPlatformUUID\" = ", "darwin")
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

/// Comparable Linux runtime identity; `None` machine denotes a legacy scope.
struct LinuxOwnerScope<'a> {
    machine: Option<&'a str>,
    namespace: &'a str,
    boot: &'a str,
}

/// Decode machine-aware scopes and markers written by the earlier boot-only format.
fn parse_linux_owner_scope(scope: &str) -> Option<LinuxOwnerScope<'_>> {
    if let Some(rest) = scope.strip_prefix("linux|") {
        let mut parts = rest.split('|');
        let parsed = LinuxOwnerScope {
            machine: Some(parts.next()?),
            namespace: parts.next()?,
            boot: parts.next()?,
        };
        return parts.next().is_none().then_some(parsed);
    }
    let rest = scope.strip_prefix("linux:")?;
    let namespace_end = rest.find("]:")? + 1;
    Some(LinuxOwnerScope {
        machine: None,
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

/// Reclaim only a dead incarnation in this runtime or this machine's prior boot.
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
    owner_linux.is_some_and(|owner| {
        local_linux.is_some_and(|local| {
            owner.machine.is_some() && owner.machine == local.machine && owner.boot != local.boot
        })
    })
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
            .take(256)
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
fn open_searchable_directory(path: &Path) -> io::Result<fs::File> {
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
        let acquired = PublicationLock::acquire(dir.path()).unwrap();
        assert!(lock.join(&acquired.owner).is_file());
        drop(acquired);
        assert!(!lock.exists());
    }

    #[test]
    fn cleanup_of_an_earlier_owner_cannot_remove_a_successor() {
        let dir = tempfile::tempdir().unwrap();
        let original = PublicationLock::acquire(dir.path()).unwrap();
        let old_owner = original.owner.clone();
        drop(original);
        let successor = PublicationLock::acquire(dir.path()).unwrap();
        successor.dir.remove_owned_lock(LOCK, &old_owner);
        reclaim_lock(&successor.dir, local_owner_scope()).unwrap();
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
        let acquired = PublicationLock::acquire(dir.path()).unwrap();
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
        let acquired = PublicationLock::acquire(dir.path());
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

    #[cfg(target_os = "linux")]
    #[test]
    fn an_identified_prior_linux_boot_does_not_pin_native_publication() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        let machine = fs::read_to_string("/etc/machine-id").unwrap();
        let namespace = fs::read_link("/proc/self/ns/pid").unwrap();
        let prior_scope = format!(
            "linux|{}|{}|prior-boot",
            machine.trim(),
            namespace.display()
        );
        fs::create_dir(&lock).unwrap();
        fs::write(
            lock.join("priorOwnerMarker"),
            format!("{}\n{prior_scope}\nprior-start", std::process::id()),
        )
        .unwrap();

        let acquired = PublicationLock::acquire(dir.path()).unwrap();
        assert!(lock.join(&acquired.owner).is_file());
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
            libc::O_RDONLY | libc::O_NOFOLLOW
        };
        // SAFETY: the parent descriptor and NUL-terminated pathname remain live.
        let fd =
            unsafe { libc::openat(self.fd(), path.as_ptr(), flags | libc::O_CLOEXEC, 0o600_i32) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a live, uniquely owned file descriptor.
        Ok(unsafe { fs::File::from_raw_fd(fd) })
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
