//! Native ownership and cleanup for the process-shared trust-manifest lock.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use vaultkeeper_core::VaultError;

/// Owns the marker in a directory published atomically by rename. The
/// Node hosts use the same protocol in vaultkeeper-wasm/host/trust-lock.js.
pub(super) struct TrustLock {
    path: PathBuf,
    owner: String,
}

impl Drop for TrustLock {
    fn drop(&mut self) {
        if fs::remove_file(self.path.join(&self.owner)).is_ok() {
            // A successor always arrives as a nonempty directory.
            let _ = fs::remove_dir(&self.path);
        }
    }
}

/// Acquire the lock and report the resolved directory that it protects.
pub(super) async fn acquire(path: &Path, nonce: &str) -> Result<(PathBuf, TrustLock), VaultError> {
    acquire_at(path, nonce)
        .await
        .map_err(|error| VaultError::Filesystem {
            message: format!("Failed to lock {}: {error}", path.display()),
            path: path.display().to_string(),
            permission: "lock".to_string(),
            code: None,
        })
}

/// Cleans up the private candidate on errors and on cancellation during retry.
struct Candidate(PathBuf, String);

impl Drop for Candidate {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join(&self.1));
        let _ = fs::remove_dir(&self.0);
    }
}

async fn acquire_at(path: &Path, nonce: &str) -> io::Result<(PathBuf, TrustLock)> {
    if !is_nonce(nonce) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid trust lock nonce",
        ));
    }
    let filename = path
        .file_name()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing trust lock filename"))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    super::create_dir_all_secure(parent)?;
    // Resolve before staging or waiting. The candidate and release guard
    // must keep addressing this directory even if the original alias moves.
    let directory = fs::canonicalize(parent)?;
    let path = directory.join(filename);
    let owner = format!("{}-{nonce}", std::process::id());
    let candidate = path.with_extension(format!("lock.{owner}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        // Rename preserves the candidate's mode. Protect its owner marker
        // from other users from creation onward, even in a searchable parent.
        fs::DirBuilder::new().mode(0o700).create(&candidate)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(&candidate)?;
    let candidate = Candidate(candidate, owner);
    fs::File::create_new(candidate.0.join(&candidate.1))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match fs::rename(&candidate.0, &path) {
            Ok(()) => {
                return Ok((
                    directory,
                    TrustLock {
                        path,
                        owner: candidate.1.clone(),
                    },
                ));
            }
            Err(error) if is_contention(&error) && Instant::now() < deadline => {
                recover(&path)?;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

fn is_nonce(nonce: &str) -> bool {
    nonce.len() == 36
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
}

fn is_contention(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
    ) || (cfg!(windows) && error.kind() == ErrorKind::PermissionDenied)
}

fn recover(path: &Path) -> io::Result<()> {
    let mut entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if let Some(entry) = entries.next().transpose()? {
        if entries.next().transpose()?.is_some() {
            return Ok(());
        }
        let name = entry.file_name();
        let Some((pid, nonce)) = name.to_str().and_then(|name| name.split_once('-')) else {
            return Ok(());
        };
        let Ok(pid) = pid.parse::<i32>() else {
            return Ok(());
        };
        if pid <= 0 || !is_nonce(nonce) || !is_dead(pid) {
            return Ok(());
        }
        match fs::remove_file(entry.path()) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }

    drop(entries);

    // Deleting the observed marker selected by PID and nonce leaves the
    // directory empty. If a successor has since arrived, this rmdir fails.
    match fs::remove_dir(path) {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty | ErrorKind::AlreadyExists
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

#[cfg(unix)]
fn is_dead(pid: i32) -> bool {
    // SAFETY: Positive PID and signal zero query existence without signalling.
    unsafe {
        libc::kill(pid, 0) == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

#[cfg(windows)]
fn is_dead(pid: i32) -> bool {
    use std::ffi::c_void;
    /// Access needed to observe a process object's termination signal.
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    // SAFETY: Only a valid, privately owned handle with SYNCHRONIZE access is
    // passed to the wait. It stays open until the wait returns and is closed once.
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, pid.unsigned_abs());
        if handle.is_null() {
            io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_PARAMETER)
        } else {
            // Open handles can outlive the process. Only a signaled object
            // proves termination; a timeout or failed wait leaves the lock alone.
            let exited = WaitForSingleObject(handle, 0) == WAIT_OBJECT_0;
            CloseHandle(handle);
            exited
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn is_dead(_pid: i32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[tokio::test]
    async fn published_lock_is_private_with_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        use std::{env, fs};

        // The umask is process-wide. Re-run just this test with a child-only
        // umask so concurrent tests retain their normal creation permissions.
        const CHILD: &str = "VAULTKEEPER_TEST_TRUST_LOCK_UMASK_CHILD";
        if env::var_os(CHILD).is_none() {
            let mut command = Command::new(env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "host::trust_lock::tests::published_lock_is_private_with_permissive_umask",
                ])
                .env(CHILD, "1");
            // SAFETY: umask is async-signal-safe and changes only this child.
            unsafe {
                command.pre_exec(|| {
                    libc::umask(0);
                    Ok(())
                });
            }
            let output = command.output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            // An outdated exact filter can exit successfully without running a test.
            assert!(
                output.status.success() && stdout.contains("1 passed; 0 failed;"),
                "{stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config");
        fs::create_dir(&config).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).unwrap();
        let path = config.join("trust-manifest.json.lock");
        let (_, _guard) = super::acquire_at(&path, "00000000-0000-4000-8000-000000000000")
            .await
            .unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(windows)]
    #[test]
    fn exited_owner_is_dead_while_its_process_handle_is_open() {
        use std::process::{self, Command, Stdio};

        assert!(!super::is_dead(i32::try_from(process::id()).unwrap()));
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = i32::try_from(owner.id()).unwrap();
        assert!(owner.wait().unwrap().success());
        assert!(super::is_dead(pid));
        // Keep the Windows process object open across the liveness check.
        drop(owner);
    }
}
