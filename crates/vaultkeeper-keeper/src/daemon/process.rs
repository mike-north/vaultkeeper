//! Kernel evidence for the connecting process and for child delegation.
//!
//! The socket supplies the connector PID and UID. A request can name a
//! delegation target, but only the OS can establish its identity or parent.

use std::io;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

/// Kernel observations associated with the peer socket. Linux and Android
/// capture them at connection setup. macOS reports the peer socket's last
/// PID at query time and supplies the UID through the peer-credential API.
#[derive(Clone, Copy)]
pub(super) struct Peer {
    pub(super) pid: libc::pid_t,
    pub(super) uid: libc::uid_t,
}

/// Instance-local process identity. UID is audit context, not part of it.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) pid: libc::pid_t,
    pub(super) start: u64,
    pub(super) executable: Option<PathBuf>,
}

/// A binding and the parent observed in the same process lookup.
pub(super) struct Process {
    pub(super) binding: Binding,
    pub(super) parent: libc::pid_t,
}

/// Boundaries at which the daemon needs facts only the kernel can supply.
pub(super) trait ProcessPlatform: Send + Sync {
    fn peer(&self, stream: &UnixStream) -> io::Result<Peer>;
    fn process(&self, pid: libc::pid_t) -> io::Result<Process>;
}

pub(super) struct KernelProcesses;

/// Read a fixed-size getsockopt value whose complete representation is
/// provided by the kernel for the supplied option.
/// The caller must select the kernel option's exact C output type.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
unsafe fn socket_credential<T>(
    stream: &UnixStream,
    level: libc::c_int,
    name: libc::c_int,
) -> io::Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    let expected = std::mem::size_of::<T>() as libc::socklen_t;
    let mut length = expected;
    // SAFETY: The stream is live and both output objects have the given sizes.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            level,
            name,
            value.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: Call sites pair each option with its documented C output type.
    Ok(unsafe { value.assume_init() })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl ProcessPlatform for KernelProcesses {
    fn peer(&self, stream: &UnixStream) -> io::Result<Peer> {
        // SAFETY: SO_PEERCRED writes exactly one ucred.
        let credentials: libc::ucred =
            unsafe { socket_credential(stream, libc::SOL_SOCKET, libc::SO_PEERCRED) }?;
        if credentials.pid <= 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Peer {
            pid: credentials.pid,
            uid: credentials.uid,
        })
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        let directory = PathBuf::from(format!("/proc/{pid}"));
        let stat = directory.join("stat");
        let read_stat = || parse_stat(&std::fs::read(&stat)?);
        let (parent, start) = read_stat()?;
        let executable = match std::fs::read_link(directory.join("exe")) {
            Ok(path) => Some(path),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        if read_stat()? != (parent, start) {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(Process {
            binding: Binding {
                pid,
                start,
                executable,
            },
            parent,
        })
    }
}

/// Field 2 can contain spaces, closing parentheses and non-UTF-8. The last
/// closing parenthesis delimits it from the kernel's numeric fields.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_stat(stat: &[u8]) -> io::Result<(libc::pid_t, u64)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let end = stat
        .iter()
        .rposition(|&byte| byte == b')')
        .ok_or_else(invalid)?;
    let tail = std::str::from_utf8(&stat[end + 1..]).map_err(|_| invalid())?;
    let mut fields = tail.split_ascii_whitespace();
    let state = fields.next().ok_or_else(invalid)?;
    if matches!(state, "Z" | "X" | "x") {
        return Err(io::ErrorKind::NotFound.into());
    }
    let parent = fields
        .next()
        .and_then(|field| field.parse().ok())
        .ok_or_else(invalid)?;
    let start = fields
        .nth(17)
        .and_then(|field| field.parse().ok())
        .ok_or_else(invalid)?;
    Ok((parent, start))
}

#[cfg(target_os = "macos")]
impl ProcessPlatform for KernelProcesses {
    fn peer(&self, stream: &UnixStream) -> io::Result<Peer> {
        // SAFETY: LOCAL_PEERPID writes exactly one pid_t.
        let pid: libc::pid_t =
            unsafe { socket_credential(stream, libc::SOL_LOCAL, libc::LOCAL_PEERPID) }?;
        if pid <= 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut uid = 0;
        let mut gid = 0;
        // SAFETY: The stream is live and both output pointers are writable.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Peer { pid, uid })
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        use std::os::unix::ffi::OsStrExt;

        let before = bsd_info(pid)?;
        let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: The buffer is writable for its full advertised size.
        let length =
            unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        let executable = (length > 0)
            .then(|| std::ffi::CStr::from_bytes_until_nul(&path).ok())
            .flatten()
            .map(|value| PathBuf::from(std::ffi::OsStr::from_bytes(value.to_bytes())));
        if bsd_info(pid)? != before {
            return Err(io::ErrorKind::NotFound.into());
        }
        let (parent, start) = before;
        Ok(Process {
            binding: Binding {
                pid,
                start,
                executable,
            },
            parent,
        })
    }
}

/// Start time on macOS is expressed in microseconds since the epoch.
#[cfg(target_os = "macos")]
fn bsd_info(pid: libc::pid_t) -> io::Result<(libc::pid_t, u64)> {
    unsafe extern "C" {
        fn vk_darwin_process_start(
            pid: libc::pid_t,
            parent: *mut libc::pid_t,
            start: *mut u64,
        ) -> libc::c_int;
    }
    let mut parent = 0;
    let mut start = 0;
    // SAFETY: The SDK adapter writes through two live, correctly typed outputs.
    if unsafe { vk_darwin_process_start(pid, &mut parent, &mut start) } != 1 {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok((parent, start))
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
impl ProcessPlatform for KernelProcesses {
    fn peer(&self, _: &UnixStream) -> io::Result<Peer> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn process(&self, _: libc::pid_t) -> io::Result<Process> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
