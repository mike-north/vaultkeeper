//! Kernel evidence for the connecting process and for child delegation.
//!
//! The socket supplies the connector PID and UID. A request can name a
//! delegation target, but only the OS can establish its identity or parent.

use std::io;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::Arc;

/// Kernel observations associated with the peer socket. Linux and Android
/// store the peer's process at connection setup. On macOS the generation
/// describes the process resolved by the peer audit token query.
pub(super) struct Peer {
    pub(super) pid: libc::pid_t,
    pub(super) uid: libc::uid_t,
    pub(super) generation: Generation,
}

/// Instance-local process identity. UID is audit context, not part of it.
#[derive(Clone)]
pub(super) struct Binding {
    pub(super) pid: libc::pid_t,
    pub(super) start: u64,
    pub(super) executable: Option<PathBuf>,
    pub(super) generation: Generation,
}

impl Binding {
    /// Birth identity for accounting. An exec can change the executable
    /// observation without creating a new process.
    pub(super) fn same_process(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.start == other.start
            && self.generation.matches(&other.generation)
    }

    /// Match the complete process binding used for token admission.
    pub(super) fn matches(&self, other: &Self) -> bool {
        self.same_process(other) && self.executable == other.executable
    }
}

/// OS evidence that supplements a PID and a sampled birth stamp. Handles and
/// generation stamps stay in the daemon, outside the wire binding.
#[derive(Clone)]
pub(super) enum Generation {
    /// The kernel lacks this generation API. Identity uses sampled metadata.
    Sampled,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    PidFd(Arc<OwnedFd>),
    #[cfg(target_os = "macos")]
    PidVersion(i32),
    #[cfg(test)]
    Fixture(u64),
}

impl Generation {
    /// Called for a single numeric PID. On Linux, two pidfds acquired for that
    /// PID refer to the same process if both remain live after acquisition.
    fn matches(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Sampled, Self::Sampled) => true,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            (Self::PidFd(left), Self::PidFd(right)) => pidfd_live(left) && pidfd_live(right),
            #[cfg(target_os = "macos")]
            (Self::PidVersion(left), Self::PidVersion(right)) => left == right,
            #[cfg(test)]
            (Self::Fixture(left), Self::Fixture(right)) => left == right,
            _ => false,
        }
    }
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

    /// Correlate the kernel's peer observation with current process metadata.
    /// A platform can lack the socket option while still pinning the lookup.
    fn peer_binding(&self, peer: &Peer) -> io::Result<Binding> {
        let binding = self.process(peer.pid)?.binding;
        if binding.pid == peer.pid
            && (matches!(peer.generation, Generation::Sampled)
                || peer.generation.matches(&binding.generation))
        {
            return Ok(binding);
        }
        Err(io::ErrorKind::NotFound.into())
    }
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
        // Bionic uses the generic Linux socket option for its architectures.
        #[cfg(target_os = "android")]
        const PEER_PIDFD: libc::c_int = 77;
        #[cfg(target_os = "linux")]
        const PEER_PIDFD: libc::c_int = libc::SO_PEERPIDFD;
        // SAFETY: SO_PEERPIDFD writes a newly owned file descriptor.
        let generation = match unsafe { socket_credential(stream, libc::SOL_SOCKET, PEER_PIDFD) } {
            Ok(fd) => Generation::PidFd(Arc::new(owned_pidfd(fd)?)),
            Err(error) if unsupported_socket_option(&error) => Generation::Sampled,
            Err(error) => return Err(error),
        };
        Ok(Peer {
            pid: credentials.pid,
            uid: credentials.uid,
            generation,
        })
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        verify_procfs()?;
        let generation = open_pidfd(pid)?;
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
        if read_stat()? != (parent, start) || !generation.matches(&generation) {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(Process {
            binding: Binding {
                pid,
                start,
                executable,
                generation,
            },
            parent,
        })
    }
}

/// A pidfd remains readable after exit and signals hangup after reaping.
/// Polling with zero timeout never waits for the process.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn pidfd_live(fd: &OwnedFd) -> bool {
    let mut descriptor = super::poll_descriptor(fd);
    super::poll(std::slice::from_mut(&mut descriptor), 0).is_ok_and(|ready| !ready)
}

/// Transfer a newly returned process descriptor into RAII ownership.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn owned_pidfd(fd: libc::c_int) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: Callers pass the new descriptor returned by the kernel.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Pin a looked-up target before reading any procfs metadata about it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_pidfd(pid: libc::pid_t) -> io::Result<Generation> {
    // SAFETY: pidfd_open accepts a PID and flags, with no pointer arguments.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd >= 0 {
        return Ok(Generation::PidFd(Arc::new(owned_pidfd(fd as libc::c_int)?)));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOSYS) {
        return Ok(Generation::Sampled);
    }
    Err(error)
}

/// Procfs lists thread group ids from the mount's PID namespace down to the
/// daemon's own. Exactly one matching value proves the namespace alignment.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn verify_procfs() -> io::Result<()> {
    let status = std::fs::read("/proc/self/status")?;
    let ids = status
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(b"NStgid:"))
        .and_then(|line| std::str::from_utf8(line).ok());
    if let Some(ids) = ids {
        let mut ids = ids.split_ascii_whitespace();
        if ids.next().and_then(|id| id.parse().ok()) == Some(super::current_pid())
            && ids.next().is_none()
        {
            return Ok(());
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// Fall back only when the kernel says the socket option is unavailable.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn unsupported_socket_option(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
    )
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
        let (pid, generation) = match darwin_peer_token(stream) {
            Ok((pid, version)) => (pid, Generation::PidVersion(version)),
            Err(error) if unsupported_socket_option(&error) => {
                // SAFETY: LOCAL_PEERPID writes exactly one pid_t.
                let pid =
                    unsafe { socket_credential(stream, libc::SOL_LOCAL, libc::LOCAL_PEERPID) }?;
                (pid, Generation::Sampled)
            }
            Err(error) => return Err(error),
        };
        if pid <= 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut uid = 0;
        let mut gid = 0;
        // SAFETY: The stream is live and both output pointers are writable.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Peer {
            pid,
            uid,
            generation,
        })
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        use std::os::unix::ffi::OsStrExt;

        let version = darwin_pid_version(pid)?;
        let before = bsd_info(pid)?;
        let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: The buffer is writable for its full advertised size.
        let length =
            unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        let executable = (length > 0)
            .then(|| std::ffi::CStr::from_bytes_until_nul(&path).ok())
            .flatten()
            .map(|value| PathBuf::from(std::ffi::OsStr::from_bytes(value.to_bytes())));
        if bsd_info(pid)? != before || darwin_pid_version(pid)? != version {
            return Err(io::ErrorKind::NotFound.into());
        }
        let (parent, start) = before;
        Ok(Process {
            binding: Binding {
                pid,
                start,
                executable,
                generation: version.map_or(Generation::Sampled, Generation::PidVersion),
            },
            parent,
        })
    }
}

/// Extract PID and PID version from one socket audit-token observation.
#[cfg(target_os = "macos")]
fn darwin_peer_token(stream: &UnixStream) -> io::Result<(libc::pid_t, i32)> {
    unsafe extern "C" {
        fn vk_darwin_peer_token(
            fd: libc::c_int,
            pid: *mut libc::pid_t,
            version: *mut i32,
        ) -> libc::c_int;
    }
    let mut pid = 0;
    let mut version = 0;
    // SAFETY: The socket is live and both outputs are writable.
    let error = unsafe { vk_darwin_peer_token(stream.as_raw_fd(), &mut pid, &mut version) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    Ok((pid, version))
}

/// Read the generation through libproc's PROC_PIDUNIQIDENTIFIERINFO ABI.
/// XNU's 56-byte result stores the signed PID version at byte offset 32.
#[cfg(target_os = "macos")]
fn darwin_pid_version(pid: libc::pid_t) -> io::Result<Option<i32>> {
    const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;
    let mut info = [0u8; 56];
    // SAFETY: The buffer covers the entire result for this fixed-size flavor.
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            info.as_mut_ptr().cast(),
            info.len() as libc::c_int,
        )
    };
    if read == info.len() as libc::c_int {
        return Ok(Some(i32::from_ne_bytes(info[32..36].try_into().unwrap())));
    }
    let error = io::Error::last_os_error();
    // Invalid flavor is how kernels predating the flavor reject the query.
    if read == 0
        && matches!(
            error.raw_os_error(),
            Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)
        )
    {
        return Ok(None);
    }
    Err(error)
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
