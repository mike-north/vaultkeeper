//! Local keeper discovery over a private Unix socket.

use serde::{Deserialize, Serialize};
use socket2::{Domain, SockAddr, Socket, Type};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const VERSION: u32 = 1;
const MAX_FRAME: usize = 4096;
const MAX_CONNECTIONS: usize = 16;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
const TIMEOUT: Duration = Duration::from_secs(1);

/// A single request on a fresh connection.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum Request {
    Hello { versions: Vec<u32> },
    Status { version: u32 },
}

/// The daemon's reply before closing the connection.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Response {
    Hello {
        version: u32,
        daemon_version: String,
        instance_id: String,
    },
    Status {
        uptime_seconds: u64,
        instance_id: String,
    },
    Error {
        code: ErrorCode,
    },
}

/// Machine-readable failures. Replies never echo request data.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorCode {
    PeerDenied,
    FrameTooLarge,
    TruncatedFrame,
    ReadTimeout,
    MalformedRequest,
    UnknownRequest,
    UnsupportedVersion,
}

impl ErrorCode {
    fn response(self) -> Response {
        Response::Error { code: self }
    }
}

/// Owns a running daemon. Dropping the handle stops and joins its worker.
pub struct Daemon {
    stopping: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Daemon {
    /// Bind within a dedicated private directory. Its parent must already exist.
    /// Requires Linux or Android with procfs available.
    pub fn start(path: &Path) -> io::Result<Self> {
        Self::start_with_checker(path, peer_uid)
    }

    fn start_with_checker(
        path: &Path,
        peer_uid: impl Fn(&UnixStream) -> io::Result<libc::uid_t> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        let uid = effective_uid();
        let (listener, endpoint) = bind(path, uid)?;
        let instance_id = uuid::Uuid::new_v4().to_string();
        let started = Instant::now();
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopping);
        let worker = thread::Builder::new()
            .name("vaultkeeper-daemon".into())
            .spawn(move || {
                let peer_uid = Arc::new(peer_uid);
                let instance_id: Arc<str> = instance_id.into();
                let mut connections = Vec::<(UnixStream, JoinHandle<()>)>::new();
                let result = loop {
                    connections.retain(|(_, worker)| !worker.is_finished());
                    if stop.load(Ordering::Relaxed) {
                        break Ok(());
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) if connections.len() < MAX_CONNECTIONS => {
                            let control = match stream.try_clone() {
                                Ok(control) => control,
                                Err(error) => {
                                    eprintln!("keeper daemon could not retain connection: {error}");
                                    thread::park_timeout(ACCEPT_BACKOFF);
                                    continue;
                                }
                            };
                            let peer_uid = Arc::clone(&peer_uid);
                            let instance_id = Arc::clone(&instance_id);
                            match thread::Builder::new().spawn(move || {
                                let response = if peer_uid(&stream).ok() == Some(uid) {
                                    respond(&mut stream, &instance_id, started)
                                } else {
                                    ErrorCode::PeerDenied.response()
                                };
                                if stream.set_write_timeout(Some(TIMEOUT)).is_ok() {
                                    let _ = write_frame(&mut stream, &response);
                                }
                                let _ = stream.shutdown(std::net::Shutdown::Write);
                            }) {
                                Ok(worker) => connections.push((control, worker)),
                                Err(error) => {
                                    eprintln!(
                                        "keeper daemon could not spawn connection worker: {error}"
                                    );
                                    thread::park_timeout(ACCEPT_BACKOFF);
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::park_timeout(ACCEPT_BACKOFF);
                        }
                        Err(error) if transient_accept_error(&error) => {
                            eprintln!("keeper daemon accept failed: {error}");
                            thread::park_timeout(ACCEPT_BACKOFF);
                        }
                        Err(error) => break Err(error),
                    }
                };
                drop(listener);
                for (stream, _) in &connections {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
                for (_, worker) in connections {
                    let _ = worker.join();
                }
                endpoint.cleanup().and(result)
            })?;
        Ok(Self {
            stopping,
            worker: Some(worker),
        })
    }

    /// Request shutdown and wait for the socket to be removed.
    pub fn stop(mut self) -> io::Result<()> {
        self.join()
    }

    fn join(&mut self) -> io::Result<()> {
        self.stopping.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            return worker
                .join()
                .map_err(|_| io::Error::other("daemon worker panicked"))?;
        }
        Ok(())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

fn transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EINTR
                | libc::ECONNABORTED
                | libc::EMFILE
                | libc::ENFILE
                | libc::ENOMEM
                | libc::ENOBUFS
                | libc::EPROTO
                | libc::EPERM
        )
    )
}

struct Endpoint {
    directory: File,
    name: CString,
    uid: libc::uid_t,
    identity: Option<(libc::dev_t, libc::ino_t)>,
}

impl Endpoint {
    fn socket_identity(&self) -> io::Result<(libc::dev_t, libc::ino_t)> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: The descriptor and name are valid, and stat is writable.
        if unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                self.name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat succeeded and initialized stat.
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK || stat.st_uid != self.uid {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path is occupied",
            ));
        }
        Ok((stat.st_dev, stat.st_ino))
    }

    fn unlink(&self, expected: (libc::dev_t, libc::ino_t)) -> io::Result<()> {
        if self.socket_identity()? != expected {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "socket entry changed",
            ));
        }
        // SAFETY: Unlink the verified name relative to the live directory descriptor.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn cleanup(mut self) -> io::Result<()> {
        self.identity
            .take()
            .map_or(Ok(()), |identity| self.unlink(identity))
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Some(identity) = self.identity {
            let _ = self.unlink(identity);
        }
    }
}

fn descriptor_path(fd: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_socket_mode(endpoint: &Endpoint) -> io::Result<()> {
    use std::os::fd::FromRawFd;

    // SAFETY: The directory descriptor and NUL-terminated name are valid.
    let fd = unsafe {
        libc::openat(
            endpoint.directory.as_raw_fd(),
            endpoint.name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    let socket = unsafe { File::from_raw_fd(fd) };
    let meta = socket.metadata()?;
    if Some((meta.dev(), meta.ino())) != endpoint.identity {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "socket entry changed",
        ));
    }
    // The procfs magic link names the pinned inode, including after a rename.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(descriptor_path(&socket), fs::Permissions::from_mode(0o600))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_socket_mode(_: &Endpoint) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn bind(path: PathBuf, uid: libc::uid_t) -> io::Result<(UnixListener, Endpoint)> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let socket_name = CString::new(name.as_bytes())?;
    // Check that clients can address the original path.
    SockAddr::unix(&path)?;
    match fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    let meta = directory.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket directory must be private and owned by the daemon user",
        ));
    }
    // SAFETY: The open directory descriptor remains valid throughout the call.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(io::ErrorKind::AddrInUse, "daemon directory is locked")
        } else {
            error
        });
    }

    let anchored_path = descriptor_path(&directory).join(name);
    let mut endpoint = Endpoint {
        directory,
        name: socket_name,
        uid,
        identity: None,
    };
    match endpoint.socket_identity() {
        Ok(identity) => {
            let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&SockAddr::unix(&anchored_path)?) {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Ok(()) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) => return Err(error),
            }
            endpoint.unlink(identity)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&anchored_path)?;
    endpoint.identity = Some(endpoint.socket_identity()?);
    set_socket_mode(&endpoint)?;
    listener.set_nonblocking(true)?;
    Ok((listener, endpoint))
}

fn effective_uid() -> libc::uid_t {
    // SAFETY: geteuid takes no arguments.
    unsafe { libc::geteuid() }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let expected = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut length = expected;
    // SAFETY: The descriptor is live and the output buffer has the supplied length.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: Successful SO_PEERCRED initialized the full credential structure.
    Ok(unsafe { credentials.assume_init() }.uid)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "aix",
        target_os = "nto"
    ))]
    {
        let mut uid = 0;
        let mut gid = 0;
        // SAFETY: The descriptor is live and both output pointers are valid.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "aix",
        target_os = "nto"
    )))]
    {
        let _ = stream;
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn respond(stream: &mut UnixStream, instance_id: &str, started: Instant) -> Response {
    let request = match read_frame(stream).and_then(|body| {
        #[derive(Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow)]
            op: std::borrow::Cow<'a, str>,
        }

        let envelope: Envelope<'_> =
            serde_json::from_slice(&body).map_err(|_| ErrorCode::MalformedRequest)?;
        if !matches!(envelope.op.as_ref(), "hello" | "status") {
            return Err(ErrorCode::UnknownRequest);
        }
        serde_json::from_slice(&body).map_err(|_| ErrorCode::MalformedRequest)
    }) {
        Ok(request) => request,
        Err(code) => return code.response(),
    };
    match request {
        Request::Hello { versions } if versions.contains(&VERSION) => Response::Hello {
            version: VERSION,
            daemon_version: env!("CARGO_PKG_VERSION").into(),
            instance_id: instance_id.into(),
        },
        Request::Status { version: VERSION } => Response::Status {
            uptime_seconds: started.elapsed().as_secs(),
            instance_id: instance_id.into(),
        },
        _ => ErrorCode::UnsupportedVersion.response(),
    }
}

fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>, ErrorCode> {
    let deadline = Instant::now() + TIMEOUT;
    let mut header = [0; 4];
    read_until(stream, &mut header, deadline)?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME {
        return Err(ErrorCode::FrameTooLarge);
    }
    let mut body = vec![0; length];
    read_until(stream, &mut body, deadline)?;
    Ok(body)
}

fn read_until(
    stream: &mut UnixStream,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> Result<(), ErrorCode> {
    while !buffer.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ErrorCode::ReadTimeout);
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| ErrorCode::TruncatedFrame)?;
        match stream.read(buffer) {
            Ok(0) => return Err(ErrorCode::TruncatedFrame),
            Ok(count) => buffer = &mut buffer[count..],
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                    return Err(ErrorCode::ReadTimeout);
                }
                _ => return Err(ErrorCode::TruncatedFrame),
            },
        }
    }
    Ok(())
}

fn write_frame(stream: &mut UnixStream, message: &impl Serialize) -> io::Result<()> {
    let body = serde_json::to_vec(message)?;
    if body.len() > MAX_FRAME {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(&body)
}

/// Send one request and read one reply.
///
/// This helper does not authenticate the server. Use it only for hello and
/// status until server authentication is added for sensitive requests.
/// SO_PEERCRED identifies the connector at connect time. Its UID does not
/// establish who sent an individual request.
pub fn exchange(path: &Path, request: &Request) -> io::Result<Response> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    write_frame(&mut stream, request)?;
    let body = read_frame(&mut stream).map_err(|code| {
        io::Error::new(
            if code == ErrorCode::ReadTimeout {
                io::ErrorKind::TimedOut
            } else {
                io::ErrorKind::InvalidData
            },
            format!("{code:?}"),
        )
    })?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests;
