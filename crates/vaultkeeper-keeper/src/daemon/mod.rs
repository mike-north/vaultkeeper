//! Local keeper discovery over a private Unix socket.

use serde::{Deserialize, Serialize};
use socket2::{Domain, SockAddr, Socket, Type};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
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
    pub fn start(path: &Path) -> io::Result<Self> {
        Self::start_with_checker(path, peer_uid)
    }

    fn start_with_checker(
        path: &Path,
        peer_uid: impl Fn(&UnixStream) -> io::Result<libc::uid_t> + Send + 'static,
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
                let _endpoint = endpoint;
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let response = if peer_uid(&stream).ok() == Some(uid) {
                                respond(&mut stream, &instance_id, started)
                            } else {
                                ErrorCode::PeerDenied.response()
                            };
                            if stream.set_write_timeout(Some(TIMEOUT)).is_ok() {
                                let _ = write_frame(&mut stream, &response);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::park_timeout(Duration::from_millis(10));
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                }
                Ok(())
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

struct Endpoint {
    path: PathBuf,
    identity: (u64, u64),
    _directory: File,
}

fn identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| identity(&meta) == self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn bind(path: PathBuf, uid: libc::uid_t) -> io::Result<(UnixListener, Endpoint)> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    match fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let meta = fs::symlink_metadata(parent)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket directory must be private and owned by the daemon user",
        ));
    }
    let directory = File::open(parent)?;
    // SAFETY: The open directory descriptor remains valid throughout the call.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(io::ErrorKind::AddrInUse, "daemon directory is locked")
        } else {
            error
        });
    }

    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() || meta.uid() != uid {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "socket path is occupied",
                ));
            }
            let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&SockAddr::unix(&path)?) {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Ok(()) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) => return Err(error),
            }
            if identity(&fs::symlink_metadata(&path)?) != identity(&meta) {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            fs::remove_file(&path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&path)?;
    let endpoint = Endpoint {
        identity: identity(&fs::symlink_metadata(&path)?),
        path,
        _directory: directory,
    };
    fs::set_permissions(&endpoint.path, fs::Permissions::from_mode(0o600))?;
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

#[cfg(test)]
mod tests;
