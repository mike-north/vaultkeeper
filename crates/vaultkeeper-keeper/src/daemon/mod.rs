//! Local keeper discovery over a private Unix stream socket.
//!
//! # Protocol v1
//!
//! Each direction carries one frame. Its four-byte unsigned big-endian
//! length counts the bytes in one UTF-8 JSON object, from 1 through 4096.
//! Whitespace within the frame is permitted. Objects have unique member names
//! after JSON unescaping. Maximum nesting depth is 32 objects or arrays,
//! counting the root object. These rules also apply to unrecognized fields.
//! Numbers whose magnitude exceeds the finite `f64` range, such as `1e400`,
//! cause `malformedRequest`, including in fields of an unknown operation.
//!
//! The client writes its frame, half-closes its write side, and reads the
//! reply. The daemon waits for request EOF before dispatch. It writes at most
//! one reply and closes its write side. A byte beyond the declared body
//! invalidates the exchange. EOF in the length or body is a truncated frame.
//! One read deadline covers the length, body and EOF. The daemon can refuse
//! admission or invalid framing early. Error replies are best effort if the
//! peer disconnects or cannot read them. A reset after a complete error frame
//! still indicates refusal. A success requires clean EOF.
//!
//! The case-sensitive `op` member identifies the operation. `hello` takes a
//! `versions` array and returns `version`, `daemonVersion` and `instanceId`.
//! Version identifiers are JSON integer tokens from 0 through 4294967295.
//! For compatibility, the token `-0` is also read as zero. Other negative
//! numbers, fractions, exponent forms and strings are invalid version fields
//! and cause `malformedRequest`. Zero is unassigned: `status` with `-0` and
//! `hello` with only `-0` therefore return `unsupportedVersion`; an offer
//! containing `-0` and a supported version can still succeed.
//! Treat the offer as a set of versions the caller supports. The daemon selects
//! the highest mutual version or returns `unsupportedVersion` if there is none.
//! The `hello` request and the meaning of its reply are stable across versions.
//! `status` takes an explicit `version` and replies with `uptimeSeconds` (whole
//! seconds since start) and `instanceId` (an opaque identifier regenerated at
//! each start). Both operations are stateless discovery. Clients that already
//! speak v1 may send `status` directly. An instance identifier can change
//! between exchanges if the daemon restarts. Treat discovery data as unauthenticated.
//!
//! Unknown operations receive `unknownRequest` if the envelope is well formed.
//! Known request schemas reject unknown members. Add functionality through new
//! operations or explicitly selected versions instead of changing the meaning
//! of existing requests. Clients ignore additional well-formed reply members.
//! The reserved reply operation `error` carries one machine-readable string `code`.
//! Unknown codes are refusals. Replies and diagnostics never echo request
//! data. An error extension may add structured metadata with the same rule.
//! Admission uses `peerDenied` and `busy`. Framing failures use `frameTooLarge`,
//! `truncatedFrame`, `readTimeout` and `malformedRequest`. The last also covers
//! invalid JSON and invalid fields for a known operation.
//!
//! This transport serves discovery. A future signed operation can request a
//! challenge in a separate exchange. Optional members of a `hello` reply can
//! advertise future capabilities. Clients must explicitly opt into a persistent
//! mode before sending multiple frames. Existing single exchanges continue to
//! use the EOF and length rules above.

use serde::{Deserialize, Serialize};
use socket2::{Domain, SockAddr, Socket, Type};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

mod wire_json;

/// Version supported for discovery operations in this build.
const VERSION: u32 = 1;
/// Largest permitted JSON body, excluding the four-byte length.
const MAX_FRAME: usize = 4096;
const MAX_CONNECTIONS: usize = 16;
const ACCEPT_BACKOFF_MS: libc::c_int = 10;
/// I/O budget for receiving one complete exchange in either direction.
const TIMEOUT: Duration = Duration::from_secs(1);

/// A single request on a fresh connection.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum Request {
    /// Discover a mutually supported version and the responding instance.
    Hello { versions: Vec<u32> },
    /// Read the instance's uptime using an explicitly selected version.
    Status { version: u32 },
}

/// The daemon's reply before closing the connection.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[non_exhaustive]
pub enum Response {
    /// A successful selection from the client's version offer.
    Hello {
        version: u32,
        daemon_version: String,
        instance_id: String,
    },
    /// Public runtime information for the responding instance.
    Status {
        uptime_seconds: u64,
        instance_id: String,
    },
    /// Refusal independent of which operation was requested.
    Error {
        #[serde(deserialize_with = "deserialize_error_code")]
        code: ErrorCode,
    },
}

/// Machine-readable failures. Replies never echo request data.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ErrorCode {
    PeerDenied,
    FrameTooLarge,
    TruncatedFrame,
    ReadTimeout,
    MalformedRequest,
    UnknownRequest,
    UnsupportedVersion,
    Busy,
    /// Local fallback for an unrecognized refusal code.
    #[serde(other)]
    Unknown,
}

impl ErrorCode {
    fn response(self) -> Response {
        Response::Error { code: self }
    }
}

/// Require a wire string before applying the unknown-code fallback. Serde's
/// enum decoder can also accept an externally tagged object without this check.
fn deserialize_error_code<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<ErrorCode, D::Error> {
    let code = String::deserialize(deserializer)?;
    ErrorCode::deserialize(serde::de::value::StrDeserializer::new(&code))
}

/// Owns a running daemon. Dropping the handle stops and joins its worker.
pub struct Daemon {
    wake: UnixStream,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Daemon {
    /// Bind within a dedicated private directory. Its parent must already exist.
    ///
    /// Keep all ancestors under a trusted root such as `$XDG_RUNTIME_DIR`
    /// or a directory only the daemon user controls. Only the final directory
    /// is opened with `O_NOFOLLOW`. Intermediate symlinks are followed.
    ///
    /// Requires Linux or Android with procfs available.
    pub fn start(path: &Path) -> io::Result<Self> {
        Self::start_with_checker(path, peer_uid)
    }

    fn start_with_checker(
        path: &Path,
        peer_uid: impl Fn(&UnixStream) -> io::Result<libc::uid_t> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::start_with_accept(path, peer_uid, UnixListener::accept)
    }

    fn start_with_accept(
        path: &Path,
        peer_uid: impl Fn(&UnixStream) -> io::Result<libc::uid_t> + Send + Sync + 'static,
        accept: impl Fn(&UnixListener) -> io::Result<(UnixStream, std::os::unix::net::SocketAddr)>
        + Send
        + 'static,
    ) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        let uid = effective_uid();
        let (listener, endpoint) = bind(path, uid)?;
        let instance_id = uuid::Uuid::new_v4().to_string();
        let started = Instant::now();
        let (wake, shutdown) = UnixStream::pair()?;
        let worker = thread::Builder::new()
            .name("vaultkeeper-daemon".into())
            .spawn(move || {
                let instance_id: Arc<str> = instance_id.into();
                let mut connections = Vec::<(UnixStream, JoinHandle<()>)>::new();
                let result = (|| {
                    let mut descriptors = [poll_descriptor(&shutdown), poll_descriptor(&listener)];
                    loop {
                        poll(&mut descriptors, -1)?;
                        if descriptors[0].revents != 0 {
                            return Ok(());
                        }
                        if descriptors[1].revents & libc::POLLNVAL != 0 {
                            return Err(io::Error::from_raw_os_error(libc::EBADF));
                        }
                        // Reap before accepting so finished workers free descriptors
                        // even when accept fails with EMFILE.
                        connections.retain(|(_, worker)| !worker.is_finished());
                        match accept(&listener) {
                            Ok((mut stream, _)) => {
                                // The owner check precedes the cap so a non-owner never
                                // learns anything but `peerDenied`, even when full.
                                if peer_uid(&stream).ok() != Some(uid) {
                                    send_response(&mut stream, ErrorCode::PeerDenied.response());
                                    continue;
                                }
                                if connections.len() >= MAX_CONNECTIONS {
                                    send_response(&mut stream, ErrorCode::Busy.response());
                                    continue;
                                }
                                let control = match stream.try_clone() {
                                    Ok(control) => control,
                                    Err(_) => {
                                        if poll(&mut descriptors[..1], ACCEPT_BACKOFF_MS)? {
                                            return Ok(());
                                        }
                                        continue;
                                    }
                                };
                                let instance_id = Arc::clone(&instance_id);
                                match thread::Builder::new().spawn(move || {
                                    let response = respond(&mut stream, &instance_id, started);
                                    send_response(&mut stream, response);
                                }) {
                                    Ok(worker) => connections.push((control, worker)),
                                    Err(_) => {
                                        if poll(&mut descriptors[..1], ACCEPT_BACKOFF_MS)? {
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(error) if transient_accept_error(&error) => {
                                if poll(&mut descriptors[..1], ACCEPT_BACKOFF_MS)? {
                                    return Ok(());
                                }
                            }
                            Err(error) => return Err(error),
                        }
                    }
                })();
                drop(listener);
                for (stream, _) in &connections {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
                for (_, worker) in connections {
                    let _ = worker.join();
                }
                let cleanup = endpoint.cleanup();
                result.and(cleanup)
            })?;
        Ok(Self {
            wake,
            worker: Some(worker),
        })
    }

    /// Request shutdown and wait for the socket to be removed.
    pub fn stop(self) -> io::Result<()> {
        self.signal_stop();
        self.wait()
    }

    /// Whether the daemon worker has finished, including endpoint cleanup.
    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Wait for the daemon to exit and return any accept or cleanup error.
    pub fn wait(mut self) -> io::Result<()> {
        self.join()
    }

    fn signal_stop(&self) {
        let _ = self.wake.shutdown(std::net::Shutdown::Write);
    }

    fn join(&mut self) -> io::Result<()> {
        if let Some(worker) = self.worker.take() {
            return worker
                .join()
                .map_err(|_| io::Error::other("daemon worker panicked"))?;
        }
        Ok(())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.signal_stop();
            let _ = self.join();
        }
    }
}

fn poll_descriptor(fd: &impl AsRawFd) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

fn poll(descriptors: &mut [libc::pollfd], timeout_ms: libc::c_int) -> io::Result<bool> {
    loop {
        // SAFETY: The slice is writable and contains the supplied number of pollfds.
        let ready = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if ready >= 0 {
            return Ok(ready != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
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
    let address = SockAddr::unix(&anchored_path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "descriptor-relative socket path is too long",
        )
    })?;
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
            match probe.connect(&address) {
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

/// Dispatch only after the connection has supplied one complete request.
fn respond(stream: &mut UnixStream, instance_id: &str, started: Instant) -> Response {
    let deadline = Instant::now() + TIMEOUT;
    let request = match read_frame(stream, deadline).and_then(|body| {
        require_eof(stream, deadline, false)?;
        // Check even unknown operations before choosing a schema or refusal.
        wire_json::validate_object(&body).map_err(|_| ErrorCode::MalformedRequest)?;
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

/// Read the declared frame without allocating for lengths outside the wire cap.
fn read_frame(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>, ErrorCode> {
    let mut header = [0; 4];
    read_until(stream, &mut header, deadline)?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME {
        return Err(ErrorCode::FrameTooLarge);
    }
    if length == 0 {
        return Err(ErrorCode::MalformedRequest);
    }
    let mut body = vec![0; length];
    read_until(stream, &mut body, deadline)?;
    Ok(body)
}

/// Check the exchange boundary. An admission refusal can close with unread
/// request bytes, which can reset the client's socket after delivering the
/// reply. Only a complete refusal can tolerate that reset.
fn require_eof(
    stream: &mut UnixStream,
    deadline: Instant,
    allow_refusal_reset: bool,
) -> Result<(), ErrorCode> {
    match read_before_deadline(stream, &mut [0], deadline) {
        Ok(0) => Ok(()),
        Ok(_) => Err(ErrorCode::MalformedRequest),
        Err(error) if allow_refusal_reset && error.kind() == io::ErrorKind::ConnectionReset => {
            Ok(())
        }
        Err(error) => Err(classify_read_error(error)),
    }
}

/// Fill a declared part of the frame. EOF is valid only after both parts.
fn read_until(
    stream: &mut UnixStream,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> Result<(), ErrorCode> {
    while !buffer.is_empty() {
        let count = read_before_deadline(stream, buffer, deadline).map_err(classify_read_error)?;
        if count == 0 {
            return Err(ErrorCode::TruncatedFrame);
        }
        buffer = &mut buffer[count..];
    }
    Ok(())
}

/// Read bytes or EOF with the original exchange deadline across short reads
/// and interruptions. The caller decides whether EOF is expected here.
fn read_before_deadline(
    stream: &mut UnixStream,
    buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Collapse transport details to the protocol's bounded read outcomes.
fn classify_read_error(error: io::Error) -> ErrorCode {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ErrorCode::ReadTimeout,
        _ => ErrorCode::TruncatedFrame,
    }
}

/// Complete the reply direction even when the listener still holds a control
/// descriptor for this connection.
fn send_response(stream: &mut UnixStream, response: Response) {
    if stream.set_write_timeout(Some(TIMEOUT)).is_ok() {
        let _ = write_frame(stream, &response);
    }
    let _ = stream.shutdown(Shutdown::Write);
}

fn write_frame(stream: &mut UnixStream, message: &impl Serialize) -> io::Result<()> {
    let mut frame = vec![0; 4];
    serde_json::to_writer(&mut frame, message)?;
    let length = frame.len() - 4;
    if length > MAX_FRAME {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    frame[..4].copy_from_slice(&(length as u32).to_be_bytes());
    write_all_without_sigpipe(stream, &frame)
}

/// Writes every byte of `buffer`, reporting a closed peer as `BrokenPipe`
/// instead of raising SIGPIPE. Vaultkeeper is embedded in hosts that may not
/// ignore SIGPIPE, so a client that hangs up must never kill the host.
fn write_all_without_sigpipe(stream: &UnixStream, mut buffer: &[u8]) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const FLAGS: libc::c_int = 0;
    while !buffer.is_empty() {
        // SAFETY: The descriptor is live and the pointer and length describe `buffer`.
        let written = unsafe {
            libc::send(
                stream.as_raw_fd(),
                buffer.as_ptr().cast(),
                buffer.len(),
                FLAGS,
            )
        };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        buffer = &buffer[written as usize..];
    }
    Ok(())
}

/// Send one request and read one reply.
///
/// Daemon error replies return `io::ErrorKind::Other` with the error code
/// as the message. A full listener backlog is subject to a connect timeout.
/// Malformed, truncated or mismatched replies fail with `InvalidData` when
/// the request write succeeded.
///
/// This helper does not authenticate the server. Use it only for hello and
/// status until server authentication is added for sensitive requests.
/// SO_PEERCRED identifies the connector at connect time. Its UID does not
/// establish who sent an individual request.
pub fn exchange(path: &Path, request: &Request) -> io::Result<Response> {
    let address = SockAddr::unix(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let connect_deadline = Instant::now() + TIMEOUT;
    loop {
        match socket.connect(&address) {
            Ok(()) => break,
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted
                    && Instant::now() < connect_deadline => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "daemon connect timed out",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    let mut stream = UnixStream::from(OwnedFd::from(socket));
    // An immediate rejection can arrive before the request has been written.
    let write_error =
        match write_frame(&mut stream, request).and_then(|()| stream.shutdown(Shutdown::Write)) {
            Ok(()) => None,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                ) =>
            {
                Some(error)
            }
            Err(error) => return Err(error),
        };
    let deadline = Instant::now() + TIMEOUT;
    let reply = read_frame(&mut stream, deadline).and_then(|body| {
        // Decoder diagnostics can include remote strings. Keep client errors
        // independent of the contents of an invalid reply.
        let response = wire_json::validate_object(&body)
            .and_then(|()| serde_json::from_slice(&body))
            .map_err(|_| ErrorCode::MalformedRequest)?;
        require_eof(
            &mut stream,
            deadline,
            matches!(response, Response::Error { .. }),
        )?;
        Ok(response)
    });
    let response = match reply {
        Ok(response) => response,
        Err(code) => {
            return Err(write_error.unwrap_or_else(|| match code {
                ErrorCode::ReadTimeout => io::Error::new(io::ErrorKind::TimedOut, "ReadTimeout"),
                ErrorCode::MalformedRequest => invalid_reply(),
                _ => io::Error::new(io::ErrorKind::InvalidData, format!("{code:?}")),
            }));
        }
    };
    match (&response, request) {
        (Response::Error { code }, _) => Err(io::Error::other(format!("{code:?}"))),
        (Response::Hello { version, .. }, Request::Hello { versions })
            if *version != 0 && versions.contains(version) =>
        {
            write_error.map_or(Ok(response), Err)
        }
        (Response::Status { .. }, Request::Status { .. }) => write_error.map_or(Ok(response), Err),
        _ => Err(invalid_reply()),
    }
}

/// Report invalid peer data without displaying any of it.
fn invalid_reply() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid keeper daemon reply. Check that the daemon and client support the same protocol",
    )
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests;
