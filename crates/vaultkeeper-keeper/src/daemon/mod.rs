//! Local keeper discovery and process-bound admission over a Unix stream socket.
//!
//! # Protocol v1
//!
//! Each direction carries one frame. Its four-byte unsigned big-endian
//! length counts the bytes in one UTF-8 JSON object, from 1 through 4096.
//! Whitespace within the frame is permitted. Objects have unique member names
//! after JSON unescaping. Maximum nesting depth is 32 objects or arrays,
//! counting the root object. These rules also apply to unrecognized fields.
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
//! Version identifiers are unsigned 32-bit JSON integers. Zero is unassigned.
//! Treat the offer as a set of versions the caller supports. The daemon selects
//! the highest mutual version or returns `unsupportedVersion` if there is none.
//! The `hello` request and the meaning of its reply are stable across versions.
//! `status` takes an explicit `version` and replies with `uptimeSeconds` (whole
//! seconds since start), `instanceId` (an opaque identifier regenerated at each
//! start), and `auditDropped` (the number of refusals the diagnostic queue
//! could not accept). Both operations are stateless discovery. Clients that already
//! speak v1 may send `status` directly. An instance identifier can change
//! between exchanges if the daemon restarts. Treat discovery data as unauthenticated.
//!
//! `token.issue`, `token.revoke` and `token.list` use `version: 1` and an
//! opaque `token` encoded as unpadded base64url. Issuance takes a direct child's
//! `pid` and positive `ttlSeconds`. The successful `token.issue` reply returns
//! the id and delivers the new grant's handle to the authenticated issuer
//! exactly once. No other operation returns a handle.
//! Revocation takes and returns an `id`. Listing returns live `tokens` with
//! ids, subjects and bindings. If present, pass `nextAfterId` as `afterId`
//! to continue. Each grant can list or revoke itself and grants it issued.
//! Revocation immediately ends the selected grant and its descendants.
//! Issuers have five direct slots and may issue at most one live grant per
//! child process instance. Four delegation steps are available after the
//! bootstrap grant. `tokenLimit` and `tokenAlreadyIssued` report these bounds.
//! A child receives its own credential from its parent through a private
//! channel after its final executable starts. The bootstrap credential is
//! delivered directly to the process calling [Daemon::start_with_token].
//!
//! Linux with `SO_PEERPIDFD` checks a descriptor for the process recorded by
//! the socket at connection setup against the live process binding. On macOS
//! `LOCAL_PEERTOKEN` reports the PID and generation of the process resolved
//! for the peer socket at query time. This is a query-time observation.
//! Where the kernel lacks the generation API, the fallback compares the PID,
//! sampled birth stamp and available executable observation at issue and
//! around the frame read. It detects changes in those observations. It cannot
//! distinguish instances with identical observations before the first lookup.
//! An executable change is detectable only with a readable executable path.
//! Keep each connected socket private to the process using its grant.
//!
//! Unknown operations receive `unknownRequest` if the envelope is well formed.
//! Known request schemas reject unknown members. Add functionality through new
//! operations or explicitly selected versions instead of changing the meaning
//! of existing requests. Clients ignore additional well-formed reply members.
//! The reserved reply operation `error` carries one machine-readable string `code`.
//! Unknown codes are refusals. Errors and diagnostics never echo request
//! data. `unauthenticated` covers absent, unknown and ended grants.
//! `bindingMismatch` means a live grant could not be tied to the connector.
//! Credential capture precedes both connection caps and reading a frame.
//! At most 16 connections may be active, with up to four per kernel peer UID.
//! A failed kernel credential probe uses `peerDenied`, and a reached cap uses
//! `busy`. Framing failures use `frameTooLarge`,
//! `truncatedFrame`, `readTimeout` and `malformedRequest`. The last also covers
//! invalid JSON and invalid fields for a known operation.
//! Refusal records contain the code and available kernel peer credentials.
//! A bounded queue hands them to the diagnostic writer. A full queue drops
//! new records and increments the counter published by `status`.
//!
//! This transport serves discovery and token management. A future signed operation can request a
//! challenge in a separate exchange. Optional members of a `hello` reply can
//! advertise future capabilities. Clients must explicitly opt into a persistent
//! mode before sending multiple frames. Existing single exchanges continue to
//! use the EOF and length rules above.

use serde::{Deserialize, Serialize};
use socket2::{Domain, SockAddr, Socket, Type};
use std::ffi::CString;
use std::fs::{self, File};
#[cfg(not(target_os = "macos"))]
use std::io::Read;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

mod process;
mod token;
mod wire_json;

use process::{KernelProcesses, Peer, ProcessPlatform};
use token::TokenRegistry;
pub use token::{DaemonToken, TokenBinding, TokenInfo};

/// Version supported by this daemon for each recognized operation.
const VERSION: u32 = 1;
/// Largest permitted JSON body, excluding the four-byte length.
const MAX_FRAME: usize = 4096;
const MAX_CONNECTIONS: usize = 16;
/// Keep one UID's concurrent connections within its share of the listener.
const MAX_CONNECTIONS_PER_UID: usize = 4;
/// Bound queued refusal records while one record is being written.
const AUDIT_QUEUE_CAPACITY: usize = 64;
const ACCEPT_BACKOFF_MS: libc::c_int = 10;
/// I/O budget for receiving one complete exchange in either direction.
const TIMEOUT: Duration = Duration::from_secs(1);

/// A single request on a fresh connection.
#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[non_exhaustive]
pub enum Request {
    /// Discover a mutually supported version and the responding instance.
    Hello { versions: Vec<u32> },
    /// Read the instance's uptime using an explicitly selected version.
    Status { version: u32 },
    /// Delegate a new grant to a direct child of the authenticated connector.
    #[serde(rename = "token.issue")]
    TokenIssue {
        version: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        token: Option<DaemonToken>,
        /// Direct child PID as seen by the keeper. The kernel validates it.
        pid: i32,
        /// Positive maximum lifetime, further limited by the issuer's grant.
        ttl_seconds: u32,
    },
    /// End a grant visible to the authenticated connector and its descendants.
    #[serde(rename = "token.revoke")]
    TokenRevoke {
        version: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        token: Option<DaemonToken>,
        id: u32,
    },
    /// Read a page of live grant metadata for the connector.
    #[serde(rename = "token.list")]
    TokenList {
        version: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        token: Option<DaemonToken>,
        /// Exclusive id cursor returned by the previous page.
        #[serde(skip_serializing_if = "Option::is_none")]
        after_id: Option<u32>,
    },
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
        /// Refusal records dropped by this daemon's diagnostic handoff.
        #[serde(default)]
        audit_dropped: u64,
    },
    /// Deliver the new grant's handle to the authenticated issuer one time.
    #[serde(rename = "token.issue")]
    TokenIssue { id: u32, token: DaemonToken },
    /// The identified grant and its descendants have ended.
    #[serde(rename = "token.revoke")]
    TokenRevoke { id: u32 },
    /// Live grant metadata, ordered by id and bounded by the v1 frame.
    #[serde(rename = "token.list")]
    TokenList {
        tokens: Vec<TokenInfo>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_after_id: Option<u32>,
    },
    /// Refusal independent of which operation was requested.
    Error {
        #[serde(deserialize_with = "deserialize_error_code")]
        code: ErrorCode,
    },
}

/// Machine-readable failures. Replies never echo request data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ErrorCode {
    /// The kernel did not supply usable connector credentials.
    PeerDenied,
    FrameTooLarge,
    TruncatedFrame,
    ReadTimeout,
    MalformedRequest,
    UnknownRequest,
    UnsupportedVersion,
    Busy,
    /// The request supplied no handle the keeper currently recognizes.
    Unauthenticated,
    /// The holder's kernel binding could not be verified.
    BindingMismatch,
    /// Issuance requires a live direct child PID and positive lifetime.
    InvalidTokenTarget,
    /// The caller has no live grant with this id in its management scope.
    TokenNotFound,
    /// The issuer already has a live grant for this child process.
    TokenAlreadyIssued,
    /// The issuer's direct slots or delegation depth are exhausted.
    TokenLimit,
    /// The keeper could not safely allocate or manage a grant.
    TokenUnavailable,
    /// Local fallback for an unrecognized refusal code.
    #[serde(other)]
    Unknown,
}

impl ErrorCode {
    fn response(self) -> Response {
        Response::Error { code: self }
    }

    /// Preserve discovery errors while giving new credential failures an
    /// explanation that cannot contain request data.
    fn client_error(&self) -> io::Error {
        let message = match self {
            Self::Unauthenticated => {
                "Unauthenticated: the daemon requires a live token. Obtain a new grant from the process that started the daemon."
            }
            Self::BindingMismatch => {
                "BindingMismatch: the daemon could not verify the process bound to this token. Request a grant for the current process."
            }
            Self::InvalidTokenTarget => {
                "InvalidTokenTarget: the daemon could not issue a grant with those terms. Use the live PID of a direct child and a positive lifetime."
            }
            Self::TokenNotFound => {
                "TokenNotFound: the grant is ended or outside your scope. List your grants and select a live id."
            }
            Self::TokenAlreadyIssued => {
                "TokenAlreadyIssued: this issuer already has a live grant for the child process. Reuse the existing grant or revoke it before issuing another."
            }
            Self::TokenLimit => {
                "TokenLimit: the daemon refused issuance because the direct grant or delegation depth limit was reached. Revoke an unused direct grant or use a shorter delegation chain."
            }
            Self::TokenUnavailable => {
                "TokenUnavailable: the daemon could not manage the grant because the registry or random source was unavailable. Retry, then restart the daemon if the failure persists."
            }
            _ => return io::Error::other(format!("{self:?}")),
        };
        io::Error::other(message)
    }
}

/// Admission records carry only kernel credentials and a stable refusal code.
#[derive(Debug, Serialize)]
struct AdmissionRefusal {
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<libc::pid_t>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<libc::uid_t>,
    code: ErrorCode,
}

/// The embedding process or service supervisor collects admission records
/// from stderr. A failed log write cannot turn a refusal into authorization.
fn audit_refusal(event: AdmissionRefusal) {
    let mut stderr = io::stderr().lock();
    if serde_json::to_writer(&mut stderr, &event).is_ok() {
        let _ = stderr.write_all(b"\n");
    }
}

/// Bounded handoff to a single diagnostic writer. Only the writer owns the
/// sink. Dropping the last sender lets it finish draining if the sink permits.
struct AdmissionAudit {
    pending: SyncSender<AdmissionRefusal>,
    dropped: AtomicU64,
}

impl AdmissionAudit {
    fn start(sink: impl Fn(AdmissionRefusal) + Send + 'static) -> io::Result<Self> {
        let (pending, receiver) = mpsc::sync_channel(AUDIT_QUEUE_CAPACITY);
        // The writer can wait on an externally owned sink. Shutdown drops
        // senders and never joins that writer.
        drop(
            thread::Builder::new()
                .name("vaultkeeper-daemon-audit".into())
                .spawn(move || {
                    for event in receiver {
                        sink(event);
                    }
                })?,
        );
        Ok(Self {
            pending,
            dropped: AtomicU64::new(0),
        })
    }

    /// A saturated or stopped sink loses diagnostics without delaying a reply.
    fn record(&self, event: AdmissionRefusal) {
        if self.pending.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Audit at the reply boundary so even framing and routing refusals use the
/// same record. A refusal can occur before credentials or a body are available.
fn send_admission_response(
    stream: &mut UnixStream,
    peer: Option<&Peer>,
    audit: &AdmissionAudit,
    response: Response,
) {
    if let Response::Error { code } = &response {
        audit.record(AdmissionRefusal {
            event: "daemonAdmissionRefused",
            pid: peer.map(|peer| peer.pid),
            uid: peer.map(|peer| peer.uid),
            code: *code,
        });
    }
    send_response(stream, response);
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

/// A connection holds one global slot and one slot for its kernel peer UID
/// until its exchange finishes. The control descriptor wakes reads at stop.
struct Connection {
    uid: libc::uid_t,
    control: UnixStream,
    worker: JoinHandle<()>,
}

impl Daemon {
    /// Start a discovery-only instance without retaining the bootstrap grant.
    /// See [Self::start_with_token] for the socket directory contract.
    pub fn start(path: &Path) -> io::Result<Self> {
        Self::start_with_token(path).map(|(daemon, _)| daemon)
    }

    /// Bind a socket and return the initial grant to the calling process.
    ///
    /// Use a dedicated endpoint directory. Its parent must exist and the
    /// ancestors must be controlled by trusted users. Other users can traverse
    /// the endpoint directory and connect when ancestor permissions allow.
    /// The directory has mode 0711 while the daemon runs. Stopping the daemon
    /// restores the mode the directory had before startup.
    /// Only the final directory is opened with `O_NOFOLLOW`.
    ///
    /// The launcher uses the returned grant in memory. For a CLI-launched
    /// child, wait for its final executable, issue a child grant, and pass
    /// it through a private pipe. Supports Linux and Android with procfs,
    /// and macOS.
    pub fn start_with_token(path: &Path) -> io::Result<(Self, DaemonToken)> {
        Self::start_with_accept(
            path,
            KernelProcesses,
            current_pid(),
            audit_refusal,
            UnixListener::accept,
        )
    }

    fn start_with_accept(
        path: &Path,
        processes: impl ProcessPlatform + 'static,
        launcher: libc::pid_t,
        audit: impl Fn(AdmissionRefusal) + Send + 'static,
        accept: impl Fn(&UnixListener) -> io::Result<(UnixStream, std::os::unix::net::SocketAddr)>
        + Send
        + 'static,
    ) -> io::Result<(Self, DaemonToken)> {
        let path = std::path::absolute(path)?;
        let binding = processes.process(launcher).map_err(|error| io::Error::new(error.kind(),
            "The daemon could not verify the launcher process. Start it on a supported system with process metadata available."
        ))?.binding;
        let (registry, initial) =
            TokenRegistry::bootstrap(binding).map_err(|code| code.client_error())?;
        let registry = Arc::new(Mutex::new(registry));
        let processes = Arc::new(processes);
        let uid = effective_uid();
        let (listener, endpoint) = bind(path, uid)?;
        let instance_id = uuid::Uuid::new_v4().to_string();
        let started = Instant::now();
        let (wake, shutdown) = UnixStream::pair()?;
        let audit = Arc::new(AdmissionAudit::start(audit)?);
        let worker = thread::Builder::new()
            .name("vaultkeeper-daemon".into())
            .spawn(move || {
                let instance_id: Arc<str> = instance_id.into();
                let mut connections = Vec::<Connection>::new();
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
                        connections.retain(|connection| !connection.worker.is_finished());
                        match accept(&listener) {
                            Ok((mut stream, _)) => {
                                let peer = match processes.peer(&stream) {
                                    Ok(peer) => peer,
                                    Err(_) => {
                                        send_admission_response(
                                            &mut stream,
                                            None,
                                            audit.as_ref(),
                                            ErrorCode::PeerDenied.response(),
                                        );
                                        continue;
                                    }
                                };
                                let uid = peer.uid;
                                if connections.len() >= MAX_CONNECTIONS
                                    || connections
                                        .iter()
                                        .filter(|connection| connection.uid == uid)
                                        .count()
                                        >= MAX_CONNECTIONS_PER_UID
                                {
                                    send_admission_response(
                                        &mut stream,
                                        Some(&peer),
                                        audit.as_ref(),
                                        ErrorCode::Busy.response(),
                                    );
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
                                let registry = Arc::clone(&registry);
                                let processes = Arc::clone(&processes);
                                let audit = Arc::clone(&audit);
                                match thread::Builder::new().spawn(move || {
                                    let response = respond(
                                        &mut stream,
                                        &instance_id,
                                        started,
                                        &peer,
                                        processes.as_ref(),
                                        &registry,
                                        &audit,
                                    );
                                    send_admission_response(
                                        &mut stream,
                                        Some(&peer),
                                        audit.as_ref(),
                                        response,
                                    );
                                }) {
                                    Ok(worker) => connections.push(Connection {
                                        uid,
                                        control,
                                        worker,
                                    }),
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
                for connection in &connections {
                    let _ = connection.control.shutdown(Shutdown::Both);
                }
                for connection in connections {
                    let _ = connection.worker.join();
                }
                let cleanup = endpoint.cleanup();
                result.and(cleanup)
            })?;
        Ok((
            Self {
                wake,
                worker: Some(worker),
            },
            initial,
        ))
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

/// Permission bits compared and applied for the endpoint directory.
const MODE_BITS: u32 = 0o7777;
/// Lets other users reach the socket by name without listing or changing entries.
const TRAVERSABLE_DIRECTORY: u32 = 0o711;

/// The bound socket and the directory state that lasts only as long as it does.
/// Both are released by [Endpoint::cleanup], or by drop when startup fails.
/// The open directory holds the instance lock until that release is complete.
struct Endpoint {
    directory: File,
    name: CString,
    uid: libc::uid_t,
    identity: Option<(libc::dev_t, libc::ino_t)>,
    /// Mode to put back at release. Present only while this endpoint's own
    /// change to the directory is in effect.
    original_mode: Option<u32>,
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

    /// Give the directory its serving mode for the lifetime of this endpoint.
    /// The mode is read under the instance lock, so it cannot be one that
    /// another instance is about to restore.
    fn open_traversal(&mut self) -> io::Result<()> {
        let original = checked_directory_mode(&self.directory, self.uid)?;
        if original != TRAVERSABLE_DIRECTORY {
            self.directory
                .set_permissions(fs::Permissions::from_mode(TRAVERSABLE_DIRECTORY))?;
            self.original_mode = Some(original);
        }
        Ok(())
    }

    /// Undo [Endpoint::open_traversal]. A directory whose owner or mode was
    /// changed by someone else in the meantime keeps that newer state.
    fn restore_directory_mode(&mut self) -> io::Result<()> {
        let Some(original) = self.original_mode.take() else {
            return Ok(());
        };
        let meta = self.directory.metadata()?;
        if meta.uid() != self.uid || meta.mode() & MODE_BITS != TRAVERSABLE_DIRECTORY {
            return Ok(());
        }
        self.directory
            .set_permissions(fs::Permissions::from_mode(original))
    }

    /// Remove the socket and restore the directory. Each step runs even if the
    /// other fails, and the first error is returned.
    fn release(&mut self) -> io::Result<()> {
        let unlinked = self
            .identity
            .take()
            .map_or(Ok(()), |identity| self.unlink(identity));
        unlinked.and(self.restore_directory_mode())
    }

    fn cleanup(mut self) -> io::Result<()> {
        self.release()
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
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
    fs::set_permissions(descriptor_path(&socket), fs::Permissions::from_mode(0o666))
}

#[cfg(target_os = "macos")]
fn set_socket_mode(endpoint: &Endpoint) -> io::Result<()> {
    if endpoint.identity != Some(endpoint.socket_identity()?) {
        return Err(io::ErrorKind::AddrInUse.into());
    }
    // SAFETY: The directory is open, and the name is NUL-terminated.
    if unsafe {
        libc::fchmodat(
            endpoint.directory.as_raw_fd(),
            endpoint.name.as_ptr(),
            0o666,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn set_socket_mode(_: &Endpoint) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Read the endpoint directory's mode, accepting only a directory that belongs
/// to the daemon user and has one of the two supported modes.
fn checked_directory_mode(directory: &File, uid: libc::uid_t) -> io::Result<u32> {
    let meta = directory.metadata()?;
    let mode = meta.mode() & MODE_BITS;
    if meta.uid() != uid || !matches!(mode, 0o700 | TRAVERSABLE_DIRECTORY) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The daemon cannot bind in this socket directory. Use a dedicated directory owned by the daemon user with mode 0700 or 0711.",
        ));
    }
    Ok(mode)
}

fn bind(path: PathBuf, uid: libc::uid_t) -> io::Result<(UnixListener, Endpoint)> {
    if !cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos"
    )) {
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
    checked_directory_mode(&directory, uid)?;
    // SAFETY: The open directory descriptor remains valid throughout the call.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(io::ErrorKind::AddrInUse, "daemon directory is locked")
        } else {
            error
        });
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let anchored_path = descriptor_path(&directory).join(name);
    // Darwin bind resolves a pathname. The launcher must keep trusted
    // ancestors stable during startup. Cleanup still uses the directory fd.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let anchored_path = path.clone();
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
        original_mode: None,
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
    // Open traversal only after a dedicated, owner-controlled endpoint is
    // ready. The socket name remains under the daemon owner's write control.
    endpoint.open_traversal()?;
    Ok((listener, endpoint))
}

fn effective_uid() -> libc::uid_t {
    // SAFETY: geteuid takes no arguments.
    unsafe { libc::geteuid() }
}

fn current_pid() -> libc::pid_t {
    // SAFETY: getpid takes no arguments.
    unsafe { libc::getpid() }
}

/// Dispatch only after the connection has supplied one complete request.
fn respond(
    stream: &mut UnixStream,
    instance_id: &str,
    started: Instant,
    peer: &Peer,
    processes: &dyn ProcessPlatform,
    registry: &Mutex<TokenRegistry>,
    audit: &AdmissionAudit,
) -> Response {
    let deadline = Instant::now() + TIMEOUT;
    // Sample process metadata around the read for the PID returned by the
    // kernel peer probe before the cap check.
    let accepted = processes.peer_binding(peer).ok();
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
        if !matches!(
            envelope.op.as_ref(),
            "hello" | "status" | "token.issue" | "token.revoke" | "token.list"
        ) {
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
            audit_dropped: audit.dropped.load(Ordering::Relaxed),
        },
        Request::Hello { .. } | Request::Status { .. } => ErrorCode::UnsupportedVersion.response(),
        request => {
            let binding = accepted.filter(|before| {
                processes
                    .peer_binding(peer)
                    .is_ok_and(|current| current.matches(before))
            });
            registry
                .lock()
                .map_err(|_| ErrorCode::TokenUnavailable)
                .and_then(|mut registry| {
                    registry.execute(request, binding.as_ref(), processes, Instant::now())
                })
                .unwrap_or_else(ErrorCode::response)
        }
    }
}

/// Read the declared frame without allocating for lengths outside the wire cap.
fn read_frame(stream: &mut UnixStream, deadline: Instant) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    let mut header = [0; 4];
    read_until(stream, &mut header, deadline)?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME {
        return Err(ErrorCode::FrameTooLarge);
    }
    if length == 0 {
        return Err(ErrorCode::MalformedRequest);
    }
    let mut body = Zeroizing::new(vec![0; length]);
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
#[cfg(not(target_os = "macos"))]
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

/// Darwin can reject subsecond SO_RCVTIMEO values. Poll against the same
/// absolute deadline and use a nonblocking read after the readiness signal.
#[cfg(target_os = "macos")]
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
        let mut descriptor = poll_descriptor(stream);
        let milliseconds = remaining.as_nanos().div_ceil(1_000_000) as libc::c_int;
        // SAFETY: The pollfd points to the live socket and is writable.
        let ready = unsafe { libc::poll(&mut descriptor, 1, milliseconds) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 || Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // SAFETY: The descriptor is live and the buffer covers all bytes
        // recv is allowed to write.
        let count = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if count >= 0 {
            return Ok(count as usize);
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Err(error);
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
    let mut frame = Zeroizing::new(vec![0; 4]);
    serde_json::to_writer(&mut *frame, message)?;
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
    #[cfg(target_os = "macos")]
    socket2::SockRef::from(stream).set_nosigpipe(true)?;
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
/// Send credentials only to an endpoint under trusted path ownership.
/// Linux and Android report credentials captured at connection setup. macOS
/// queries an audit token for the process associated with the peer socket at
/// the time of the query. Keep the connected socket private to the process
/// using its grant.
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
        (Response::Error { code }, _) => Err(code.client_error()),
        (Response::Hello { version, .. }, Request::Hello { versions })
            if *version != 0 && versions.contains(version) =>
        {
            write_error.map_or(Ok(response), Err)
        }
        (Response::Status { .. }, Request::Status { .. }) => write_error.map_or(Ok(response), Err),
        (Response::TokenIssue { .. }, Request::TokenIssue { .. })
        | (Response::TokenList { .. }, Request::TokenList { .. }) => {
            write_error.map_or(Ok(response), Err)
        }
        (Response::TokenRevoke { id, .. }, Request::TokenRevoke { id: target, .. })
            if id == target =>
        {
            write_error.map_or(Ok(response), Err)
        }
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

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_os = "macos")
))]
mod admission_tests;
