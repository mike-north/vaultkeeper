//! Linux socket conformance, including identity read from the real connector.

use super::process::Process;
use super::*;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use tempfile::{TempDir, tempdir_in};

fn endpoint() -> (TempDir, PathBuf) {
    let root = tempdir_in("/var/tmp").unwrap();
    let path = root.path().join("keeper/daemon.sock");
    (root, path)
}

fn raw(path: &Path, bytes: &[u8]) -> Response {
    let mut stream = UnixStream::connect(path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    if !bytes.is_empty() {
        stream.write_all(bytes).unwrap();
        if let Err(error) = stream.shutdown(Shutdown::Write) {
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        }
    }
    read_response(&mut stream)
}

fn read_response(stream: &mut UnixStream) -> Response {
    serde_json::from_slice(&read_wire_body(stream)).unwrap()
}

/// Decode the fixed framing independently of the production reader.
fn read_wire_body(stream: &mut UnixStream) -> Vec<u8> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header) as usize;
    assert!((1..=4096).contains(&length));
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    body
}

/// Form a frame from literal wire data without serializing a production type.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    frame
}

fn json(path: &Path, body: &[u8]) -> Response {
    raw(path, &frame(body))
}

#[test]
fn negotiates_version_and_reports_same_instance() {
    let (_root, path) = endpoint();
    let daemon = Daemon::start(&path).unwrap();
    let Response::Hello {
        version,
        daemon_version,
        instance_id,
    } = exchange(
        &path,
        &Request::Hello {
            versions: vec![2, 1],
        },
    )
    .unwrap()
    else {
        panic!("expected hello")
    };
    assert_eq!(version, 1);
    assert_eq!(daemon_version, env!("CARGO_PKG_VERSION"));
    assert!(
        matches!(exchange(&path, &Request::Status { version: 1 }).unwrap(),
        Response::Status { instance_id: id, .. } if id == instance_id)
    );
    for request in [
        Request::Hello { versions: vec![2] },
        Request::Status { version: 2 },
    ] {
        let error = exchange(&path, &request).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(error.to_string(), "UnsupportedVersion");
    }
    daemon.stop().unwrap();
    assert!(!path.exists());
}

#[test]
fn admits_a_different_uid_for_discovery() {
    let (_root, path) = endpoint();
    let _daemon = start_with_checker(&path, |mut peer| {
        peer.uid ^= 1;
        Ok(peer)
    });
    assert!(matches!(
        json(&path, br#"{"op":"status","version":1}"#),
        Response::Status { .. }
    ));
}

/// Override only the credential probe so the real Linux socket and process
/// readers still exercise admission and the accept-loop boundary.
struct CheckPeer<F>(F);

impl<F: Fn(Peer) -> io::Result<Peer> + Send + Sync> ProcessPlatform for CheckPeer<F> {
    fn peer(&self, stream: &UnixStream) -> io::Result<Peer> {
        (self.0)(KernelProcesses.peer(stream)?)
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        KernelProcesses.process(pid)
    }
}

fn start_with_checker(
    path: &Path,
    check: impl Fn(Peer) -> io::Result<Peer> + Send + Sync + 'static,
) -> Daemon {
    Daemon::start_with_accept(
        path,
        CheckPeer(check),
        current_pid(),
        |_| {},
        UnixListener::accept,
    )
    .unwrap()
    .0
}

#[test]
fn rejects_oversized_frame() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    assert_eq!(
        raw(&path, &4097_u32.to_be_bytes()),
        Response::Error {
            code: ErrorCode::FrameTooLarge
        }
    );
}

#[test]
fn rejects_truncated_frame() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    for frame in [&b"\0\0"[..], &b"\0\0\0\x02{"[..]] {
        assert_eq!(
            raw(&path, frame),
            Response::Error {
                code: ErrorCode::TruncatedFrame
            }
        );
    }
}

/// The length is a byte count. Exactly 4 KiB, including JSON whitespace,
/// fits in a frame. Short complete bodies fail JSON validation.
#[test]
fn frame_length_boundaries() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    for body in [b"".as_slice(), b"0", b"{"] {
        assert_eq!(json(&path, body), ErrorCode::MalformedRequest.response());
    }
    let mut body = br#"{"op":"status","version":1}"#.to_vec();
    body.resize(4096, b' ');
    assert!(matches!(json(&path, &body), Response::Status { .. }));
}

/// EOF delimits the exchange. An extra byte and a complete second frame each
/// invalidate the request, even when the first frame could have succeeded.
#[test]
fn rejects_bytes_after_request_frame() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    let status = frame(br#"{"op":"status","version":1}"#);
    for trailer in [b" ".as_slice(), &status] {
        let request = [status.as_slice(), trailer].concat();
        assert_eq!(raw(&path, &request), ErrorCode::MalformedRequest.response());
    }
}

/// A complete frame with the write side still open does not delimit a request.
/// The same deadline covers the header, body and required EOF.
#[test]
fn complete_request_without_half_close_times_out() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    let mut stream = UnixStream::connect(&path).unwrap();
    stream.set_read_timeout(Some(TIMEOUT * 3)).unwrap();
    stream
        .write_all(&frame(br#"{"op":"status","version":1}"#))
        .unwrap();
    assert_eq!(
        read_response(&mut stream),
        ErrorCode::ReadTimeout.response()
    );
}

/// Dispatch must validate the complete UTF-8 object even if the operation has
/// no schema on this daemon. Escaped member names compare by decoded text.
#[test]
fn unknown_operation_still_requires_an_unambiguous_object() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    for body in [
        b"{\"op\":\"challenge\",\"data\":\"\xff\"}".as_slice(),
        br#"["challenge"]"#,
        br#"{"op":"challenge","op":"status"}"#,
        br#"{"op":"challenge","future":{"id":1,"\u0069d":2}}"#,
        br#"{"op":"challenge","future":"\ud800"}"#,
        br#"{"op":"challenge"} {}"#,
    ] {
        assert_eq!(json(&path, body), ErrorCode::MalformedRequest.response());
    }
    assert_eq!(
        json(
            &path,
            br#"{"op":"challenge","version":1,"future":{"id":1}}"#
        ),
        ErrorCode::UnknownRequest.response()
    );
}

/// Arrays count toward the same depth bound as objects, including in metadata
/// an old daemon does not recognize.
#[test]
fn json_nesting_limit_includes_the_root_object() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    for (arrays, code) in [
        (31, ErrorCode::UnknownRequest),
        (32, ErrorCode::MalformedRequest),
    ] {
        let body = format!(
            r#"{{"op":"challenge","future":{}0{}}}"#,
            "[".repeat(arrays),
            "]".repeat(arrays)
        );
        assert_eq!(json(&path, body.as_bytes()), code.response());
    }
}

/// A rejected request emits exactly the refusal envelope, with no caller data.
#[test]
fn wire_refusals_contain_only_their_code() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    for (body, code) in [
        (br#"{"op":"private-marker"}"#.as_slice(), "unknownRequest"),
        (br#"{"op":"error","code":"busy"}"#, "unknownRequest"),
        (
            br#"{"op":"status","version":"private-marker"}"#,
            "malformedRequest",
        ),
        (br#"{"op":"status","version":2}"#, "unsupportedVersion"),
    ] {
        let mut stream = UnixStream::connect(&path).unwrap();
        stream.set_read_timeout(Some(TIMEOUT * 3)).unwrap();
        stream.write_all(&frame(body)).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let reply: serde_json::Value =
            serde_json::from_slice(&read_wire_body(&mut stream)).unwrap();
        assert_eq!(reply, serde_json::json!({"op": "error", "code": code}));
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    }
}

/// Discovery uses integer version identifiers and carries no session state.
#[test]
fn version_offers_and_standalone_status() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    assert!(matches!(
        json(&path, br#"{"op":"status","version":1}"#),
        Response::Status { .. }
    ));
    for body in [
        br#"{"op":"status","version":-1}"#.as_slice(),
        br#"{"op":"status","version":4294967296}"#,
        br#"{"op":"status","version":1.0}"#,
        br#"{"op":"status","version":1e0}"#,
        br#"{"op":"status","version":"1"}"#,
        br#"{"op":"status","version":1,"version":2}"#,
        br#"{"op":"hello","versions":[1,"2"]}"#,
    ] {
        assert_eq!(json(&path, body), ErrorCode::MalformedRequest.response());
    }
    for body in [
        br#"{"op":"hello","versions":[]}"#.as_slice(),
        br#"{"op":"hello","versions":[0,4294967295]}"#,
        br#"{"op":"status","version":0}"#,
    ] {
        assert_eq!(json(&path, body), ErrorCode::UnsupportedVersion.response());
    }
    assert!(matches!(
        json(&path, br#"{"op":"hello","versions":[4294967295,1,1]}"#),
        Response::Hello { version: 1, .. }
    ));
}

/// Use a stub peer to exercise the actual client entry point with reply bytes
/// a different daemon implementation could send.
fn exchange_with_reply(request: &Request, reply: &[u8]) -> io::Result<Response> {
    let (root, _) = endpoint();
    let path = root.path().join("stub.sock");
    let listener = UnixListener::bind(&path).unwrap();
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(TIMEOUT * 3)).unwrap();
            read_wire_body(&mut stream);
            stream.write_all(reply).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
        });
        let result = exchange(&path, request);
        peer.join().unwrap();
        result
    })
}

/// An unoffered selection or a reply for another operation cannot negotiate
/// a session or stand in for the requested result.
#[test]
fn exchange_checks_reply_operation_and_selected_version() {
    let hello = Request::Hello { versions: vec![1] };
    let hello_with_zero = Request::Hello {
        versions: vec![0, 1],
    };
    let status = Request::Status { version: 1 };
    let hello_zero =
        frame(br#"{"op":"hello","version":0,"daemonVersion":"0.1.0","instanceId":"i"}"#);
    let hello_v2 = frame(br#"{"op":"hello","version":2,"daemonVersion":"0.1.0","instanceId":"i"}"#);
    let status_reply = frame(br#"{"op":"status","uptimeSeconds":0,"instanceId":"i"}"#);
    for (request, reply) in [
        (&hello, &hello_v2),
        (&hello_with_zero, &hello_zero),
        (&status, &hello_v2),
        (&hello, &status_reply),
    ] {
        assert_eq!(
            exchange_with_reply(request, reply).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

/// Older clients ignore well-formed additive reply fields and treat a new code
/// as a refusal. Request schemas stay strict independently of that rule.
#[test]
fn exchange_supports_additive_reply_metadata_and_codes() {
    let status = Request::Status { version: 1 };
    let reply =
        frame(br#"{"op":"status","uptimeSeconds":0,"instanceId":"i","future":{"flag":true}}"#);
    assert_eq!(
        exchange_with_reply(&status, &reply).unwrap(),
        Response::Status {
            uptime_seconds: 0,
            instance_id: "i".into(),
            audit_dropped: 0,
        }
    );
    let error_reply = frame(br#"{"op":"error","code":"challengeStale","retryAfterMs":500}"#);
    let error = exchange_with_reply(&status, &error_reply).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.to_string(), "Unknown");
}

/// A short or ambiguous reply cannot become success. Decode diagnostics can
/// contain peer-supplied strings and must stay out of the returned error.
#[test]
fn exchange_rejects_invalid_replies_without_peer_data() {
    let status = Request::Status { version: 1 };
    let good = frame(br#"{"op":"status","uptimeSeconds":0,"instanceId":"i"}"#);
    for reply in [
        &good[..2],
        &good[..good.len() - 1],
        &[good.as_slice(), b" "].concat(),
        &[good.as_slice(), &good].concat(),
        &frame(br#"{"op":"private-marker"}"#),
        &frame(br#"{"op":"status","uptimeSeconds":"private-marker","instanceId":"i"}"#),
        &frame(br#"{"op":"status","uptimeSeconds":0,"instanceId":"i","future":{"x":1,"x":2}}"#),
        &frame(br#"{"op":"error","code":{"busy":null}}"#),
        &frame(br#"{"op":"error","code":0}"#),
    ] {
        let error = exchange_with_reply(&status, reply).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("private-marker"));
    }
}

#[test]
fn recovers_stale_socket() {
    let (_root, path) = endpoint();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path.parent().unwrap())
        .unwrap();
    drop(UnixListener::bind(&path).unwrap());
    let _daemon = Daemon::start(&path).unwrap();
    assert!(matches!(
        exchange(&path, &Request::Status { version: 1 }).unwrap(),
        Response::Status { .. }
    ));
}

#[test]
fn refuses_live_socket() {
    let (_root, path) = endpoint();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path.parent().unwrap())
        .unwrap();
    let listener = UnixListener::bind(&path).unwrap();
    assert!(matches!(Daemon::start(&path), Err(error) if error.kind() == io::ErrorKind::AddrInUse));
    assert!(listener.accept().is_ok());
}

#[test]
fn endpoint_is_connectable_without_granting_other_users_directory_write_access() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    assert_eq!(
        fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
        0o711
    );
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o666);
}

#[test]
fn rejects_unknown_request_including_shutdown() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    assert_eq!(
        json(&path, br#"{"op":"shutdown","version":1}"#),
        Response::Error {
            code: ErrorCode::UnknownRequest
        }
    );
    assert!(matches!(
        exchange(&path, &Request::Status { version: 1 }).unwrap(),
        Response::Status { .. }
    ));
}

#[test]
fn idle_connection_does_not_block_status_or_shutdown() {
    let (_root, path) = endpoint();
    let (accepted, seen) = std::sync::mpsc::channel();
    let daemon = start_with_checker(&path, move |peer| {
        let _ = accepted.send(());
        Ok(peer)
    });
    let mut idle = UnixStream::connect(&path).unwrap();
    seen.recv_timeout(TIMEOUT).unwrap();
    assert!(matches!(
        exchange(&path, &Request::Status { version: 1 }).unwrap(),
        Response::Status { .. }
    ));
    daemon.stop().unwrap();
    match idle.read(&mut [0]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        result => panic!("expected the idle connection to close, got {result:?}"),
    }
}

#[test]
fn shutdown_unlinks_socket_in_renamed_directory() {
    let (root, path) = endpoint();
    let daemon = Daemon::start(&path).unwrap();
    let moved = root.path().join("moved");
    fs::rename(path.parent().unwrap(), &moved).unwrap();
    fs::create_dir(path.parent().unwrap()).unwrap();
    fs::write(&path, b"replacement").unwrap();

    daemon.stop().unwrap();
    assert!(!moved.join(path.file_name().unwrap()).exists());
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
}

#[test]
fn shutdown_reports_unlink_failure() {
    if effective_uid() == 0 {
        let _ = writeln!(
            io::stderr(),
            "skipped shutdown_reports_unlink_failure: root can unlink from a read-only directory"
        );
        return;
    }
    let (_root, path) = endpoint();
    let daemon = Daemon::start(&path).unwrap();
    let parent = path.parent().unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o500)).unwrap();
    let result = daemon.stop();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(path.exists());
}

#[test]
fn retries_transient_accept_errors() {
    for errno in [libc::EMFILE, libc::ECONNABORTED, libc::EINTR] {
        assert!(transient_accept_error(&io::Error::from_raw_os_error(errno)));
    }
    assert!(!transient_accept_error(&io::Error::from_raw_os_error(
        libc::EBADF
    )));
}

#[test]
fn rejects_second_daemon_on_same_path() {
    let (_root, path) = endpoint();
    let daemon = Daemon::start(&path).unwrap();
    assert!(
        matches!(Daemon::start(&path), Err(error) if error.kind() == io::ErrorKind::AddrInUse && error.to_string() == "daemon directory is locked")
    );
    daemon.stop().unwrap();
    Daemon::start(&path).unwrap().stop().unwrap();
}

#[test]
fn rejects_other_directory_modes_and_non_socket_entry() {
    let (_root, path) = endpoint();
    let directory = path.parent().unwrap();
    fs::create_dir(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(Daemon::start(&path), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
    );
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&path, b"keep").unwrap();
    assert!(
        matches!(Daemon::start(&path), Err(error) if error.kind() == io::ErrorKind::AlreadyExists)
    );
    assert_eq!(fs::read(&path).unwrap(), b"keep");
}

#[test]
fn replies_to_silent_client() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    assert_eq!(raw(&path, b""), ErrorCode::ReadTimeout.response());
}

#[test]
fn rejects_incomplete_and_extra_request_fields() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    for body in [
        br#"{"op":"status"}"#.as_slice(),
        br#"{"op":"status","version":1,"extra":false}"#,
    ] {
        assert_eq!(json(&path, body), ErrorCode::MalformedRequest.response());
    }
}

/// Opens `MAX_CONNECTIONS` silent connections. Each holds a worker blocked on
/// its read deadline, so the daemon is at its limit for about a second.
fn fill_connections(path: &Path) -> Vec<UnixStream> {
    (0..MAX_CONNECTIONS)
        .map(|_| UnixStream::connect(path).unwrap())
        .collect()
}

#[test]
fn replies_busy_at_connection_limit() {
    let (_root, path) = endpoint();
    let calls = std::sync::atomic::AtomicU32::new(0);
    let daemon = start_with_checker(&path, move |mut peer| {
        // Distinct peer UIDs exercise the global limit independently.
        peer.uid = calls.fetch_add(1, Ordering::Relaxed);
        Ok(peer)
    });
    let _clients = fill_connections(&path);
    assert_eq!(
        raw(&path, b""),
        serde_json::from_str(r#"{"op":"error","code":"busy"}"#).unwrap()
    );
    let error = exchange(&path, &Request::Status { version: 1 }).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.to_string(), "Busy");
    daemon.stop().unwrap();
}

/// A connection with unreadable credentials is refused before the cap check.
#[test]
fn checks_kernel_admission_before_the_connection_limit() {
    let (_root, path) = endpoint();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let daemon = start_with_checker(&path, move |mut peer| {
        let slot = calls.fetch_add(1, Ordering::Relaxed);
        if slot >= MAX_CONNECTIONS {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        peer.uid = slot as libc::uid_t;
        Ok(peer)
    });
    let _clients = fill_connections(&path);
    assert_eq!(raw(&path, b""), ErrorCode::PeerDenied.response());
    daemon.stop().unwrap();
}

#[test]
fn accepts_future_error_code() {
    assert_eq!(
        serde_json::from_str::<Response>(r#"{"op":"error","code":"futureCode"}"#).unwrap(),
        serde_json::from_str::<Response>(r#"{"op":"error","code":"unknown"}"#).unwrap()
    );
}

#[test]
fn exchange_times_out_when_listen_backlog_is_full() {
    let (_root, path) = endpoint();
    fs::create_dir(path.parent().unwrap()).unwrap();
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    let address = SockAddr::unix(&path).unwrap();
    listener.bind(&address).unwrap();
    listener.listen(0).unwrap();
    let _queued = UnixStream::connect(&path).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let client = thread::spawn(move || {
        let _ = tx.send(exchange(&path, &Request::Status { version: 1 }));
    });
    let result = rx.recv_timeout(TIMEOUT * 3);
    drop(listener);
    client.join().unwrap();
    let error = result.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "daemon connect timed out");
}

#[test]
fn wait_reports_fatal_accept_error() {
    let (_root, path) = endpoint();
    let (daemon, _) = Daemon::start_with_accept(
        &path,
        KernelProcesses,
        current_pid(),
        |_| {},
        |_| Err(io::Error::from_raw_os_error(libc::EBADF)),
    )
    .unwrap();
    assert!(!daemon.is_finished());
    let _client = UnixStream::connect(&path).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while !daemon.is_finished() {
        assert!(Instant::now() < deadline, "accept loop did not finish");
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(daemon.wait().unwrap_err().raw_os_error(), Some(libc::EBADF));
    assert!(!path.exists());
}

#[test]
fn linux_connectors_can_use_only_their_own_grant() {
    use serde_json::json;
    use std::process::{Command, Stdio};
    let (_root, path) = endpoint();
    let (_daemon, token) = Daemon::start_with_token(&path).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "daemon::tests::kernel_child_entry"])
        .env("VK_DAEMON_TEST_SOCKET", &path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    let issue =
        |pid| json!({"op":"token.issue","version":1,"token":token,"pid":pid,"ttlSeconds":10});
    let response = |body: serde_json::Value| json(&path, &serde_json::to_vec(&body).unwrap());
    assert_eq!(
        response(issue(current_pid())),
        ErrorCode::InvalidTokenTarget.response()
    );
    let Response::TokenIssue {
        token: child_token, ..
    } = response(issue(pid))
    else {
        panic!("expected a grant for the direct child");
    };
    let mut stdin = child.stdin.take().unwrap();
    serde_json::to_writer(&mut stdin, &[token, child_token]).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn kernel_child_entry() {
    let Some(path) = std::env::var_os("VK_DAEMON_TEST_SOCKET") else {
        return;
    };
    let [copied, own]: [DaemonToken; 2] = serde_json::from_reader(io::stdin().lock()).unwrap();
    let path = Path::new(&path);
    let list = |token| Request::TokenList {
        version: 1,
        token: Some(token),
        after_id: None,
    };
    let send = |request| json(path, &serde_json::to_vec(&request).unwrap());
    assert_eq!(send(list(copied)), ErrorCode::BindingMismatch.response());
    assert!(matches!(send(list(own)), Response::TokenList { .. }));
}

#[test]
fn rejects_overlong_descriptor_relative_path() {
    let directory = tempfile::Builder::new()
        .prefix("")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("s".repeat(94));
    assert!(SockAddr::unix(&path).is_ok());
    assert!(
        matches!(Daemon::start(&path), Err(error) if error.kind() == io::ErrorKind::InvalidInput && error.to_string() == "descriptor-relative socket path is too long")
    );
}

/// Writing to a peer that has hung up must fail with `BrokenPipe` and must not
/// raise SIGPIPE, which would kill a host that does not ignore it.
#[test]
fn writing_to_a_closed_peer_does_not_raise_sigpipe() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RAISED: AtomicBool = AtomicBool::new(false);
    extern "C" fn note(_: libc::c_int) {
        RAISED.store(true, Ordering::SeqCst);
    }
    // SAFETY: `note` only stores to an atomic, which is async-signal-safe.
    let previous = unsafe { libc::signal(libc::SIGPIPE, note as *const () as libc::sighandler_t) };
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    drop(theirs);
    let error = write_frame(&mut ours, &Request::Status { version: 1 }).unwrap_err();
    // SAFETY: Restores the handler this test replaced.
    unsafe { libc::signal(libc::SIGPIPE, previous) };
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(!RAISED.load(Ordering::SeqCst), "SIGPIPE was raised");
}
