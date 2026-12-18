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
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header) as usize;
    assert!(length <= MAX_FRAME);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn json(path: &Path, body: &[u8]) -> Response {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    raw(path, &frame)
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
fn refuses_wrong_uid_before_reading() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start_with_checker(&path, |_| Ok(effective_uid() ^ 1)).unwrap();
    assert_eq!(
        raw(&path, b""),
        Response::Error {
            code: ErrorCode::PeerDenied
        }
    );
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
fn sets_private_permissions() {
    let (_root, path) = endpoint();
    let _daemon = Daemon::start(&path).unwrap();
    assert_eq!(
        fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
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
    let daemon = Daemon::start_with_checker(&path, move |_| {
        let _ = accepted.send(());
        Ok(effective_uid())
    })
    .unwrap();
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
fn rejects_nonprivate_directory_and_nonsocket_entry() {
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
    let daemon = Daemon::start(&path).unwrap();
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

/// A non-owner must get `peerDenied` even at the connection limit, so capacity
/// is not revealed to a caller that is not the owner.
#[test]
fn denies_non_owner_even_at_connection_limit() {
    let (_root, path) = endpoint();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let daemon = Daemon::start_with_checker(&path, move |_| {
        // The first `MAX_CONNECTIONS` peers are the owner; the next is not.
        if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= MAX_CONNECTIONS {
            return Ok(effective_uid() ^ 1);
        }
        Ok(effective_uid())
    })
    .unwrap();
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
    let daemon = Daemon::start_with_accept(&path, peer_uid, |_| {
        Err(io::Error::from_raw_os_error(libc::EBADF))
    })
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
