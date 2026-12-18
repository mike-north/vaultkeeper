use super::*;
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
    serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap()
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
    assert_eq!(
        exchange(&path, &Request::Hello { versions: vec![2] }).unwrap(),
        Response::Error {
            code: ErrorCode::UnsupportedVersion
        }
    );
    assert_eq!(
        exchange(&path, &Request::Status { version: 2 }).unwrap(),
        Response::Error {
            code: ErrorCode::UnsupportedVersion
        }
    );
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
    let (_root, path) = endpoint();
    let daemon = Daemon::start(&path).unwrap();
    let parent = path.parent().unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o500)).unwrap();
    let result = daemon.stop();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    if effective_uid() != 0 {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(path.exists());
    }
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
