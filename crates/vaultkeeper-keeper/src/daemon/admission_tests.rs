//! Daemon admission contract with kernel facts supplied by a test double.

use super::process::{Binding, Generation, Process};
use super::*;
use std::io::Write;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc;

/// The connector's UID deliberately differs from the daemon owner's UID.
struct FakeProcesses {
    connector: Arc<AtomicI32>,
    uid: Arc<AtomicU32>,
    child_start: Arc<AtomicU64>,
}

const PARENT: libc::pid_t = 110;
const CHILD: libc::pid_t = 120;
const UNRELATED: libc::pid_t = 130;

impl ProcessPlatform for FakeProcesses {
    fn peer(&self, _: &UnixStream) -> io::Result<Peer> {
        Ok(Peer {
            pid: self.connector.load(Ordering::Relaxed),
            uid: self.uid.load(Ordering::Relaxed),
            generation: Generation::Sampled,
        })
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        let (parent, start) = match pid {
            PARENT => (1, 1),
            CHILD => (PARENT, self.child_start.load(Ordering::Relaxed)),
            UNRELATED => (1, 3),
            pid if pid >= PARENT * 8 => (pid / 8, pid as u64),
            _ => return Err(io::ErrorKind::NotFound.into()),
        };
        Ok(Process {
            parent,
            binding: Binding {
                pid,
                start,
                executable: Some("/fixture/tool".into()),
                generation: Generation::Sampled,
            },
        })
    }
}

/// Supply distinct child processes for quota, pagination and delegation tests.
fn child_of(parent: libc::pid_t, index: libc::pid_t) -> libc::pid_t {
    parent * 8 + index
}

/// Exchange literal v1 envelopes and inspect the response without printing credentials.
fn request(path: &Path, body: serde_json::Value) -> serde_json::Value {
    let mut stream = UnixStream::connect(path).unwrap();
    let body = serde_json::to_vec(&body).unwrap();
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&body).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    serde_json::from_slice(&read_frame(&mut stream, Instant::now() + TIMEOUT).unwrap()).unwrap()
}

#[test]
fn issues_only_to_direct_children_and_authenticates_the_kernel_connector() {
    use serde_json::json;

    let root = tempfile::tempdir_in("/tmp").unwrap();
    let path = root.path().join("keeper/socket");
    let connector = Arc::new(AtomicI32::new(PARENT));
    let child_start = Arc::new(AtomicU64::new(2));
    let (log, audit) = mpsc::channel();
    let (daemon, initial) = Daemon::start_with_accept(
        &path,
        FakeProcesses {
            connector: Arc::clone(&connector),
            child_start: Arc::clone(&child_start),
            ..FakeProcesses::registry_fixture()
        },
        PARENT,
        move |event| {
            log.send(event).unwrap();
        },
        UnixListener::accept,
    )
    .unwrap();
    let encoded = serde_json::to_value(&initial).unwrap();
    let list = |token| json!({"op":"token.list","version":1,"token":token});
    let error = |code| json!({"op":"error","code":code});

    assert_eq!(
        request(&path, json!({"op":"status","version":1}))["op"],
        "status"
    );
    assert_eq!(
        request(&path, json!({"op":"token.list","version":1})),
        error("unauthenticated")
    );
    assert_eq!(
        request(&path, list(json!("A".repeat(43)))),
        error("unauthenticated")
    );
    assert_eq!(
        request(
            &path,
            json!({"op":"token.issue","version":1,"token":encoded,
                                    "pid":UNRELATED,"ttlSeconds":60})
        ),
        error("invalidTokenTarget")
    );
    let child = request(
        &path,
        json!({"op":"token.issue","version":1,"token":encoded,
                                       "pid":CHILD,"ttlSeconds":60}),
    );
    assert_eq!(child["op"], "token.issue");
    let child_token = child["token"].clone();
    let child_id = child["id"].clone();
    let listing = request(&path, list(encoded.clone()));
    assert_eq!(listing["tokens"][1]["id"], child_id);
    assert_eq!(
        listing["tokens"][1]["binding"],
        json!({"pid":CHILD,"startTime":2,"executable":"/fixture/tool"})
    );
    assert!(!listing.to_string().contains(encoded.as_str().unwrap()));
    assert!(!listing.to_string().contains(child_token.as_str().unwrap()));

    assert_eq!(
        request(&path, list(child_token.clone())),
        error("bindingMismatch")
    );
    for code in [
        ErrorCode::Unauthenticated,
        ErrorCode::Unauthenticated,
        ErrorCode::InvalidTokenTarget,
    ] {
        assert_eq!(audit.recv_timeout(TIMEOUT).unwrap().code, code);
    }
    let denial = audit.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(denial.code, ErrorCode::BindingMismatch);
    assert_eq!(denial.pid, Some(PARENT));
    assert_eq!(denial.uid, Some(effective_uid() ^ 1));
    assert!(!format!("{denial:?}").contains(child_token.as_str().unwrap()));

    connector.store(CHILD, Ordering::Relaxed);
    let child_listing = request(&path, list(child_token.clone()));
    assert_eq!(child_listing["op"], "token.list");
    assert_eq!(child_listing["tokens"].as_array().unwrap().len(), 1);
    assert_eq!(
        request(
            &path,
            json!({"op":"token.revoke","version":1,"token":child_token,"id":1})
        ),
        error("tokenNotFound")
    );
    child_start.store(3, Ordering::Relaxed);
    assert_eq!(
        request(&path, list(child_token.clone())),
        error("bindingMismatch")
    );
    child_start.store(2, Ordering::Relaxed);

    connector.store(PARENT, Ordering::Relaxed);
    assert_eq!(
        request(
            &path,
            json!({"op":"token.revoke","version":1,"token":encoded,"id":child_id})
        )["op"],
        "token.revoke"
    );
    connector.store(CHILD, Ordering::Relaxed);
    assert_eq!(request(&path, list(child_token)), error("unauthenticated"));
    daemon.stop().unwrap();
    let restarted = Daemon::start(&path).unwrap();
    assert_eq!(request(&path, list(encoded)), error("unauthenticated"));
    restarted.stop().unwrap();
}

#[test]
fn expiry_is_exclusive_and_credentials_are_redacted_in_debug() {
    let platform = FakeProcesses {
        connector: Arc::new(AtomicI32::new(PARENT)),
        child_start: Arc::new(AtomicU64::new(2)),
        ..FakeProcesses::registry_fixture()
    };
    let binding = platform.process(PARENT).unwrap().binding;
    let now = Instant::now();
    let (mut registry, initial) = TokenRegistry::bootstrap(binding.clone()).unwrap();
    let request = Request::TokenIssue {
        version: 1,
        token: Some(initial.clone()),
        pid: CHILD,
        ttl_seconds: 2,
    };
    let reply = registry
        .execute(request, Some(&binding), &platform, now)
        .unwrap();
    let Response::TokenIssue { token, .. } = &reply else {
        panic!("expected issuance")
    };
    let encoded = serde_json::to_value(token).unwrap();
    assert_eq!(encoded.as_str().unwrap().len(), 43);
    let list = || Request::TokenList {
        version: 1,
        token: Some(token.clone()),
        after_id: None,
    };
    for diagnostic in [
        format!("{token:?}"),
        format!("{reply:?}"),
        format!("{:?}", list()),
    ] {
        assert!(!diagnostic.contains(encoded.as_str().unwrap()));
        assert!(diagnostic.contains("redacted"));
    }
    let child = platform.process(CHILD).unwrap().binding;
    assert!(
        registry
            .execute(
                list(),
                Some(&child),
                &platform,
                now + Duration::from_secs(1)
            )
            .is_ok()
    );
    assert_eq!(
        registry.execute(
            list(),
            Some(&child),
            &platform,
            now + Duration::from_secs(2)
        ),
        Err(ErrorCode::Unauthenticated)
    );
}

/// Exercise the real macOS credential and process probes on an unprivileged
/// launcher as well as testing authorization decisions with the fake above.
#[cfg(target_os = "macos")]
#[test]
fn native_launcher_can_use_its_returned_grant() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let path = root.path().join("keeper/socket");
    let (daemon, token) = Daemon::start_with_token(&path).unwrap();
    let response = exchange(
        &path,
        &Request::TokenList {
            version: 1,
            token: Some(token),
            after_id: None,
        },
    )
    .unwrap();
    let Response::TokenList { tokens, .. } = response else {
        panic!("expected grant metadata")
    };
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].binding.pid, current_pid());
    assert_ne!(tokens[0].binding.start_time, 0);
    assert!(tokens[0].binding.executable.is_some());
    daemon.stop().unwrap();
}

#[test]
fn list_pages_use_exclusive_cursors_and_stay_within_the_wire_budget() {
    let platform = FakeProcesses {
        connector: Arc::new(AtomicI32::new(PARENT)),
        child_start: Arc::new(AtomicU64::new(2)),
        ..FakeProcesses::registry_fixture()
    };
    let binding = platform.process(PARENT).unwrap().binding;
    let now = Instant::now();
    let (mut registry, token) = TokenRegistry::bootstrap(binding.clone()).unwrap();
    for id in 2..=5 {
        let response = registry
            .execute(
                Request::TokenIssue {
                    version: 1,
                    token: Some(token.clone()),
                    pid: child_of(PARENT, id as libc::pid_t),
                    ttl_seconds: 60,
                },
                Some(&binding),
                &platform,
                now,
            )
            .unwrap();
        assert!(matches!(response, Response::TokenIssue { id: actual, .. } if actual == id));
    }
    let mut after_id = None;
    for (expected_ids, expected_cursor) in [(&[1, 2, 3][..], Some(3)), (&[4, 5][..], None)] {
        let page = registry
            .execute(
                Request::TokenList {
                    version: 1,
                    token: Some(token.clone()),
                    after_id,
                },
                Some(&binding),
                &platform,
                now,
            )
            .unwrap();
        assert!(serde_json::to_vec(&page).unwrap().len() <= MAX_FRAME);
        let Response::TokenList {
            tokens,
            next_after_id,
        } = page
        else {
            panic!("expected a list page")
        };
        assert_eq!(
            tokens.iter().map(|info| info.id).collect::<Vec<_>>(),
            expected_ids
        );
        assert_eq!(next_after_id, expected_cursor);
        after_id = next_after_id;
    }
}

/// Construct a grant using the parent relationship supplied by the fixture.
fn issue(
    registry: &mut TokenRegistry,
    platform: &FakeProcesses,
    issuer_pid: libc::pid_t,
    issuer_token: &DaemonToken,
    target_pid: libc::pid_t,
    now: Instant,
) -> Result<(u32, DaemonToken), ErrorCode> {
    let peer = platform.process(issuer_pid).unwrap().binding;
    let Response::TokenIssue { id, token } = registry.execute(
        Request::TokenIssue {
            version: 1,
            token: Some(issuer_token.clone()),
            pid: target_pid,
            ttl_seconds: 60,
        },
        Some(&peer),
        platform,
        now,
    )?
    else {
        panic!("expected issuance");
    };
    Ok((id, token))
}

impl FakeProcesses {
    /// Registry-only tests pass a peer binding explicitly to isolate policy.
    fn registry_fixture() -> Self {
        Self {
            connector: Arc::new(AtomicI32::new(PARENT)),
            uid: Arc::new(AtomicU32::new(effective_uid() ^ 1)),
            child_start: Arc::new(AtomicU64::new(2)),
        }
    }
}

/// Model an old socket generation and a replacement process with the same
/// sampled PID, birth stamp and executable as the authenticated process.
struct RecycledPeer {
    socket_generation: Arc<AtomicU64>,
    process_generation: Arc<AtomicU64>,
    processes: FakeProcesses,
}

impl ProcessPlatform for RecycledPeer {
    fn peer(&self, stream: &UnixStream) -> io::Result<Peer> {
        let mut peer = self.processes.peer(stream)?;
        peer.generation = Generation::Fixture(self.socket_generation.load(Ordering::Relaxed));
        Ok(peer)
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        let mut process = self.processes.process(pid)?;
        process.binding.generation =
            Generation::Fixture(self.process_generation.load(Ordering::Relaxed));
        Ok(process)
    }
}

#[test]
fn refuses_a_peer_generation_that_ended_before_the_first_lookup() {
    use serde_json::json;

    let root = tempfile::tempdir_in("/tmp").unwrap();
    let path = root.path().join("keeper/socket");
    let socket_generation = Arc::new(AtomicU64::new(2));
    let process_generation = Arc::new(AtomicU64::new(2));
    let (daemon, token) = Daemon::start_with_accept(
        &path,
        RecycledPeer {
            socket_generation: Arc::clone(&socket_generation),
            process_generation: Arc::clone(&process_generation),
            processes: FakeProcesses::registry_fixture(),
        },
        PARENT,
        |_| {},
        UnixListener::accept,
    )
    .unwrap();
    let list = json!({"op":"token.list","version":1,"token":token});
    assert_eq!(request(&path, list.clone())["op"], "token.list");
    socket_generation.store(1, Ordering::Relaxed);
    assert_eq!(
        request(&path, list.clone()),
        json!({"op":"error","code":"bindingMismatch"})
    );
    socket_generation.store(3, Ordering::Relaxed);
    process_generation.store(3, Ordering::Relaxed);
    assert_eq!(
        request(&path, list),
        json!({"op":"error","code":"bindingMismatch"})
    );
    daemon.stop().unwrap();
}

#[test]
fn a_full_uid_leaves_capacity_for_other_uids_and_the_grant_holder() {
    use serde_json::json;

    let root = tempfile::tempdir_in("/tmp").unwrap();
    let path = root.path().join("keeper/socket");
    let processes = FakeProcesses::registry_fixture();
    let uid = Arc::clone(&processes.uid);
    let (daemon, token) =
        Daemon::start_with_accept(&path, processes, PARENT, |_| {}, UnixListener::accept).unwrap();
    let status = json!({"op":"status","version":1});
    let clients: Vec<_> = (0..4)
        .map(|_| UnixStream::connect(&path).unwrap())
        .collect();
    let mut excess = UnixStream::connect(&path).unwrap();
    let refusal = read_frame(&mut excess, Instant::now() + TIMEOUT).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&refusal).unwrap(),
        json!({"op":"error","code":"busy"})
    );
    uid.fetch_xor(2, Ordering::Relaxed);
    assert_eq!(request(&path, status)["op"], "status");
    uid.fetch_xor(4, Ordering::Relaxed);
    assert_eq!(
        request(&path, json!({"op":"token.list","version":1,"token":token}))["op"],
        "token.list"
    );
    drop(clients);
    daemon.stop().unwrap();
}

#[test]
fn blocked_audit_sink_cannot_delay_replies_or_shutdown() {
    use serde_json::json;

    let root = tempfile::tempdir_in("/tmp").unwrap();
    let path = root.path().join("keeper/socket");
    let (started, received) = mpsc::channel();
    let (release_sink, stall) = mpsc::channel::<()>();
    let stall = Mutex::new(stall);
    let (daemon, _) = Daemon::start_with_accept(
        &path,
        FakeProcesses::registry_fixture(),
        PARENT,
        move |_| {
            let _ = started.send(());
            let _ = stall.lock().unwrap().recv();
        },
        UnixListener::accept,
    )
    .unwrap();
    let release = release_sink;
    let refused = json!({"op":"token.list","version":1});
    let expected = json!({"op":"error","code":"unauthenticated"});
    assert_eq!(request(&path, refused.clone()), expected);
    received.recv_timeout(TIMEOUT).unwrap();
    for _ in 0..65 {
        assert_eq!(request(&path, refused.clone()), expected);
    }
    let status = request(&path, json!({"op":"status","version":1}));
    assert_eq!(status["auditDropped"], 1);
    let (stop, stopped) = mpsc::channel();
    let waiter = thread::spawn(move || stop.send(daemon.stop()).unwrap());
    let result = stopped.recv_timeout(TIMEOUT);
    drop(release);
    waiter.join().unwrap();
    result
        .expect("shutdown completed with audit output blocked")
        .unwrap();
}

#[test]
fn revocation_ends_the_entire_delegated_chain() {
    let platform = FakeProcesses::registry_fixture();
    let parent = platform.process(PARENT).unwrap().binding;
    let now = Instant::now();
    let (mut registry, initial) = TokenRegistry::bootstrap(parent.clone()).unwrap();
    let (child_id, child_token) =
        issue(&mut registry, &platform, PARENT, &initial, CHILD, now).unwrap();
    let grandchild = child_of(CHILD, 1);
    let (grandchild_id, grandchild_token) = issue(
        &mut registry,
        &platform,
        CHILD,
        &child_token,
        grandchild,
        now,
    )
    .unwrap();
    let later_generation = child_of(grandchild, 1);
    let (later_id, later_token) = issue(
        &mut registry,
        &platform,
        grandchild,
        &grandchild_token,
        later_generation,
        now,
    )
    .unwrap();

    assert_eq!(
        registry.execute(
            Request::TokenRevoke {
                version: 1,
                token: Some(initial.clone()),
                id: child_id
            },
            Some(&parent),
            &platform,
            now,
        ),
        Ok(Response::TokenRevoke { id: child_id })
    );
    let (replacement_id, _) =
        issue(&mut registry, &platform, PARENT, &initial, CHILD, now).unwrap();
    assert_ne!(replacement_id, child_id);

    for (pid, id, handle) in [
        (grandchild, grandchild_id, grandchild_token),
        (later_generation, later_id, later_token),
    ] {
        let peer = platform.process(pid).unwrap().binding;
        let operations = [
            Request::TokenIssue {
                version: 1,
                token: Some(handle.clone()),
                pid: child_of(pid, 1),
                ttl_seconds: 60,
            },
            Request::TokenList {
                version: 1,
                token: Some(handle.clone()),
                after_id: None,
            },
            Request::TokenRevoke {
                version: 1,
                token: Some(handle),
                id,
            },
        ];
        for operation in operations {
            assert_eq!(
                registry.execute(operation, Some(&peer), &platform, now),
                Err(ErrorCode::Unauthenticated)
            );
        }
    }
}

#[test]
fn delegation_limits_reserve_each_issuers_slots() {
    let platform = FakeProcesses::registry_fixture();
    let parent = platform.process(PARENT).unwrap().binding;
    let now = Instant::now();
    let (mut registry, initial) = TokenRegistry::bootstrap(parent.clone()).unwrap();
    let (child_id, child_token) =
        issue(&mut registry, &platform, PARENT, &initial, CHILD, now).unwrap();
    let duplicate = issue(&mut registry, &platform, PARENT, &initial, CHILD, now).unwrap_err();
    assert_eq!(
        serde_json::to_value(duplicate).unwrap(),
        "tokenAlreadyIssued"
    );
    assert!(
        duplicate
            .client_error()
            .to_string()
            .contains("Reuse the existing grant or revoke it")
    );

    // Fill the delegate's entire subtree while the launcher's other slots
    // remain unused. Depth is counted from the bootstrap grant.
    let mut generation = vec![(CHILD, child_token)];
    for depth in 1..=4 {
        let mut next = Vec::new();
        for (pid, token) in generation {
            if depth < 4 {
                for slot in 0..5 {
                    let target = child_of(pid, slot);
                    let (_, grant) =
                        issue(&mut registry, &platform, pid, &token, target, now).unwrap();
                    next.push((target, grant));
                }
            }
            let refusal =
                issue(&mut registry, &platform, pid, &token, child_of(pid, 5), now).unwrap_err();
            assert_eq!(serde_json::to_value(refusal).unwrap(), "tokenLimit");
        }
        generation = next;
    }
    for slot in 0..4 {
        issue(
            &mut registry,
            &platform,
            PARENT,
            &initial,
            child_of(PARENT, slot),
            now,
        )
        .unwrap();
    }
    let refusal = issue(
        &mut registry,
        &platform,
        PARENT,
        &initial,
        child_of(PARENT, 4),
        now,
    )
    .unwrap_err();
    assert_eq!(serde_json::to_value(refusal).unwrap(), "tokenLimit");
    assert!(
        refusal
            .client_error()
            .to_string()
            .contains("Revoke an unused direct grant or use a shorter delegation chain")
    );

    assert_eq!(
        registry.execute(
            Request::TokenRevoke {
                version: 1,
                token: Some(initial.clone()),
                id: child_id
            },
            Some(&parent),
            &platform,
            now,
        ),
        Ok(Response::TokenRevoke { id: child_id })
    );
    let (_, new_child) = issue(&mut registry, &platform, PARENT, &initial, CHILD, now).unwrap();
    issue(
        &mut registry,
        &platform,
        CHILD,
        &new_child,
        child_of(CHILD, 0),
        now,
    )
    .unwrap();
}

#[test]
fn all_request_refusals_audit_only_kernel_facts_and_code() {
    use serde_json::json;

    let root = tempfile::tempdir_in("/tmp").unwrap();
    let path = root.path().join("keeper/socket");
    let (log, audit) = mpsc::channel();
    let (daemon, token) = Daemon::start_with_accept(
        &path,
        FakeProcesses::registry_fixture(),
        PARENT,
        move |event| log.send(event).unwrap(),
        UnixListener::accept,
    )
    .unwrap();
    let encoded = serde_json::to_value(&token).unwrap();
    let refused = [
        (
            json!({"op":"token.list","version":1,"token":"malformed-token-marker"}),
            "malformedRequest",
        ),
        (
            json!({"op":"unknown-operation-marker","version":1,"token":encoded}),
            "unknownRequest",
        ),
        (
            json!({"op":"token.list","version":0,"token":encoded}),
            "unsupportedVersion",
        ),
    ];
    for (body, code) in refused {
        assert_eq!(request(&path, body), json!({"op":"error","code":code}));
        let event = audit
            .recv_timeout(TIMEOUT)
            .expect("every refusal has an audit record");
        assert_eq!(
            serde_json::to_value(event).unwrap(),
            json!({
                "event":"daemonAdmissionRefused", "pid":PARENT, "uid":effective_uid() ^ 1, "code":code
            })
        );
    }
    assert!(audit.try_recv().is_err());
    daemon.stop().unwrap();
}

/// An endpoint in a hermetic directory whose mode the caller chooses.
fn endpoint_with_mode(mode: u32) -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let directory = root.path().join("keeper");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(mode)).unwrap();
    (root, directory.join("d.sock"))
}

fn directory_mode(path: &Path) -> u32 {
    fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o7777
}

/// Spec 007: the directory is 0711 while serving and regains its earlier mode.
#[test]
fn stopping_restores_the_directory_mode_found_at_startup() {
    for original in [0o700, 0o711] {
        let (_root, path) = endpoint_with_mode(original);
        // The second start covers a directory a previous instance released.
        for _ in 0..2 {
            let daemon = Daemon::start(&path).unwrap();
            assert_eq!(directory_mode(&path), 0o711);
            daemon.stop().unwrap();
            assert_eq!(directory_mode(&path), original);
            assert!(!path.exists());
        }
        drop(Daemon::start(&path).unwrap());
        assert_eq!(directory_mode(&path), original);
    }
}

#[test]
fn stopping_leaves_a_directory_created_at_startup_private() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let path = root.path().join("keeper/d.sock");
    let daemon = Daemon::start(&path).unwrap();
    assert_eq!(directory_mode(&path), 0o711);
    daemon.stop().unwrap();
    assert_eq!(directory_mode(&path), 0o700);
}

/// Startup steps after binding can fail. They release the endpoint by drop.
#[test]
fn abandoning_a_bound_endpoint_restores_the_directory_mode() {
    let (_root, path) = endpoint_with_mode(0o700);
    let bound = bind(path.clone(), effective_uid()).unwrap();
    assert_eq!(directory_mode(&path), 0o711);
    drop(bound);
    assert_eq!(directory_mode(&path), 0o700);
    assert!(!path.exists());
}

#[test]
fn refused_startup_does_not_change_the_directory_mode() {
    let (_root, path) = endpoint_with_mode(0o700);
    fs::write(&path, b"keep").unwrap();
    assert!(matches!(
        Daemon::start(&path),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(directory_mode(&path), 0o700);
}

/// A second instance must not end the serving mode of the one holding the lock.
#[test]
fn refused_second_instance_keeps_the_serving_directory_mode() {
    let (_root, path) = endpoint_with_mode(0o700);
    let daemon = Daemon::start(&path).unwrap();
    assert!(matches!(
        Daemon::start(&path),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse
    ));
    assert_eq!(directory_mode(&path), 0o711);
    daemon.stop().unwrap();
    assert_eq!(directory_mode(&path), 0o700);
}

#[test]
fn directory_of_another_user_is_refused_unchanged() {
    let (_root, path) = endpoint_with_mode(0o700);
    // The directory belongs to this user, so any other expected owner differs.
    let error = bind(path.clone(), effective_uid().wrapping_add(1)).err();
    assert_eq!(
        error.map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    assert_eq!(directory_mode(&path), 0o700);
    assert!(!path.exists());
}

#[test]
fn directory_mode_is_restored_when_the_socket_cannot_be_removed() {
    let (_root, path) = endpoint_with_mode(0o700);
    let daemon = Daemon::start(&path).unwrap();
    // A replaced entry is not the daemon's to remove.
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"replacement").unwrap();
    assert_eq!(
        daemon.stop().unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    assert_eq!(directory_mode(&path), 0o700);
}

#[test]
fn stopping_keeps_a_directory_mode_changed_while_running() {
    let (_root, path) = endpoint_with_mode(0o700);
    let daemon = Daemon::start(&path).unwrap();
    let directory = path.parent().unwrap();
    // Owner write and search still allow the socket to be removed.
    fs::set_permissions(directory, fs::Permissions::from_mode(0o300)).unwrap();
    daemon.stop().unwrap();
    assert_eq!(directory_mode(&path), 0o300);
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
}

/// Restoration follows the opened directory rather than whatever has its name.
#[test]
fn stopping_restores_a_renamed_directory_and_not_its_replacement() {
    let (root, path) = endpoint_with_mode(0o700);
    let daemon = Daemon::start(&path).unwrap();
    let moved = root.path().join("moved");
    let directory = path.parent().unwrap();
    fs::rename(directory, &moved).unwrap();
    fs::create_dir(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o711)).unwrap();
    daemon.stop().unwrap();
    assert_eq!(fs::metadata(&moved).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(directory_mode(&path), 0o711);
}
