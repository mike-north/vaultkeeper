//! Daemon admission contract with kernel facts supplied by a test double.

use super::process::{Binding, Process};
use super::*;
use std::io::Write;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::mpsc;

/// The connector's UID deliberately differs from the daemon owner's UID.
struct FakeProcesses {
    connector: Arc<AtomicI32>,
    child_start: Arc<AtomicU64>,
}

const PARENT: libc::pid_t = 110;
const CHILD: libc::pid_t = 120;
const UNRELATED: libc::pid_t = 130;

impl ProcessPlatform for FakeProcesses {
    fn peer(&self, _: &UnixStream) -> io::Result<Peer> {
        Ok(Peer {
            pid: self.connector.load(Ordering::Relaxed),
            uid: effective_uid() ^ 1,
        })
    }

    fn process(&self, pid: libc::pid_t) -> io::Result<Process> {
        let (parent, start) = match pid {
            PARENT => (1, 1),
            CHILD => (PARENT, self.child_start.load(Ordering::Relaxed)),
            UNRELATED => (1, 3),
            _ => return Err(io::ErrorKind::NotFound.into()),
        };
        Ok(Process {
            parent,
            binding: Binding {
                pid,
                start,
                executable: Some("/fixture/tool".into()),
            },
        })
    }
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
    let denial = audit.try_iter().last().unwrap();
    assert_eq!(denial.code, ErrorCode::BindingMismatch);
    assert_eq!(denial.pid, PARENT);
    assert_eq!(denial.uid, effective_uid() ^ 1);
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
                    pid: CHILD,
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
