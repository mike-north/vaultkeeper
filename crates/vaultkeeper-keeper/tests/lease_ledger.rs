//! The lease ledger's budget, lifecycle, and reservation contract.

use std::sync::{Arc, Barrier};
use std::thread;
use vaultkeeper_keeper::lease::{Lease, LeaseError, LeaseLedger, LeaseState};

fn lease() -> Lease {
    Lease {
        subject: "actor".into(),
        asset: "secret".into(),
        operation: "reveal".into(),
        expires_at: 10,
        use_limit: 1,
        issued_under: vec![1],
        policy: vec![2],
    }
}

#[test]
fn missing_expired_and_restarted_records_cannot_reserve() {
    let ledger = LeaseLedger::new();
    assert!(matches!(
        ledger.reserve("missing", 0),
        Err(LeaseError::Ended)
    ));
    ledger.issue("token".into(), lease(), 0).unwrap();
    assert_eq!(
        ledger.inspect("token", 10).unwrap().state,
        LeaseState::Expired
    );
    assert!(matches!(
        ledger.reserve("token", 10),
        Err(LeaseError::Ended)
    ));
    assert!(matches!(
        LeaseLedger::new().reserve("token", 1),
        Err(LeaseError::Ended)
    ));
    assert_eq!(
        ledger.issue("token".into(), lease(), 0),
        Err(LeaseError::DuplicateToken)
    );
}

#[test]
fn concurrent_reservations_cannot_exceed_budget() {
    let ledger = Arc::new(LeaseLedger::new());
    ledger.issue("token".into(), lease(), 0).unwrap();
    let barrier = Arc::new(Barrier::new(32));
    let threads: Vec<_> = (0..32)
        .map(|_| {
            let ledger = Arc::clone(&ledger);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                ledger.reserve("token", 1)
            })
        })
        .collect();
    let reservations: Vec<_> = threads
        .into_iter()
        .filter_map(|t| t.join().unwrap().ok())
        .collect();
    assert_eq!(reservations.len(), 1);
    ledger.yielded(reservations[0].clone()).unwrap();
    assert_eq!(ledger.release(reservations[0].clone(), || 1, || 42), Ok(42));
    assert_eq!(
        ledger.inspect("token", 1).unwrap().state,
        LeaseState::Exhausted
    );
}

#[test]
fn revoke_and_expiry_are_rechecked_at_release() {
    for revoke in [false, true] {
        let ledger = LeaseLedger::new();
        ledger.issue("token".into(), lease(), 0).unwrap();
        let reservation = ledger.reserve("token", 1).unwrap();
        ledger.yielded(reservation.clone()).unwrap();
        if revoke {
            ledger.revoke("token").unwrap();
        }
        let mut released = false;
        assert_eq!(
            ledger.release(
                reservation,
                || if revoke { 1 } else { 10 },
                || {
                    released = true;
                }
            ),
            Err(LeaseError::Ended)
        );
        assert!(!released);
    }
}

#[test]
fn a_reservation_can_release_only_once_even_concurrently() {
    let ledger = Arc::new(LeaseLedger::new());
    ledger.issue("token".into(), lease(), 0).unwrap();
    let reservation = ledger.reserve("token", 1).unwrap();
    ledger.yielded(reservation.clone()).unwrap();
    let barrier = Arc::new(Barrier::new(32));
    let threads: Vec<_> = (0..32)
        .map(|_| {
            let ledger = Arc::clone(&ledger);
            let barrier = Arc::clone(&barrier);
            let reservation = reservation.clone();
            thread::spawn(move || {
                barrier.wait();
                ledger.release(reservation, || 1, || ())
            })
        })
        .collect();
    assert_eq!(
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(Result::is_ok)
            .count(),
        1
    );
}

#[test]
fn reservation_belongs_only_to_its_issuing_ledger() {
    let first = LeaseLedger::new();
    let second = LeaseLedger::new();
    first.issue("first".into(), lease(), 0).unwrap();
    second.issue("second".into(), lease(), 0).unwrap();
    let old = first.reserve("first", 1).unwrap();
    let current = second.reserve("second", 1).unwrap();
    assert_eq!(second.yielded(old), Err(LeaseError::InvalidReservation));
    second.yielded(current).unwrap();
}

#[test]
fn release_samples_time_after_waiting_for_the_ledger() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;

    let ledger = Arc::new(LeaseLedger::new());
    ledger.issue("first".into(), lease(), 0).unwrap();
    ledger.issue("second".into(), lease(), 0).unwrap();
    let first = ledger.reserve("first", 1).unwrap();
    let second = ledger.reserve("second", 1).unwrap();
    ledger.yielded(first.clone()).unwrap();
    ledger.yielded(second.clone()).unwrap();
    let clock = Arc::new(AtomicU64::new(1));
    let (held_tx, held_rx) = mpsc::channel();
    let (continue_tx, continue_rx) = mpsc::channel();
    let owner = Arc::clone(&ledger);
    let holder = thread::spawn(move || {
        owner.release(
            first,
            || 1,
            || {
                held_tx.send(()).unwrap();
                continue_rx.recv().unwrap();
            },
        )
    });
    held_rx.recv().unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let contender = Arc::clone(&ledger);
    let contender_clock = Arc::clone(&clock);
    let waiter = thread::spawn(move || {
        started_tx.send(()).unwrap();
        contender.release(second, || contender_clock.load(Ordering::SeqCst), || ())
    });
    started_rx.recv().unwrap();
    clock.store(10, Ordering::SeqCst);
    continue_tx.send(()).unwrap();
    assert_eq!(holder.join().unwrap(), Ok(()));
    assert_eq!(waiter.join().unwrap(), Err(LeaseError::Ended));
}

#[test]
fn refund_is_only_possible_before_backend_yields() {
    let ledger = LeaseLedger::new();
    ledger.issue("token".into(), lease(), 0).unwrap();
    let first = ledger.reserve("token", 1).unwrap();
    ledger.refund(first).unwrap();
    let second = ledger.reserve("token", 1).unwrap();
    ledger.yielded(second.clone()).unwrap();
    assert_eq!(
        ledger.refund(second.clone()),
        Err(LeaseError::InvalidReservation)
    );
    ledger.void(second).unwrap();
    assert!(matches!(
        ledger.reserve("token", 1),
        Err(LeaseError::Exhausted)
    ));
}

#[test]
fn inspection_retains_terms_and_revoke_ends_the_record() {
    let ledger = LeaseLedger::new();
    let terms = lease();
    ledger.issue("token".into(), terms.clone(), 0).unwrap();
    let inspection = ledger.inspect("token", 1).unwrap();
    assert_eq!(inspection.lease, terms);
    assert_eq!(inspection.state, LeaseState::Live);
    assert_eq!(inspection.committed, 0);
    let reservation = ledger.reserve("token", 1).unwrap();
    assert_eq!(
        ledger.release(reservation.clone(), || 1, || ()),
        Err(LeaseError::InvalidReservation)
    );
    ledger.revoke("token").unwrap();
    assert_eq!(
        ledger.inspect("token", 1).unwrap().state,
        LeaseState::Revoked
    );
    assert!(matches!(ledger.reserve("token", 1), Err(LeaseError::Ended)));
    ledger.refund(reservation).unwrap();
    assert!(matches!(ledger.reserve("token", 1), Err(LeaseError::Ended)));
}
