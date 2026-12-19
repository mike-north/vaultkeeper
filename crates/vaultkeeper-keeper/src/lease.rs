//! In-memory accounting for leases owned by one keeper instance.
//!
//! A trusted caller supplies unpredictable, unique references and the current
//! time in a consistent unit. A new ledger is empty and never restores state.
//! The caller authenticates the subject and makes policy decisions. A daemon
//! grant is one input to that decision. A socket lease operation must compare
//! the grant's subject with the lease subject before using this ledger.
//!
//! Reservation and release serialize with revocation. The release callback is
//! the actual handoff and runs under the ledger lock: it must be short and must
//! not call back into this ledger. The caller's time function runs under the
//! same lock immediately before handoff, and must not call into this ledger.
//! Its clock readings must not go backwards. Backend material
//! must be discarded when release is refused. The ledger records neither it nor
//! any audit events; the surrounding use flow remains responsible for both.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Immutable terms approved by the caller before a lease is issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// Identity to which the surrounding authorization binds this lease.
    pub subject: String,
    /// The asset selected by the authorization.
    pub asset: String,
    /// The authorized operation on the asset.
    pub operation: String,
    /// Exclusive upper time bound in the caller's clock units.
    pub expires_at: u64,
    /// Maximum number of backend yields.
    pub use_limit: u64,
    /// Opaque evidence recorded at issue, interpreted by the caller.
    pub issued_under: Vec<u8>,
    /// Opaque policy recorded at issue, interpreted by the caller.
    pub policy: Vec<u8>,
}

/// Current availability of a lease, including time-dependent expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// Unexpired and unrevoked, with budget available for a new reservation.
    Live,
    /// Ended by the keeper; this state cannot be reversed.
    Revoked,
    /// The caller's time has reached the exclusive expiry bound.
    Expired,
    /// Every permitted unit is spent or held by an unresolved reservation.
    Exhausted,
}

/// A copy of the terms and accounting at the supplied inspection time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseInspection {
    /// Terms originally accepted at issue.
    pub lease: Lease,
    /// Availability at the supplied time.
    pub state: LeaseState,
    /// Budget charged or currently reserved; yielded uses are never refunded.
    pub committed: u64,
}

/// An instance-local reference to a single use attempt, not an authentication credential.
#[derive(Debug, Clone)]
pub struct Reservation {
    owner: Arc<()>,
    id: u64,
}

/// Refusals from the ledger; callers should provide context and recovery guidance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseError {
    /// The referenced lease is missing or no longer valid.
    Ended,
    /// The limit is already spent or reserved.
    Exhausted,
    /// A record with this reference already belongs to this instance.
    DuplicateToken,
    /// The proposed terms cannot describe a usable lease.
    InvalidLease,
    /// This attempt belongs elsewhere or cannot make the requested transition.
    InvalidReservation,
    /// The owner cannot safely continue accounting.
    Unavailable,
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Ended => "The lease is missing, revoked, or expired; request a new lease.",
            Self::Exhausted => "The lease has no available uses; request a new lease.",
            Self::DuplicateToken => {
                "The lease reference was already used; generate a new reference."
            }
            Self::InvalidLease => {
                "The lease terms are invalid or already expired; correct them and retry."
            }
            Self::InvalidReservation => {
                "The reservation cannot make that transition; start a new use."
            }
            Self::Unavailable => {
                "The lease ledger is unavailable; restart the keeper and request a new lease."
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for LeaseError {}

struct Record {
    lease: Lease,
    revoked: bool,
    committed: u64,
}

impl Record {
    fn state(&self, now: u64) -> LeaseState {
        if self.revoked {
            LeaseState::Revoked
        } else if now >= self.lease.expires_at {
            LeaseState::Expired
        } else if self.committed >= self.lease.use_limit {
            LeaseState::Exhausted
        } else {
            LeaseState::Live
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reserved,
    Yielded,
}

struct Attempt {
    token: String,
    phase: Phase,
}

#[derive(Default)]
struct State {
    records: HashMap<String, Record>,
    attempts: HashMap<u64, Attempt>,
    next: u64,
}

/// Owns all records and serializes their transitions within this process.
#[derive(Default)]
pub struct LeaseLedger {
    state: Mutex<State>,
    owner: Arc<()>,
}

impl LeaseLedger {
    /// Start without any authority or retained accounting.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add approved terms under a caller-generated random reference, once per instance.
    pub fn issue(&self, token: String, lease: Lease, now: u64) -> Result<(), LeaseError> {
        let mut state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        if state.records.contains_key(&token) {
            return Err(LeaseError::DuplicateToken);
        }
        if token.is_empty()
            || lease.subject.is_empty()
            || lease.asset.is_empty()
            || lease.operation.is_empty()
            || lease.use_limit == 0
            || now >= lease.expires_at
        {
            return Err(LeaseError::InvalidLease);
        }
        state.records.insert(
            token,
            Record {
                lease,
                revoked: false,
                committed: 0,
            },
        );
        Ok(())
    }

    /// Atomically check the record and charge one unit before contacting custody.
    pub fn reserve(&self, token: &str, now: u64) -> Result<Reservation, LeaseError> {
        let mut state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        let record = state.records.get(token).ok_or(LeaseError::Ended)?;
        match record.state(now) {
            LeaseState::Live => {}
            LeaseState::Exhausted => return Err(LeaseError::Exhausted),
            _ => return Err(LeaseError::Ended),
        }
        let next = state.next.checked_add(1).ok_or(LeaseError::Unavailable)?;
        state.next = next;
        let reservation = Reservation {
            owner: Arc::clone(&self.owner),
            id: next,
        };
        state
            .records
            .get_mut(token)
            .expect("record remains under lock")
            .committed += 1;
        state.attempts.insert(
            next,
            Attempt {
                token: token.into(),
                phase: Phase::Reserved,
            },
        );
        Ok(reservation)
    }

    /// Mark that custody yielded material; this charge can no longer be refunded.
    pub fn yielded(&self, reservation: Reservation) -> Result<(), LeaseError> {
        self.check_owner(&reservation)?;
        let mut state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        let attempt = state
            .attempts
            .get_mut(&reservation.id)
            .ok_or(LeaseError::InvalidReservation)?;
        if attempt.phase != Phase::Reserved {
            return Err(LeaseError::InvalidReservation);
        }
        attempt.phase = Phase::Yielded;
        Ok(())
    }

    /// Return a unit only when custody yielded nothing.
    pub fn refund(&self, reservation: Reservation) -> Result<(), LeaseError> {
        self.check_owner(&reservation)?;
        let mut state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        let attempt = state
            .attempts
            .get(&reservation.id)
            .ok_or(LeaseError::InvalidReservation)?;
        if attempt.phase != Phase::Reserved {
            return Err(LeaseError::InvalidReservation);
        }
        let token = state
            .attempts
            .remove(&reservation.id)
            .expect("attempt remains under lock")
            .token;
        state
            .records
            .get_mut(&token)
            .expect("record remains for instance")
            .committed -= 1;
        Ok(())
    }

    /// Consume a yielded attempt and hand off only if the lease has not ended.
    /// Exhaustion alone does not invalidate a unit already reserved.
    pub fn release<T>(
        &self,
        reservation: Reservation,
        now: impl FnOnce() -> u64,
        handoff: impl FnOnce() -> T,
    ) -> Result<T, LeaseError> {
        self.check_owner(&reservation)?;
        let mut state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        let attempt = state
            .attempts
            .get(&reservation.id)
            .ok_or(LeaseError::InvalidReservation)?;
        if attempt.phase != Phase::Yielded {
            return Err(LeaseError::InvalidReservation);
        }
        let token = state
            .attempts
            .remove(&reservation.id)
            .expect("attempt remains under lock")
            .token;
        let record = state
            .records
            .get(&token)
            .expect("record remains for instance");
        if record.revoked || now() >= record.lease.expires_at {
            return Err(LeaseError::Ended);
        }
        Ok(handoff())
    }

    /// Discard a yielded attempt after a failed delivery without returning its charge.
    pub fn void(&self, reservation: Reservation) -> Result<(), LeaseError> {
        self.check_owner(&reservation)?;
        let mut state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        let attempt = state
            .attempts
            .get(&reservation.id)
            .ok_or(LeaseError::InvalidReservation)?;
        if attempt.phase != Phase::Yielded {
            return Err(LeaseError::InvalidReservation);
        }
        state.attempts.remove(&reservation.id);
        Ok(())
    }

    fn check_owner(&self, reservation: &Reservation) -> Result<(), LeaseError> {
        if Arc::ptr_eq(&self.owner, &reservation.owner) {
            Ok(())
        } else {
            Err(LeaseError::InvalidReservation)
        }
    }

    /// End a record permanently; in-flight releases observe this transition.
    pub fn revoke(&self, token: &str) -> Result<(), LeaseError> {
        let mut state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        state
            .records
            .get_mut(token)
            .ok_or(LeaseError::Ended)?
            .revoked = true;
        Ok(())
    }

    /// Inspect terms and availability without creating a reservation.
    pub fn inspect(&self, token: &str, now: u64) -> Result<LeaseInspection, LeaseError> {
        let state = self.state.lock().map_err(|_| LeaseError::Unavailable)?;
        let record = state.records.get(token).ok_or(LeaseError::Ended)?;
        Ok(LeaseInspection {
            lease: record.lease.clone(),
            state: record.state(now),
            committed: record.committed,
        })
    }
}
