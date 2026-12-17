//! One lease-free use: decide, record, retrieve, and record before release.
mod governed_backend;
use crate::audit::{AuditRecord, AuditSink, Decision, Outcome, Reason};
use governed_backend::GovernedBackend;
use sha2::{Digest, Sha384};
use vaultkeeper_custody::{SecretValue, backend::SecretBackend};

/// Operation named by the request and bound to its authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    Reveal,
}
/// Intended recipient of material. Only trusted embedders are supported here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sink {
    TrustedEmbedder,
    Other,
}
/// The complete input to the present floor, containing names but no material.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadRequest {
    /// The type of the configured backend expected to hold the asset.
    pub backend: String,
    /// The name passed to custody after the decision is recorded.
    pub asset: String,
    /// The requested custody operation.
    pub operation: Operation,
    /// The intended recipient of material.
    pub sink: Sink,
}

impl ReadRequest {
    /// Describe the complete request that the keeper will decide.
    pub fn new(backend: String, asset: String, operation: Operation, sink: Sink) -> Self {
        Self {
            backend,
            asset,
            operation,
            sink,
        }
    }
}

/// SHA-384 commitment to all decision inputs of a read.
///
/// The input consists of the UTF-8 domain `vaultkeeper-read-v1`, backend,
/// asset, operation (`reveal`), and sink (`trusted-embedder` or `other`), in
/// that order. Each field is prefixed by its byte length as a big-endian u64.
/// This framing lets an auditor independently reproduce the commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestDigest([u8; 48]);

impl RequestDigest {
    /// Recompute the commitment to compare a request with an audit record.
    pub fn for_request(request: &ReadRequest) -> Self {
        let mut hash = Sha384::new();
        for field in [
            b"vaultkeeper-read-v1".as_slice(),
            request.backend.as_bytes(),
            request.asset.as_bytes(),
            match request.operation {
                Operation::Reveal => b"reveal",
            },
            match request.sink {
                Sink::TrustedEmbedder => b"trusted-embedder",
                Sink::Other => b"other",
            },
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        Self(hash.finalize().into())
    }

    /// Expose the digest for storage or comparison outside the process.
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

/// Material-free failure at the keeper boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeeperError {
    /// The floor refused the request for the given stable reason.
    Denied(Reason),
    /// An audit record was not acknowledged, so no material was released.
    AuditUnacknowledged,
    /// Custody did not retrieve the requested material.
    CustodyFailed,
}

impl std::fmt::Display for KeeperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(reason) => write!(
                f,
                "keeper denied the request ({}); check the requested backend, asset and sink",
                reason.as_str()
            ),
            Self::AuditUnacknowledged => f.write_str(
                "nothing was released because the audit record was not acknowledged; restore the audit sink and retry",
            ),
            Self::CustodyFailed => f.write_str(
                "the custody backend could not retrieve the asset; check the backend and asset, then retry",
            ),
        }
    }
}
impl std::error::Error for KeeperError {}

/// One-use authority created only after the allow record is acknowledged.
/// Its owned request binds the operation and sink as well as the custody name.
struct Authorization {
    asset: String,
    _operation: Operation,
    _sink: Sink,
}

// The build fails if `Authorization` becomes `Clone` (and so also if it becomes
// `Copy`), which keeps each authorization usable exactly once.
const _: fn() = || {
    trait AmbiguousIfClone<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    let _ = <Authorization as AmbiguousIfClone<_>>::check;
};

/// Owns a custody backend and audit sink for trusted embedding code.
///
/// ```compile_fail
/// use vaultkeeper_keeper::flow::Authorization;
/// let _ = Authorization { asset: "x".into() };
/// ```
/// ```compile_fail
/// use vaultkeeper_keeper::Keeper;
/// fn take_backend<A>(keeper: Keeper<A>) { let _ = keeper.backend; }
/// ```
pub struct Keeper<A> {
    backend: GovernedBackend,
    audit: A,
}

impl<A: AuditSink> Keeper<A> {
    /// Transfer custody and audit ownership to the keeper. The backend is
    /// boxed, as `BackendRegistry::create` returns it.
    pub fn new(backend: Box<dyn SecretBackend>, audit: A) -> Self {
        Self {
            backend: GovernedBackend::new(backend),
            audit,
        }
    }

    /// Return zeroizing bytes only after both records have been acknowledged.
    pub async fn read(&self, request: ReadRequest) -> Result<SecretValue, KeeperError> {
        let reason = if request.sink != Sink::TrustedEmbedder {
            Reason::SinkNotAllowed
        } else if request.backend != self.backend.backend_type() {
            Reason::NotConfigured
        } else if request.asset.is_empty() {
            Reason::PolicyError
        } else {
            Reason::Allowed
        };
        let decision = if reason == Reason::Allowed {
            Decision::Allow
        } else {
            Decision::Deny
        };
        let mut record = AuditRecord::new(
            RequestDigest::for_request(&request),
            decision,
            reason,
            Outcome::Decision,
        );
        self.audit
            .record(&record)
            .await
            .map_err(|_| KeeperError::AuditUnacknowledged)?;
        if decision == Decision::Deny {
            return Err(KeeperError::Denied(reason));
        }
        let authorization = Authorization {
            asset: request.asset,
            _operation: request.operation,
            _sink: request.sink,
        };
        let outcome = self.backend.retrieve(authorization).await;
        match outcome {
            Ok(outcome) => {
                record.outcome = Outcome::Released;
                record.version = outcome.version;
                record.evidence = outcome.evidence;
                self.audit
                    .record(&record)
                    .await
                    .map_err(|_| KeeperError::AuditUnacknowledged)?;
                Ok(outcome.value)
            }
            Err(_) => {
                record.outcome = Outcome::BackendFailed;
                self.audit
                    .record(&record)
                    .await
                    .map_err(|_| KeeperError::AuditUnacknowledged)?;
                Err(KeeperError::CustodyFailed)
            }
        }
    }
}
