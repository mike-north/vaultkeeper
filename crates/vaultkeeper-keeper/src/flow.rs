//! One lease-free use: decide, record, retrieve, and record before release.
mod administration;
pub use administration::migrate_file_store;
mod governed_backend;
use crate::audit::{AuditRecord, AuditSink, Decision, Outcome, Reason};
use governed_backend::GovernedBackend;
use sha2::{Digest, Sha384};
use vaultkeeper_custody::{
    SecretValue, VaultError,
    backend::{PresenceOperation, SecretBackend},
};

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
    // The profile adapter can require a fresh action as part of the decision.
    require_presence: bool,
}

impl ReadRequest {
    /// Describe the complete request that the keeper will decide.
    pub fn new(backend: String, asset: String, operation: Operation, sink: Sink) -> Self {
        Self {
            backend,
            asset,
            operation,
            sink,
            require_presence: false,
        }
    }
}

/// SHA-384 commitment to the inputs of a governed request.
///
/// The input consists of the UTF-8 domain `vaultkeeper-read-v1`, backend,
/// asset, operation (`reveal`), and sink (`trusted-embedder` or `other`), in
/// that order. A request requiring presence appends `presence-required`.
/// Each field is prefixed by its byte length as a big-endian u64.
/// This framing lets an auditor independently reproduce the commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestDigest([u8; 48]);

impl RequestDigest {
    /// Recompute the commitment to compare a request with an audit record.
    pub fn for_request(request: &ReadRequest) -> Self {
        let obligation = request
            .require_presence
            .then_some(b"presence-required".as_slice());
        let fields = [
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
        ]
        .into_iter()
        .chain(obligation);
        Self::from_fields(fields)
    }

    /// The compact JWE commits to the authenticated claims. The separate
    /// domain and variable bind the request to native child-environment release.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn for_sealed_release(jwe: &str, variable: &str) -> Self {
        Self::from_fields([
            b"vaultkeeper-sealed-env-v1".as_slice(),
            jwe.as_bytes(),
            variable.as_bytes(),
        ])
    }

    /// Length-frame every field so adjacent inputs cannot be substituted.
    pub(crate) fn from_fields<'a>(fields: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut hash = Sha384::new();
        for field in fields {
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

/// The shared flow distinguishes custody errors for the profile adapter while
/// the general embedding API exposes only its material-free error vocabulary.
enum ReadFailure {
    Denied(Reason),
    Audit,
    Custody(VaultError),
    Handoff(VaultError),
    PresenceUnavailable(VaultError),
    PresenceNotProven,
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
        self.read_governed(request, None, Ok)
            .await
            .map_err(|failure| match failure {
                ReadFailure::Denied(reason) => KeeperError::Denied(reason),
                ReadFailure::Audit => KeeperError::AuditUnacknowledged,
                ReadFailure::Custody(_) | ReadFailure::Handoff(_) => KeeperError::CustodyFailed,
                ReadFailure::PresenceUnavailable(_) => {
                    KeeperError::Denied(Reason::PresenceUnavailable)
                }
                ReadFailure::PresenceNotProven => KeeperError::Denied(Reason::PresenceNotProven),
            })
    }

    /// Backend identifier for claims issued from this keeper's reads.
    pub fn backend_type(&self) -> &str {
        self.backend.backend_type()
    }

    /// Reveal a named secret to the trusted embedder through its handoff. The
    /// handoff runs only after audit acknowledgement and can refuse material
    /// that the destination cannot represent. Preserve typed custody refusals.
    pub async fn read_embedded_secret<T>(
        &self,
        asset: &str,
        attempt_id: [u8; 16],
        handoff: impl FnOnce(SecretValue) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        let request = ReadRequest::new(
            self.backend_type().to_owned(),
            asset.to_owned(),
            Operation::Reveal,
            Sink::TrustedEmbedder,
        );
        self.read_governed(request, Some(attempt_id), handoff)
            .await
            .map_err(|failure| match failure {
                ReadFailure::Audit => crate::audit::audit_refusal(),
                ReadFailure::Handoff(error) => error,
                ReadFailure::Custody(error) if !matches!(error, VaultError::Other(_)) => error,
                ReadFailure::Custody(_) => VaultError::AuthorizationDenied {
                    message: KeeperError::CustodyFailed.to_string(),
                },
                _ => VaultError::AuthorizationDenied {
                    message:
                        "Keeper read refused because the secret name or destination is invalid. \
                          Select a named secret in the configured backend and retry."
                            .into(),
                },
            })
    }

    /// Reveal one named secret to the trusted profile resolver, which has
    /// already checked executable trust. The optional obligation requires
    /// both read capability and evidence from the actual retrieval. The
    /// resolver receives zeroizing bytes only after the keeper records release.
    /// Typed custody errors preserve profile diagnostics for existing stores.
    pub async fn read_profile_secret(
        &self,
        asset: &str,
        require_presence: bool,
    ) -> Result<SecretValue, VaultError> {
        let mut request = ReadRequest::new(
            self.backend_type().to_owned(),
            asset.to_owned(),
            Operation::Reveal,
            Sink::TrustedEmbedder,
        );
        request.require_presence = require_presence;
        self.read_governed(request, None, Ok).await.map_err(|failure| match failure {
            ReadFailure::Denied(reason) => VaultError::Other(KeeperError::Denied(reason).to_string()),
            ReadFailure::Audit => VaultError::Other(
                "Profile read failed and nothing was released because the audit record could not \
                 be saved. Restore a writable, owner-only audit file in the vault configuration \
                 directory and retry.".into(),
            ),
            ReadFailure::Custody(VaultError::Other(_)) => VaultError::Other(KeeperError::CustodyFailed.to_string()),
            ReadFailure::Custody(error) | ReadFailure::PresenceUnavailable(error) | ReadFailure::Handoff(error) => error,
            ReadFailure::PresenceNotProven => VaultError::NotCapable {
                message: "Profile read was withheld because the backend returned no fresh presence \
                          evidence for this read. Use a backend that attests each required human \
                          action, then retry.".into(),
                backend_type: self.backend_type().to_owned(),
                capability: "presencePerUse".into(),
            },
        })
    }

    /// The only path from the decision floor to custody and back to an embedder.
    async fn read_governed<T>(
        &self,
        request: ReadRequest,
        attempt_id: Option<[u8; 16]>,
        handoff: impl FnOnce(SecretValue) -> Result<T, VaultError>,
    ) -> Result<T, ReadFailure> {
        let mut presence_error = None;
        let reason = if request.sink != Sink::TrustedEmbedder {
            Reason::SinkNotAllowed
        } else if request.backend != self.backend.backend_type() {
            Reason::NotConfigured
        } else if request.asset.is_empty() {
            Reason::PolicyError
        } else {
            if request.require_presence {
                presence_error = self.check_read_presence(&request.asset).await.err();
            }
            if presence_error.is_some() {
                Reason::PresenceUnavailable
            } else {
                Reason::Allowed
            }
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
        record.attempt_id = attempt_id;
        self.acknowledge(&record).await?;
        if decision == Decision::Deny {
            return Err(presence_error.map_or(
                ReadFailure::Denied(reason),
                ReadFailure::PresenceUnavailable,
            ));
        }
        let authorization = Authorization {
            asset: request.asset,
            _operation: request.operation,
            _sink: request.sink,
        };
        let outcome = self.backend.retrieve(authorization).await;
        match outcome {
            Ok(outcome) => {
                record.version = outcome.version;
                record.evidence = outcome.evidence;
                if request.require_presence && record.evidence.is_none() {
                    record.outcome = Outcome::Voided;
                    record.reason = Reason::PresenceNotProven;
                    self.acknowledge(&record).await?;
                    return Err(ReadFailure::PresenceNotProven);
                }
                record.outcome = Outcome::Released;
                let result = self
                    .acknowledge(&record)
                    .await
                    .and_then(|()| handoff(outcome.value).map_err(ReadFailure::Handoff));
                if result.is_err() && attempt_id.is_some() {
                    // An attempted release may already be in the log even when
                    // the acknowledgement or the destination refused the value.
                    record.outcome = Outcome::Voided;
                    record.reason = Reason::PolicyError;
                    let _ = self.acknowledge(&record).await;
                }
                result
            }
            Err(error) => {
                record.outcome = Outcome::BackendFailed;
                self.acknowledge(&record).await?;
                Err(ReadFailure::Custody(error))
            }
        }
    }

    /// Inspect live read capability before the read decision. A probe never
    /// stands in for the evidence required from the actual retrieval.
    async fn check_read_presence(&self, asset: &str) -> Result<(), VaultError> {
        let capabilities = self
            .capability_probe(Some((asset, PresenceOperation::Read)))
            .await?;
        if capabilities.enforces(PresenceOperation::Read) {
            return Ok(());
        }
        let backend = self.backend_type();
        Err(VaultError::NotCapable {
            message: format!(
                "Profile read refused because the active backend ('{backend}') cannot guarantee \
                 presence-per-use for reads. Use a backend configured to require a fresh human \
                 action for each read, then retry."
            ),
            backend_type: backend.into(),
            capability: "presencePerUse".into(),
        })
    }

    /// Audit is a gate at both boundaries. Sink diagnostics never cross it.
    async fn acknowledge(&self, record: &AuditRecord) -> Result<(), ReadFailure> {
        self.audit
            .record(record)
            .await
            .map_err(|_| ReadFailure::Audit)
    }
}
