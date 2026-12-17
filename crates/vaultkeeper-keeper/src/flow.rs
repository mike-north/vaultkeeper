//! One lease-free use: decide, record, retrieve, and record before release.
mod governed_backend;
use crate::audit::{AuditRecord, AuditSink, Decision, Outcome, Reason};
use governed_backend::GovernedBackend;
use sha2::{Digest, Sha256};
use vaultkeeper_custody::{SecretValue, VaultError, backend::SecretBackend};

/// Operation named by the request and bound to its authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Reveal,
}
/// Intended recipient of material. Only trusted embedders are supported here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sink {
    TrustedEmbedder,
    Other,
}
/// The complete input to the present floor, containing names but no material.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// One-use authority created only after the allow record is acknowledged.
/// Its owned request binds the operation and sink as well as the custody name.
struct Authorization {
    asset: String,
    _operation: Operation,
    _sink: Sink,
}

/// Owns a custody backend and audit sink for trusted embedding code.
///
/// ```compile_fail
/// use vaultkeeper_keeper::flow::Authorization;
/// let _ = Authorization { asset: "x".into() };
/// ```
/// ```compile_fail
/// use vaultkeeper_keeper::Keeper;
/// fn take_backend<B, A>(keeper: Keeper<B, A>) { let _ = keeper.backend; }
/// ```
pub struct Keeper<B, A> {
    backend: GovernedBackend<B>,
    audit: A,
}

impl<B: SecretBackend, A: AuditSink> Keeper<B, A> {
    /// Transfer custody and audit ownership to the keeper.
    pub fn new(backend: B, audit: A) -> Self {
        Self {
            backend: GovernedBackend::new(backend),
            audit,
        }
    }

    /// Return zeroizing bytes only after both records have been acknowledged.
    pub async fn read(&self, request: ReadRequest) -> Result<SecretValue, VaultError> {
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
        let mut record = AuditRecord {
            request_digest: digest(&request),
            decision,
            reason,
            policy_hash: None,
            evidence: None,
            version: None,
            outcome: Outcome::Decision,
        };
        self.audit.record(&record).map_err(|_| audit_error())?;
        if decision == Decision::Deny {
            return Err(VaultError::Other("Secret read was denied by the keeper floor; check the requested backend, asset, and sink before retrying.".into()));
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
                self.audit.record(&record).map_err(|_| audit_error())?;
                Ok(outcome.value)
            }
            Err(_) => {
                record.outcome = Outcome::BackendFailed;
                self.audit.record(&record).map_err(|_| audit_error())?;
                Err(VaultError::Other("Secret read failed because the custody backend could not retrieve it; check the backend and asset before retrying.".into()))
            }
        }
    }
}

/// Length-delimited fields prevent ambiguous request encodings from colliding.
fn digest(request: &ReadRequest) -> [u8; 32] {
    let mut hash = Sha256::new();
    for field in [
        b"vaultkeeper-read-v1".as_slice(),
        request.backend.as_bytes(),
        request.asset.as_bytes(),
        b"reveal",
        match request.sink {
            Sink::TrustedEmbedder => b"trusted-embedder",
            Sink::Other => b"other",
        },
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

fn audit_error() -> VaultError {
    VaultError::Other("Secret read could not complete because its audit record was not acknowledged; restore the audit sink and retry.".into())
}

#[cfg(test)]
mod tests {
    //! Check the actual authority declaration cannot be used after a move.
    use std::{fs, process::Command};

    #[test]
    fn authorization_cannot_be_reused_after_move() {
        let source = include_str!("flow.rs");
        let declaration = source
            .split("struct Authorization {")
            .nth(1)
            .unwrap()
            .split('}')
            .next()
            .unwrap();
        let path = std::env::temp_dir().join(format!("keeper-move-{}.rs", std::process::id()));
        let program = format!(
            "enum Operation {{ Reveal }}\nenum Sink {{ TrustedEmbedder }}\nstruct Authorization {{{declaration}}}\nfn consume(_: Authorization) {{}}\nfn main() {{ let a = Authorization {{ asset: String::new(), _operation: Operation::Reveal, _sink: Sink::TrustedEmbedder }}; consume(a); consume(a); }}"
        );
        fs::write(&path, program).unwrap();
        let output = Command::new("rustc")
            .arg("--crate-name")
            .arg("keeper_move_check")
            .arg("--emit=metadata")
            .arg("-o")
            .arg(path.with_extension("rmeta"))
            .arg(&path)
            .output()
            .unwrap();
        fs::remove_file(path).unwrap();
        let diagnostics = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success());
        assert!(diagnostics.contains("E0382"), "{diagnostics}");
    }
}
