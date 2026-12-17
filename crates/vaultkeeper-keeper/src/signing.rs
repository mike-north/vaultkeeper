//! Governs detached signatures and the custody inspection needed to issue a lease.
//!
//! A trusted embedder supplies the lease's live eligibility check. The keeper
//! owns the backend and is responsible for binding the exact signing input to
//! the audited decision, enforcing obligations, and handing off the result.

use crate::{AuditRecord, AuditSink, Decision, KeeperError, Outcome, Reason, RequestDigest, Sink};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde::Serialize;
use sha2::{Digest, Sha384};
use vaultkeeper_custody::{
    SigningAlgorithm, SigningPublicKey, VaultError, backend::SigningBackend,
};
use zeroize::Zeroizing;

/// An unprivileged request for one detached compact JWS. The trusted adapter
/// selects the key and suite from authenticated authority and supplies the
/// payload and destination for this attempt.
pub struct SignRequest<'a> {
    /// Expected configured backend type.
    pub backend: &'a str,
    /// Name under which custody holds the key.
    pub key_ref: &'a str,
    /// Expected fingerprint of the signing key's public half.
    pub kid: &'a str,
    /// Fully specified JOSE algorithm of the detached JWS suite.
    pub suite: &'a str,
    /// Exact unencoded payload to sign. Only its digest enters the audit record.
    pub payload: &'a [u8],
    /// The destination allowed to receive the JWS.
    pub sink: Sink,
    /// Require custody to report a fresh human action for this signature.
    pub require_presence: bool,
}

impl SignRequest<'_> {
    /// Domain-separated SHA-384 commitment using the keeper's length framing.
    /// Commits to backend, key name, fingerprint, suite, SHA-384 of payload,
    /// destination, and whether fresh action is required, in that order.
    fn digest(&self) -> RequestDigest {
        RequestDigest::from_fields([
            b"vaultkeeper-sign-jws-v1".as_slice(),
            self.backend.as_bytes(),
            self.key_ref.as_bytes(),
            self.kid.as_bytes(),
            self.suite.as_bytes(),
            Sha384::digest(self.payload).as_slice(),
            match self.sink {
                Sink::TrustedEmbedder => b"trusted-embedder",
                Sink::Other => b"other",
            },
            if self.require_presence {
                b"presence-required".as_slice()
            } else {
                b""
            },
        ])
    }
}

/// A signing backend and its acknowledged audit port. An embedder can ask for
/// an operation, but cannot recover custody or manufacture its authorization.
///
/// ```compile_fail
/// use vaultkeeper_keeper::SigningKeeper;
/// fn bypass<A>(signer: SigningKeeper<A>) { let _ = signer.custody; }
/// ```
pub struct SigningKeeper<A> {
    custody: custody::SigningCustody,
    audit: A,
}

/// Move-only authority. The private custody methods consume the exact input
/// acknowledged by the keeper. There is no mutator or independent key argument.
struct Authorized<T>(T);

/// Public-key lookup and capability inspection use distinct audit domains and
/// cannot be substituted for a signature.
struct KeyLookup<'a>(&'a str);
struct PresenceProbe;

/// The complete bytes authorized for signing and the identity custody must check.
struct Signature<'a> {
    request: SignRequest<'a>,
    algorithm: SigningAlgorithm,
}

impl<A: AuditSink> SigningKeeper<A> {
    /// Transfer the configured backend and audit sink to the keeper.
    pub fn new(backend: Box<dyn SigningBackend>, audit: A) -> Self {
        Self {
            custody: custody::SigningCustody::new(backend),
            audit,
        }
    }

    /// The configured backend type used to bind leases to their signing route.
    pub fn backend_type(&self) -> &str {
        self.custody.backend_type()
    }

    /// Retrieve the public identity enrolled at `key_ref` for lease issuance.
    /// Looking up a public key establishes no presence evidence.
    pub async fn public_key_for_lease(
        &self,
        key_ref: &str,
    ) -> Result<SigningPublicKey, VaultError> {
        let record = self
            .authorize_inspection(b"vaultkeeper-signing-key-lookup-v1", key_ref)
            .await?;
        let result = self.custody.lookup(Authorized(KeyLookup(key_ref))).await;
        self.finish_custody(record, result).await
    }

    /// Inspect whether the configured backend can force fresh action for a
    /// signature. A successful probe carries no evidence that anyone acted.
    pub async fn probe_sign_presence(&self, key_ref: &str) -> Result<bool, VaultError> {
        let record = self
            .authorize_inspection(b"vaultkeeper-sign-presence-probe-v1", key_ref)
            .await?;
        let result = self.custody.probe(Authorized(PresenceProbe)).await;
        self.finish_custody(record, result).await
    }

    /// Produce one detached JWS for the trusted embedder after custody and
    /// release have both been acknowledged. The adapter checks the authority
    /// that admitted the request, including expiry and revocation without a
    /// second debit. Checks after custody and after acknowledgement ensure a
    /// signature blocked in either step cannot escape an ended lease.
    pub async fn sign(
        &self,
        request: SignRequest<'_>,
        attempt_id: [u8; 16],
        mut check_live: impl AsyncFnMut() -> Result<(), VaultError>,
    ) -> Result<String, VaultError> {
        let algorithm = SigningAlgorithm::from_jose_alg(request.suite);
        let reason = if request.sink != Sink::TrustedEmbedder {
            Reason::SinkNotAllowed
        } else if request.backend != self.backend_type() {
            Reason::NotConfigured
        } else if algorithm.is_none() || request.key_ref.is_empty() || request.kid.is_empty() {
            Reason::PolicyError
        } else {
            Reason::Allowed
        };
        let mut record = Self::decision(request.digest(), reason);
        record.attempt_id = Some(attempt_id);
        self.acknowledge(&record).await?;
        if reason != Reason::Allowed {
            if algorithm.is_none() && reason == Reason::PolicyError {
                return Err(VaultError::InvalidAlgorithm {
                    message: "Signing was refused because the requested suite is unsupported. \
                              Use a supported detached JWS suite and a lease for that key."
                        .into(),
                    algorithm: request.suite.into(),
                    allowed: SigningAlgorithm::ALL
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                });
            }
            return Err(VaultError::AuthorizationDenied {
                message: KeeperError::Denied(reason).to_string(),
            });
        }
        let algorithm = algorithm.expect("allowed suite was validated");
        if let Err(error) = check_live().await {
            return self.void(record, error, None).await;
        }
        let require_presence = request.require_presence;
        if require_presence {
            match self.probe_sign_presence(request.key_ref).await {
                Ok(true) => (),
                Ok(false) => {
                    return self
                        .void(
                            record,
                            self.presence_error(false),
                            Some(Reason::PresenceUnavailable),
                        )
                        .await;
                }
                Err(error) => {
                    return self
                        .void(record, error, Some(Reason::PresenceUnavailable))
                        .await;
                }
            }
            if let Err(error) = check_live().await {
                return self.void(record, error, None).await;
            }
        }

        let result = self
            .custody
            .sign(Authorized(Signature { request, algorithm }))
            .await;
        let (protected, outcome) = self.finish_custody(record.clone(), result).await?;
        let signature = Zeroizing::new(outcome.value);
        record.evidence = outcome.evidence;
        record.version = outcome.version;
        if let Err(error) = check_live().await {
            return self.void(record, error, None).await;
        }
        if require_presence && record.evidence.is_none() {
            return self
                .void(
                    record,
                    self.presence_error(true),
                    Some(Reason::PresenceNotProven),
                )
                .await;
        }
        record.outcome = Outcome::Released;
        if let Err(error) = self.acknowledge(&record).await {
            // The sink might have appended before its acknowledgement failed.
            return self.void(record, error, None).await;
        }
        if let Err(error) = check_live().await {
            return self.void(record, error, None).await;
        }
        Ok(format!(
            "{protected}..{}",
            Base64UrlUnpadded::encode_string(&signature)
        ))
    }

    /// Both inspections are pre-admission operations on a named signing asset.
    /// Their domains distinguish them from one another and from actual use.
    async fn authorize_inspection(
        &self,
        domain: &[u8],
        key_ref: &str,
    ) -> Result<AuditRecord, VaultError> {
        let digest = RequestDigest::from_fields([
            domain,
            self.backend_type().as_bytes(),
            key_ref.as_bytes(),
        ]);
        let reason = if key_ref.is_empty() {
            Reason::PolicyError
        } else {
            Reason::Allowed
        };
        let record = Self::decision(digest, reason);
        self.acknowledge(&record).await?;
        if reason != Reason::Allowed {
            return Err(VaultError::AuthorizationDenied {
                message: KeeperError::Denied(reason).to_string(),
            });
        }
        Ok(record)
    }

    fn decision(digest: RequestDigest, reason: Reason) -> AuditRecord {
        let decision = if reason == Reason::Allowed {
            Decision::Allow
        } else {
            Decision::Deny
        };
        AuditRecord::new(digest, decision, reason, Outcome::Decision)
    }

    /// Record custody failure before returning it. Typed errors retain the
    /// backend's recovery context while unclassified faults get safe guidance.
    async fn finish_custody<T>(
        &self,
        mut record: AuditRecord,
        result: Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                record.outcome = Outcome::BackendFailed;
                self.acknowledge(&record).await?;
                Err(match error {
                    VaultError::Other(_) => VaultError::AuthorizationDenied {
                        message:
                            "The signing backend could not complete the authorized operation. \
                                  Check the backend and key enrollment, then retry."
                                .into(),
                    },
                    error => error,
                })
            }
        }
    }

    /// Cancel a release attempt when authority or evidence fails, including
    /// when expiry or revocation wins after a release record was appended.
    async fn void(
        &self,
        mut record: AuditRecord,
        error: VaultError,
        reason: Option<Reason>,
    ) -> Result<String, VaultError> {
        record.outcome = Outcome::Voided;
        record.reason = reason.unwrap_or(match error {
            VaultError::TokenExpired { .. }
            | VaultError::TokenRevoked { .. }
            | VaultError::KeyRevoked { .. } => Reason::LeaseEnded,
            _ => Reason::PolicyError,
        });
        self.acknowledge(&record).await?;
        Err(error)
    }

    fn presence_error(&self, capable: bool) -> VaultError {
        let why = if capable {
            "custody returned no fresh presence evidence for this signature"
        } else {
            "the backend cannot enforce presence for signing"
        };
        VaultError::NotCapable {
            message: format!(
                "The signature was withheld because {why}. Use a signing backend that \
                              can attest a fresh action for each signature and retry."
            ),
            backend_type: self.backend_type().into(),
            capability: "presencePerUse".into(),
        }
    }

    async fn acknowledge(&self, record: &AuditRecord) -> Result<(), VaultError> {
        self.audit
            .record(record)
            .await
            .map_err(|_| VaultError::AuthorizationDenied {
                message: "Signing was refused because the audit record was not acknowledged. \
                      Restore a working audit sink and retry with a new authorization."
                    .into(),
            })
    }
}

/// Sole call site for governed signing custody. Authorization and its input
/// travel together, including the payload committed to by the audit digest.
mod custody {
    use super::*;
    use vaultkeeper_custody::{CustodyOutcome, PresenceOperation, get_backend_capabilities};

    pub(super) struct SigningCustody(Box<dyn SigningBackend>);

    /// Declaration order is the protected-header byte order used by the
    /// TypeScript implementation. Detached RFC 7797 JWS uses `b64:false`.
    #[derive(Serialize)]
    struct ProtectedHeader<'a> {
        alg: &'a str,
        b64: bool,
        crit: [&'static str; 1],
        kid: &'a str,
    }

    impl SigningCustody {
        pub(super) fn new(backend: Box<dyn SigningBackend>) -> Self {
            Self(backend)
        }

        pub(super) fn backend_type(&self) -> &str {
            self.0.backend_type()
        }

        pub(super) async fn lookup(
            &self,
            authorization: Authorized<KeyLookup<'_>>,
        ) -> Result<SigningPublicKey, VaultError> {
            let Authorized(KeyLookup(key_ref)) = authorization;
            self.0.get_public_key(key_ref).await
        }

        pub(super) async fn probe(
            &self,
            _authorization: Authorized<PresenceProbe>,
        ) -> Result<bool, VaultError> {
            Ok(get_backend_capabilities(self.0.as_ref())
                .await?
                .enforces(PresenceOperation::Sign))
        }

        pub(super) async fn sign(
            &self,
            authorization: Authorized<Signature<'_>>,
        ) -> Result<(String, CustodyOutcome<Vec<u8>>), VaultError> {
            let Authorized(Signature { request, algorithm }) = authorization;
            let header = ProtectedHeader {
                alg: algorithm.jose_alg(),
                b64: false,
                crit: ["b64"],
                kid: request.kid,
            };
            let json = serde_json::to_vec(&header)
                .expect("a fixed header of strings and booleans is serializable");
            let protected = Base64UrlUnpadded::encode_string(&json);
            // RFC 7797 signs the protected header, separator and raw payload bytes.
            let mut input = Zeroizing::new(Vec::with_capacity(
                protected.len() + 1 + request.payload.len(),
            ));
            input.extend_from_slice(protected.as_bytes());
            input.push(b'.');
            input.extend_from_slice(request.payload);
            let outcome = self
                .0
                .sign_for_key(request.key_ref, request.kid, algorithm, &input)
                .await?;
            Ok((protected, outcome))
        }
    }
}
