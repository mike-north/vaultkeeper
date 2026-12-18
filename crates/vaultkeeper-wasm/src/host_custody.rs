//! Runs administrative, read and signing requests against JavaScript custody through the keeper.
//!
//! The binding constructs the owned backend and audit port for each request.
//! Its only operational dispatch targets are the keeper's typed methods.

use super::{JsAuditSink, JsSecretBackend, get_method, is_uint8_array, vault_error_to_js};
use js_sys::{Array, Function, JSON, Promise, Reflect, Uint8Array};
use serde::Deserialize;
use vaultkeeper_core::backend::{
    BackendCapabilities, CustodyOutcome, PresenceCapableBackend, PresenceEvidence,
    PresenceOperation, SigningBackend,
};
use vaultkeeper_core::{SecretValue, SigningAlgorithm, SigningPublicKey, VaultError};
use vaultkeeper_keeper::{EmbeddedRelease, Keeper, SignRequest, SigningKeeper, Sink};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// Invalid scope must never be treated as an omitted scope, which would extend
/// a backend's presence claim to all keyed operations.
fn parse_scope(scope: JsValue) -> Option<Option<Vec<PresenceOperation>>> {
    if scope.is_undefined() {
        return Some(None);
    }
    if !Array::is_array(&scope) {
        return None;
    }
    let array: Array = scope.unchecked_into();
    (0..array.length())
        .map(|index| {
            let op = Reflect::get(&array, &JsValue::from(index))
                .ok()?
                .as_string()?;
            match op.as_str() {
                "read" => Some(PresenceOperation::Read),
                "store" => Some(PresenceOperation::Store),
                "delete" => Some(PresenceOperation::Delete),
                "sign" => Some(PresenceOperation::Sign),
                _ => None,
            }
        })
        .collect::<Option<Vec<_>>>()
        .map(Some)
}

#[async_trait::async_trait(?Send)]
impl PresenceCapableBackend for JsSecretBackend {
    async fn get_capabilities(&self) -> Result<BackendCapabilities, VaultError> {
        let invalid = || {
            VaultError::Other(
            "The host capability probe failed. Check that the backend provides valid capability metadata, then retry.".into()
        )
        };
        let probe = get_method(&self.host, "getCapabilities").map_err(|_| invalid())?;
        let promise = probe.call0(&self.host).map_err(|_| invalid())?;
        let result = JsFuture::from(Promise::resolve(&promise))
            .await
            .map_err(|_| invalid())?;
        let presence_per_use = Reflect::get(&result, &JsValue::from_str("presencePerUse"))
            .ok()
            .and_then(|value| value.as_bool())
            .ok_or_else(invalid)?;
        let scope = Reflect::get(&result, &JsValue::from_str("presenceEnforcedOperations"))
            .map_err(|_| invalid())?;
        Ok(BackendCapabilities {
            presence_per_use,
            presence_enforced_operations: parse_scope(scope).ok_or_else(invalid)?,
        })
    }
}

/// An operation can only select its corresponding keeper entry point.
#[wasm_bindgen]
pub enum HostCustodyOperation {
    Store,
    Delete,
    Exists,
    Capabilities,
    ReadCapabilities,
    SignCapabilities,
    Retrieve,
}

/// Bridge byte payloads and a synchronous audit callback into the keeper.
#[wasm_bindgen(js_name = "runHostCustody")]
pub async fn run_host_custody(
    host: JsValue,
    audit_host: JsValue,
    operation: HostCustodyOperation,
    id: String,
    secret: Vec<u8>,
    require_presence: bool,
) -> Result<JsValue, JsValue> {
    let secret = SecretValue::from(secret);
    let backend = JsSecretBackend::new(host)?;
    let record = get_method(&audit_host, "recordAudit")?;
    let keeper = Keeper::new(
        Box::new(backend),
        JsAuditSink {
            host: audit_host,
            record,
        },
    );
    let result = match operation {
        HostCustodyOperation::Store => keeper
            .store_secret(&id, &secret, require_presence)
            .await
            .map(|()| JsValue::UNDEFINED),
        HostCustodyOperation::Delete => keeper
            .delete_secret(&id, require_presence)
            .await
            .map(|()| JsValue::UNDEFINED),
        HostCustodyOperation::Exists => keeper.secret_exists(&id).await.map(JsValue::from_bool),
        HostCustodyOperation::Capabilities => keeper
            .inspect_capabilities()
            .await
            .map(|_| JsValue::UNDEFINED),
        HostCustodyOperation::ReadCapabilities => keeper
            .inspect_capabilities_for(&id, PresenceOperation::Read)
            .await
            .map(|_| JsValue::UNDEFINED),
        HostCustodyOperation::SignCapabilities => keeper
            .inspect_capabilities_for(&id, PresenceOperation::Sign)
            .await
            .map(|_| JsValue::UNDEFINED),
        HostCustodyOperation::Retrieve => {
            keeper
                .read_embedded_secret(&id, *uuid::Uuid::new_v4().as_bytes(), |value| {
                    Ok(Uint8Array::from(value.as_bytes()).into())
                })
                .await
        }
    };
    result.map_err(|error| vault_error_to_js(&error))
}

/// Keep host read errors, including thrown getters and detached views, inside
/// the custody boundary. The intrinsic constructor reads the view's slots.
pub(super) async fn read_host_bytes(host: &JsValue, id: &str) -> Result<SecretValue, VaultError> {
    let invalid =
        || VaultError::Other("The host secret read failed or returned invalid bytes.".into());
    let retrieve = get_method(host, "retrieve").map_err(|_| invalid())?;
    let read_failure = |error| host_read_failure(&error, id).unwrap_or_else(invalid);
    let promise = retrieve.call1(host, &id.into()).map_err(read_failure)?;
    let result = JsFuture::from(Promise::resolve(&promise))
        .await
        .map_err(read_failure)?;
    if result.is_null() {
        return Err(VaultError::SecretNotFound {
            message: "The selected secret was not found in custody.".into(),
        });
    }
    let constructor = get_method(&js_sys::global(), "Uint8Array").map_err(|_| invalid())?;
    if !is_uint8_array(&result) {
        return Err(invalid());
    }
    let bytes: Uint8Array = Reflect::construct(&constructor, &Array::of1(&result))
        .map_err(|_| invalid())?
        .unchecked_into();
    let secret = SecretValue::from(bytes.to_vec());
    bytes.fill(0, 0, bytes.length());
    Ok(secret)
}

/// Preserve recognized read failures without forwarding the
/// exception, its path, or text supplied by the host.
fn host_read_failure(error: &JsValue, asset: &str) -> Option<VaultError> {
    let name = Reflect::get(error, &"name".into()).ok()?.as_string();
    if name.as_deref() == Some("DecryptionError") {
        return Some(VaultError::Decryption {
            message: "Custody could not decrypt the secret entry. Check the backend key and entry, then retry.".into(),
            path: asset.into(),
        });
    }
    let code = Reflect::get(error, &"code".into()).ok()?.as_string()?;
    let message = match code.as_str() {
        "ELOOP" | "EMLINK" => "Custody refused a linked secret entry. Remove the link and retry.",
        "EACCES" | "EPERM" | "ENOENT" | "EIO" | "EISDIR" | "ENOTDIR" | "ENAMETOOLONG" => {
            "Custody could not read the secret entry. Check the backend storage and retry."
        }
        _ => return None,
    };
    Some(VaultError::Filesystem {
        message: message.into(),
        path: asset.into(),
        permission: "read".into(),
        code: Some(code),
    })
}

/// Run the Node sealed-token handoff only after synchronous audit acknowledgement.
/// The Node wrapper holds the authenticated bytes and owns JS text decoding.
#[wasm_bindgen(js_name = "releaseHostSealedSecret")]
pub fn release_host_sealed_secret(
    audit_host: JsValue,
    operation: &str,
    asset: &str,
    jwe: &str,
    handoff: &Function,
) -> Result<JsValue, JsValue> {
    if !matches!(operation, "read" | "fetch" | "exec") {
        return Err(JsError::new("Invalid sealed-secret delivery operation.").into());
    }
    let record = get_method(&audit_host, "recordAudit")?;
    let sink = JsAuditSink {
        host: audit_host,
        record,
    };
    EmbeddedRelease::for_sdk(jwe, asset, operation, *uuid::Uuid::new_v4().as_bytes())
        .release_to_host(
            |record| sink.record_sync(record),
            || match handoff.call0(&JsValue::UNDEFINED) {
                Ok(value) if value.is_string() => Ok(value),
                Ok(value) if value.is_null() => Err(VaultError::TokenExpired {
                    message: "The sealed token expired before release.".into(),
                    can_refresh: false,
                }),
                _ => Err(VaultError::Other(
                    "The sealed-secret handoff failed.".into(),
                )),
            },
        )
        .map_err(|error| vault_error_to_js(&error))
}

/// JavaScript's signing callbacks are byte-oriented. The keeper selects the
/// operation and supplies its authorized name, fingerprint, suite and input.
#[async_trait::async_trait(?Send)]
impl SigningBackend for JsSecretBackend {
    async fn signing_suites(&self) -> Result<Vec<SigningAlgorithm>, VaultError> {
        let result = signing_callback(self, "signingSuites", &Array::new()).await?;
        decode_metadata(&result)
    }

    async fn generate_signing_key(
        &self,
        id: &str,
        algorithm: SigningAlgorithm,
    ) -> Result<(), VaultError> {
        let args = Array::of2(&id.into(), &algorithm.jose_alg().into());
        signing_callback(self, "generateSigningKey", &args).await?;
        Ok(())
    }

    async fn get_public_key(&self, id: &str) -> Result<SigningPublicKey, VaultError> {
        let result = signing_callback(self, "getPublicKey", &Array::of1(&id.into())).await?;
        decode_metadata(&result)
    }

    async fn sign_for_key(
        &self,
        id: &str,
        kid: &str,
        algorithm: SigningAlgorithm,
        data: &[u8],
    ) -> Result<CustodyOutcome<Vec<u8>>, VaultError> {
        let input = Uint8Array::from(data);
        // Keep a private view of the same allocation so cleanup cannot dispatch
        // through properties the callback installs on its view.
        let cleanup = Uint8Array::new(&input.buffer());
        let args = Array::of4(
            &id.into(),
            &kid.into(),
            &algorithm.jose_alg().into(),
            &input,
        );
        let outcome = signing_callback(self, "signForKey", &args)
            .await
            .and_then(decode_signing_outcome);
        // A host may transfer the buffer, leaving no accessible bytes to erase.
        let length = cleanup.length();
        if length != 0 {
            cleanup.fill(0, 0, length);
        }
        outcome
    }
}

/// Own the signature before later metadata access can change the host view.
/// No backend objects survive this boundary into the keeper.
fn decode_signing_outcome(result: JsValue) -> Result<CustodyOutcome<Vec<u8>>, VaultError> {
    let signature = signing_field(&result, "signature")?;
    if !is_uint8_array(&signature) {
        return Err(invalid_signing_callback());
    }
    // Construct from the typed array's internal slots, bypassing host
    // properties. Reflect catches the detached-buffer exception.
    let constructor =
        get_method(&js_sys::global(), "Uint8Array").map_err(|_| invalid_signing_callback())?;
    let bytes: Uint8Array = Reflect::construct(&constructor, &Array::of1(&signature))
        .map_err(|_| invalid_signing_callback())?
        .unchecked_into();
    if bytes.length() == 0 {
        return Err(invalid_signing_callback());
    }
    let mut outcome = CustodyOutcome::new(bytes.to_vec());
    let version = signing_field(&result, "version")?;
    if !version.is_undefined() {
        outcome.version = Some(version.as_string().ok_or_else(invalid_signing_callback)?);
    }
    let evidence = signing_field(&result, "evidence")?;
    if !evidence.is_undefined() {
        let evidence: FreshAction = decode_metadata(&evidence)?;
        outcome.evidence = Some(PresenceEvidence::new(evidence.mechanism, evidence.at));
    }
    Ok(outcome)
}

/// Presence metadata returned by this signature's callback.
#[derive(Deserialize)]
struct FreshAction {
    mechanism: String,
    at: u64,
}

fn invalid_signing_callback() -> VaultError {
    VaultError::Other("The host signing callback failed or returned invalid metadata.".into())
}

/// Read one result field without serializing the signature bytes.
fn signing_field(result: &JsValue, field: &str) -> Result<JsValue, VaultError> {
    Reflect::get(result, &field.into()).map_err(|_| invalid_signing_callback())
}

/// Keep JS exceptions and backend objects out of the audit port.
async fn signing_callback(
    backend: &JsSecretBackend,
    method: &str,
    args: &Array,
) -> Result<JsValue, VaultError> {
    let callback = get_method(&backend.host, method).map_err(|_| invalid_signing_callback())?;
    let promise = callback
        .apply(&backend.host, args)
        .map_err(|_| invalid_signing_callback())?;
    JsFuture::from(Promise::resolve(&promise))
        .await
        .map_err(|_| invalid_signing_callback())
}

/// Validate metadata without allowing JavaScript coercions to fabricate facts.
fn decode_metadata<T: serde::de::DeserializeOwned>(value: &JsValue) -> Result<T, VaultError> {
    let json = JSON::stringify(value)
        .ok()
        .and_then(|value| value.as_string())
        .ok_or_else(invalid_signing_callback)?;
    serde_json::from_str(&json).map_err(|_| invalid_signing_callback())
}

/// Separate signing operations share the host's configured backend and audit sink.
enum SigningOperation {
    Enroll { suite: String },
    PublicKey,
    Sign { kid: String, suite: String },
}

/// Dispatch signing operations from a trusted local SDK. The SDK validates its
/// process-local capability before submitting a sign request to this port.
#[wasm_bindgen(js_name = "runHostSigning")]
pub async fn run_host_signing(
    host: JsValue,
    audit_host: JsValue,
    id: String,
    command: String,
    payload: Vec<u8>,
    require_presence: bool,
) -> Result<JsValue, JsValue> {
    let payload = zeroize::Zeroizing::new(payload);
    // JavaScript JSON permits unpaired UTF-16 surrogates. Decode through the
    // host so they become invalid suite strings handled by the audited keeper.
    let invalid = || JsError::new("The host signing request is invalid.");
    let command = JSON::parse(&command).map_err(|_| invalid())?;
    let field = |name: &str| {
        Reflect::get(&command, &name.into())
            .ok()
            .and_then(|value| value.as_string())
            .ok_or_else(invalid)
    };
    let command = match field("operation")?.as_str() {
        "enroll" => SigningOperation::Enroll {
            suite: field("suite")?,
        },
        "publicKey" => SigningOperation::PublicKey,
        "sign" => SigningOperation::Sign {
            kid: field("kid")?,
            suite: field("suite")?,
        },
        _ => return Err(invalid().into()),
    };
    let backend = JsSecretBackend::new(host)?;
    let record = get_method(&audit_host, "recordAudit")?;
    let keeper = SigningKeeper::new(
        Box::new(backend),
        JsAuditSink {
            host: audit_host,
            record,
        },
    );
    let result = match command {
        SigningOperation::Enroll { suite } => keeper.enroll_key(&id, &suite).await.map(encode_key),
        SigningOperation::PublicKey => keeper.public_key_for_lease(&id).await.map(encode_key),
        SigningOperation::Sign { kid, suite } => keeper
            .sign(
                SignRequest {
                    backend: keeper.backend_type(),
                    key_ref: &id,
                    kid: &kid,
                    suite: &suite,
                    payload: &payload,
                    sink: Sink::TrustedEmbedder,
                    require_presence,
                },
                *uuid::Uuid::new_v4().as_bytes(),
                async || Ok(()),
            )
            .await
            .map(|jws| JsValue::from_str(&jws)),
    };
    result.map_err(|error| vault_error_to_js(&error))
}

/// Only public key metadata crosses the keeper boundary.
fn encode_key(key: SigningPublicKey) -> JsValue {
    JsValue::from_str(&serde_json::to_string(&key).expect("public key metadata is serializable"))
}
