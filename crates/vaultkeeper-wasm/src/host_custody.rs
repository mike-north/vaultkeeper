//! Runs administrative requests against JavaScript custody through the keeper.
//!
//! The binding constructs the owned backend and audit port for each request.
//! Its only operational dispatch targets are the keeper's typed methods.

use super::{JsAuditSink, JsSecretBackend, get_method, vault_error_to_js};
use js_sys::{Array, Promise, Reflect};
use vaultkeeper_core::backend::{BackendCapabilities, PresenceCapableBackend, PresenceOperation};
use vaultkeeper_core::{SecretValue, VaultError};
use vaultkeeper_keeper::Keeper;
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
    };
    result.map_err(|error| vault_error_to_js(&error))
}
