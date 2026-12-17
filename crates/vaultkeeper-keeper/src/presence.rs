//! Validates a reported presence capability for a specific custody operation.

use vaultkeeper_custody::{
    VaultError,
    backend::{BackendCapabilities, PresenceOperation},
};

/// Recovery guidance for callers whose current instance cannot force presence.
const PRESENCE_PER_USE_QUALIFYING_BACKENDS: &str = "A qualifying backend forces a distinct, fresh human action per operation — \
     e.g. a YubiKey slot with a touch-per-operation policy or a gpg smartcard with \
     touch-to-sign (both cover every operation), or 1Password in per-access mode \
     (which enforces presence for reads only today, not writes). Switch to (or \
     reconfigure) such a backend, or drop the presence requirement.";

/// Require a fresh-action capability for this operation. The report must come
/// from the configured instance; a capability report is never evidence of action.
pub fn require_presence_capability(
    backend_type: &str,
    capabilities: &BackendCapabilities,
    operation: PresenceOperation,
) -> Result<(), VaultError> {
    if !capabilities.presence_per_use {
        return Err(VaultError::NotCapable {
            message: format!(
                "This operation required presence-per-use, but the active backend \
                 ('{}') cannot guarantee it. {PRESENCE_PER_USE_QUALIFYING_BACKENDS}",
                backend_type,
            ),
            backend_type: backend_type.to_string(),
            capability: "presencePerUse".to_string(),
        });
    }
    // Operation-aware, fail-closed: a capable instance that only forces presence
    // for some operations (an explicit `presence_enforced_operations` list) must
    // refuse a flagged operation it does not cover, rather than passing without a
    // fresh action. A `None` list means "all keyed operations" (a touch device).
    if !capabilities.enforces(operation) {
        let enforced_list = capabilities
            .presence_enforced_operations
            .as_ref()
            .map(|ops| {
                ops.iter()
                    .map(|op| op.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        return Err(VaultError::NotCapable {
            message: format!(
                "This '{operation}' operation required presence-per-use, but the active backend \
                 ('{}') only enforces a fresh per-use action for [{enforced_list}] — not \
                 '{operation}'. {PRESENCE_PER_USE_QUALIFYING_BACKENDS}",
                backend_type,
            ),
            backend_type: backend_type.to_string(),
            capability: "presencePerUse".to_string(),
        });
    }
    Ok(())
}
