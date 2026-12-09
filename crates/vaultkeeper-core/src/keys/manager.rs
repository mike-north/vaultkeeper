//! KeyManager — handles key generation, rotation, and lookup.

use super::types::{KeyMaterial, KeyState, KeyStateSnapshot};
use crate::errors::VaultError;
use crate::util::time;
use std::sync::atomic::{AtomicU64, Ordering};

/// Monotonic counter to ensure unique key IDs even within the same millisecond.
static KEY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Manages encryption keys and rotation lifecycle.
pub struct KeyManager {
    state: Option<KeyState>,
}

impl KeyManager {
    /// Create a new uninitialized KeyManager.
    pub fn new() -> Self {
        Self { state: None }
    }

    /// Initialize the key manager, generating a fresh key.
    pub fn init(&mut self) -> Result<(), VaultError> {
        let key = Self::generate_key()?;
        self.state = Some(KeyState {
            current: key,
            previous: None,
            rotated_at_ms: None,
            grace_period_ms: None,
        });
        Ok(())
    }

    /// Get the current (active) key.
    pub fn get_current_key(&self) -> Result<&KeyMaterial, VaultError> {
        self.state
            .as_ref()
            .map(|s| &s.current)
            .ok_or(VaultError::Other("KeyManager not initialized".to_string()))
    }

    /// Get the previous key (if in grace period).
    pub fn get_previous_key(&mut self) -> Option<&KeyMaterial> {
        self.expire_previous_if_needed();
        self.state.as_ref().and_then(|s| s.previous.as_ref())
    }

    /// Find a key by its ID. Returns the key and whether it is the current key.
    pub fn find_key_by_id(&mut self, kid: &str) -> Option<(&KeyMaterial, bool)> {
        self.expire_previous_if_needed();
        let state = self.state.as_ref()?;
        if state.current.id == kid {
            return Some((&state.current, true));
        }
        if let Some(ref prev) = state.previous
            && prev.id == kid
        {
            return Some((prev, false));
        }
        None
    }

    /// Rotate the current key. The old key becomes `previous` for the grace period.
    pub fn rotate_key(&mut self, grace_period_ms: u64) -> Result<(), VaultError> {
        self.expire_previous_if_needed();

        let state = self
            .state
            .as_mut()
            .ok_or(VaultError::Other("KeyManager not initialized".to_string()))?;

        if state.previous.is_some() {
            return Err(VaultError::RotationInProgress {
                message: "A key rotation is already in progress".to_string(),
            });
        }

        let new_key = Self::generate_key()?;
        let old_current = std::mem::replace(&mut state.current, new_key);
        state.previous = Some(old_current);
        state.rotated_at_ms = Some(time::now_millis());
        state.grace_period_ms = Some(grace_period_ms);

        Ok(())
    }

    /// Lazily expire the previous key if the grace period has elapsed.
    fn expire_previous_if_needed(&mut self) {
        let Some(state) = self.state.as_mut() else {
            return;
        };
        if state.previous.is_none() {
            return;
        }
        if let (Some(rotated_at), Some(grace_ms)) = (state.rotated_at_ms, state.grace_period_ms) {
            let now = time::now_millis();
            if now >= rotated_at + u128::from(grace_ms) {
                state.previous = None;
                state.rotated_at_ms = None;
                state.grace_period_ms = None;
            }
        }
    }

    /// Replace the in-memory state with a persisted snapshot (see
    /// `keys::storage::load_key_state`).
    ///
    /// An expired grace period in the snapshot is dropped: the previous key
    /// is discarded and no grace period is restored. When the grace period is
    /// still active, the remaining duration is derived from the snapshot's
    /// absolute expiry so `expire_previous_if_needed` continues to work
    /// purely off the wall clock — correctness never depends on a live timer
    /// surviving the process restart this snapshot is recovering from.
    pub fn hydrate(&mut self, snapshot: KeyStateSnapshot) {
        let now = time::now_millis();

        if let (Some(previous), Some(expires_at)) =
            (snapshot.previous, snapshot.grace_period_expires_at_ms)
            && now < u128::from(expires_at)
        {
            let remaining_ms = (u128::from(expires_at) - now) as u64;
            self.state = Some(KeyState {
                current: snapshot.current,
                previous: Some(previous),
                rotated_at_ms: Some(now),
                grace_period_ms: Some(remaining_ms),
            });
            return;
        }

        self.state = Some(KeyState {
            current: snapshot.current,
            previous: None,
            rotated_at_ms: None,
            grace_period_ms: None,
        });
    }

    /// Capture the current state as a serializable snapshot for persistence
    /// (see `keys::storage::save_key_state`). The previous key and grace
    /// expiry are included only while the grace period is still active.
    pub fn snapshot(&mut self) -> Result<KeyStateSnapshot, VaultError> {
        self.expire_previous_if_needed();
        let state = self
            .state
            .as_ref()
            .ok_or(VaultError::Other("KeyManager not initialized".to_string()))?;

        let mut result = KeyStateSnapshot {
            current: state.current.clone(),
            previous: None,
            grace_period_expires_at_ms: None,
        };

        if let (Some(previous), Some(rotated_at), Some(grace_ms)) =
            (&state.previous, state.rotated_at_ms, state.grace_period_ms)
        {
            let expires_at = rotated_at + u128::from(grace_ms);
            result.previous = Some(previous.clone());
            // Saturate rather than wrap: the store writer rejects an expiry
            // past `Number.MAX_SAFE_INTEGER`, so an overflow fails closed.
            result.grace_period_expires_at_ms = Some(u64::try_from(expires_at).unwrap_or(u64::MAX));
        }

        Ok(result)
    }

    /// Emergency key revocation — removes the previous key immediately.
    pub fn revoke_key(&mut self) -> Result<(), VaultError> {
        let state = self
            .state
            .as_mut()
            .ok_or(VaultError::Other("KeyManager not initialized".to_string()))?;
        state.previous = None;

        // Generate a new current key
        let new_key = Self::generate_key()?;
        state.current = new_key;

        Ok(())
    }

    /// Generate a new 32-byte key with a unique ID.
    fn generate_key() -> Result<KeyMaterial, VaultError> {
        let mut key_bytes = vec![0u8; 32];
        getrandom::fill(&mut key_bytes).map_err(|e| VaultError::Other(e.to_string()))?;

        let ts = time::now_millis();
        let seq = KEY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = format!("k-{ts}-{seq}");

        Ok(KeyMaterial {
            id,
            key: key_bytes,
            created_at: time::now_secs(),
        })
    }
}

impl Default for KeyManager {
    fn default() -> Self {
        Self::new()
    }
}
