//! Secret and signing-key storage for callers that supply their own host I/O.
//!
//! Backends perform storage and signing operations for their callers. An
//! embedding application is responsible for deciding who may call them and
//! for recording those decisions.

pub mod backend;
pub mod config;
pub mod errors;
#[doc(hidden)]
pub mod marker_lock;
pub mod signing;
pub mod types;
mod util;

/// Persistence primitives shared by backend storage and consumers of the
/// wrapping-key format. Their protocol is maintained across both stores.
#[doc(hidden)]
pub use util::persistent_key;

pub use backend::{
    BackendCapabilities, CustodyOutcome, InMemoryBackend, PresenceCapableBackend, PresenceEvidence,
    PresenceOperation, VouchingParty, get_backend_capabilities, is_presence_capable_backend,
};
pub use errors::VaultError;
pub use types::{BackendConfig, SecretValue, SigningAlgorithm, SigningPublicKey};
