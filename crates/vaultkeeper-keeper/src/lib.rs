//! Governed custody uses and sealed-token release for trusted embedders.
//!
//! The keeper owns its backend and exposes neither that backend nor the
//! one-use authority required by its internal custody adapter. An embedder
//! must also prevent untrusted code from reaching custody by other means.

mod audit;
#[cfg(unix)]
pub mod daemon;
mod embedded;
mod flow;
pub mod lease;
pub mod policy;
mod presence;
#[cfg(not(target_arch = "wasm32"))]
mod sealed;
mod signing;
mod vault_keys;

pub use audit::{AuditRecord, AuditSink, Decision, Outcome, Reason};
pub use embedded::EmbeddedRelease;
pub use flow::{
    Keeper, KeeperError, Operation, ReadRequest, RequestDigest, Sink, migrate_file_store,
};
pub use presence::require_presence_capability;
#[cfg(not(target_arch = "wasm32"))]
pub use sealed::{SealedToken, SealedTokenAdmission};
pub use signing::{SignRequest, SigningKeeper};
pub use vault_keys::{VaultKeyOperation, apply_vault_key_operation};
