//! Governed secret reads for code trusted to receive material.
//!
//! The keeper owns its backend and exposes neither that backend nor the
//! one-use authority required by its internal custody adapter. An embedder
//! must also prevent untrusted code from reaching custody by other means.

mod audit;
mod flow;

pub use audit::{AuditRecord, AuditSink, Decision, Outcome, Reason};
pub use flow::{Keeper, KeeperError, Operation, ReadRequest, RequestDigest, Sink};
