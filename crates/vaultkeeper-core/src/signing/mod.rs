//! Detached-payload Compact JWS signing stack (ML-DSA-87).
//!
//! Wire-compatible with the TypeScript reference implementation
//! (`packages/vaultkeeper/src/access/jws.ts`): RFC 7515 §7.2.2 detached
//! Compact JWS + RFC 7797 (`b64:false`) unencoded payload option, `alg:
//! ML-DSA-87` only. Classical signature algorithms are not supported.
//!
//! - [`ml_dsa`] holds the raw key-parsing and signature primitives.
//! - [`jws`] holds the pure JWS assembly/verification logic; it never parses
//!   or holds private key material — signing is delegated to a caller's
//!   [`crate::backend::SigningBackend`].

mod jws;

pub use jws::{create_detached_jws, verify_detached_jws};
pub use vaultkeeper_custody::signing::ml_dsa;
