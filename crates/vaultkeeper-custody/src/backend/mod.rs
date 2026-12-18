//! Backend abstraction layer for vaultkeeper.
//!
//! All backends implement [`SecretBackend`]. OS-specific backends delegate
//! system calls through [`HostPlatform`].

pub mod dpapi;
pub mod file;
pub mod in_memory;
pub mod keychain;
mod outcome;
mod registry;
pub mod secret_tool;
mod signing_store;
mod types;
pub mod yubikey;

pub use dpapi::DpapiBackend;
pub use file::FileBackend;
pub use in_memory::InMemoryBackend;
pub use keychain::KeychainBackend;
pub use outcome::{CustodyOutcome, PresenceEvidence, VouchingParty};
pub use registry::BackendRegistry;
pub use secret_tool::SecretToolBackend;
#[doc(hidden)]
pub use types::FileStoreGuard;
pub(crate) use types::require_signing_suite;
pub use types::{
    ApprovalContext, BackendCapabilities, ExecOptions, ExecOutput, FileFingerprint,
    FileFingerprintStatus, HostPlatform, HttpRequest, HttpResponse, KeyUnlock, ListableBackend,
    Platform, PresenceCapableBackend, PresenceOperation, SecretBackend, SigningBackend,
    get_backend_capabilities, is_presence_capable_backend,
};
pub use yubikey::YubikeyBackend;

/// Decode a helper's Base64 plaintext into a buffer that is erased even if
/// the decoder has already written some secret bytes when it rejects the input.
fn decode_secret_base64(encoded: &[u8]) -> Result<crate::SecretValue, base64ct::Error> {
    use base64ct::{Base64, Encoding};
    use zeroize::Zeroizing;

    let encoded = std::str::from_utf8(encoded).map_err(|_| base64ct::Error::InvalidEncoding)?;
    let encoded = encoded.trim();
    let mut bytes = Zeroizing::new(vec![0; encoded.len()]);
    let len = Base64::decode(encoded, &mut bytes)?.len();
    bytes.truncate(len);
    Ok(crate::SecretValue::from(bytes))
}
