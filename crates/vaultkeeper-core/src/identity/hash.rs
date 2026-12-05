//! Executable hashing utilities.

use crate::backend::HostPlatform;
use crate::errors::VaultError;
use sha2::{Digest, Sha384};
use std::fmt::Write;
use std::path::Path;

/// Compute the SHA-384 hex digest of the file at `path` using the
/// given [`HostPlatform`] for file I/O.
pub async fn hash_executable(host: &dyn HostPlatform, path: &Path) -> Result<String, VaultError> {
    let content = host.read_file(path).await?;
    Ok(sha384_hex(&content))
}

/// Compute the SHA-384 hex digest of raw bytes.
pub fn hash_bytes(data: &[u8]) -> String {
    sha384_hex(data)
}

fn sha384_hex(data: &[u8]) -> String {
    let digest = Sha384::digest(data);
    let mut hex = String::with_capacity(96);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_bytes_produces_hex_sha384() {
        // echo -n "hello" | sha384sum
        let hash = hash_bytes(b"hello");
        assert_eq!(
            hash,
            "59e1748777448c69de6b800d7a33bbfb9ff1b463e44354c3553bcdb9c666fa90125a3c79f90397bdf5f6a13de828684f"
        );
    }

    #[test]
    fn hash_empty_input() {
        // echo -n "" | sha384sum
        let hash = hash_bytes(b"");
        assert_eq!(
            hash,
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
    }
}
