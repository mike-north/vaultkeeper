//! Read and initialize complete owner-only keys shared by persistent stores.

use std::path::Path;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::{VaultError, backend::HostPlatform};

const KEY_BYTES: usize = 32;

/// Resolve a missing read without treating an occupied directory entry as absent.
pub(crate) async fn read_if_present(
    host: &dyn HostPlatform,
    path: &Path,
) -> Result<Option<Vec<u8>>, VaultError> {
    match host.read_file(path).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code != "ENOENT") => {
            Err(err)
        }
        Err(original) => match host.file_exists(path).await {
            Ok(false) => Ok(None),
            // A concurrent publisher can fill the path between the failed
            // read and the existence check.
            Ok(true) => host.read_file(path).await.map(Some).map_err(|_| original),
            Err(_) => Err(original),
        },
    }
}

/// Open an established key without mutating the storage behind a sealed record.
pub(crate) async fn read_key(
    host: &dyn HostPlatform,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    read_key_if_present(host, path)
        .await?
        .ok_or_else(|| VaultError::Decryption {
            message: "Missing key material".to_string(),
            path: path.display().to_string(),
        })
}

async fn read_key_if_present(
    host: &dyn HostPlatform,
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    let Some(bytes) = read_if_present(host, path).await? else {
        return Ok(None);
    };
    let key = Zeroizing::new(bytes);
    if key.len() != KEY_BYTES {
        return Err(VaultError::Decryption {
            message: "Invalid key material: expected 32 bytes".to_string(),
            path: path.display().to_string(),
        });
    }
    Ok(Some(key))
}

/// Initialize an absent master key or return the winner selected by another writer.
pub(crate) async fn get_or_create_key(
    host: &dyn HostPlatform,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    open_key_for_write(host, path, None, Publication::Ordinary).await
}

/// Signing requires the dedicated atomic host operation, even on a host that
/// supports only ordinary publication for token state.
#[derive(Clone, Copy)]
pub(crate) enum Publication {
    Ordinary,
    Signing,
}

/// Permit explicitly requested repair only while opening for a write.
pub(crate) async fn open_key_for_write(
    host: &dyn HostPlatform,
    path: &Path,
    repair_path: Option<&Path>,
    publication: Publication,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match read_key_if_present(host, path).await {
        Ok(Some(key)) => return Ok(key),
        Ok(None) => (),
        Err(err @ VaultError::Decryption { .. }) => {
            return match repair_path {
                Some(repair_path) => repair_key(host, path, repair_path, publication).await,
                None => Err(err),
            };
        }
        Err(err) => return Err(err),
    }

    let candidate = generate_key()?;
    if publish(host, path, &candidate, publication).await? {
        return Ok(candidate);
    }
    read_key(host, path).await
}

fn generate_key() -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut candidate = Zeroizing::new(vec![0; KEY_BYTES]);
    getrandom::fill(&mut candidate)
        .map_err(|err| VaultError::Other(format!("Failed to generate key: {err}")))?;
    Ok(candidate)
}

async fn publish(
    host: &dyn HostPlatform,
    path: &Path,
    key: &[u8],
    publication: Publication,
) -> Result<bool, VaultError> {
    match publication {
        Publication::Ordinary => host.publish_file_if_absent(path, key).await,
        Publication::Signing => host.write_file_if_absent(path, key, 0o600).await,
    }
}

/// Select one complete key for every repairer. Keep the shared candidate until
/// the active key is installed, so an interrupted installation can be resumed.
async fn repair_key(
    host: &dyn HostPlatform,
    path: &Path,
    repair_path: &Path,
    publication: Publication,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut candidate = generate_key()?;
    if !publish(host, repair_path, &candidate, publication).await? {
        match read_key(host, repair_path).await {
            Ok(selected) => candidate = selected,
            Err(err) => return read_key(host, path).await.or(Err(err)),
        }
    }

    let active = match read_key(host, path).await {
        Ok(existing) => existing,
        Err(VaultError::Decryption { .. }) => {
            let mut suffix = [0; 9];
            getrandom::fill(&mut suffix).map_err(|err| {
                VaultError::Other(format!("Failed to generate key stage name: {err}"))
            })?;
            let stage =
                path.with_file_name(format!(".{}", Base64UrlUnpadded::encode_string(&suffix)));
            if !publish(host, &stage, &candidate, publication).await? {
                return Err(VaultError::Filesystem {
                    message: "Wrapping key staging path already exists".to_string(),
                    path: stage.display().to_string(),
                    permission: "write".to_string(),
                    code: Some("EEXIST".to_string()),
                });
            }
            if let Err(err) = host.rename_file(&stage, path).await {
                let _ = host.delete_file(&stage).await;
                return Err(err);
            }
            candidate
        }
        Err(err) => return Err(err),
    };
    let _ = host.delete_file(repair_path).await;
    Ok(active)
}
