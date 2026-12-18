//! Read and initialize complete owner-only keys shared by persistent stores.

use std::path::Path;

use zeroize::Zeroizing;

use crate::util::key_unlock::{decode_key, encode_key};
use crate::{VaultError, backend::HostPlatform};

const KEY_BYTES: usize = 32;

/// Shared wrapping-key filename for both signing identities and vault key state.
pub const KEY_WRAP_FILE: &str = ".keys.wrap";

/// The most bytes read from a key file (`.key`, `.k.r`) without following
/// links, matching the TypeScript library's `MAX_KEY_FILE_BYTES`. A larger
/// file is malformed key material and is never buffered whole.
pub(crate) const KEY_FILE_MAX_BYTES: u64 = 1024;

/// Decode the bytes of a key file already read, for callers that prove
/// ownership of a record against a key. See [`decode_key`].
pub(crate) use crate::util::key_unlock::decode_key as decode_key_file;

/// The most bytes read from a file-store entry or sealed record without
/// following links. Envelopes are far smaller; the cap only stops a planted
/// oversized (for example sparse) file from being read into memory.
pub(crate) const RECORD_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// How a key or record path is read.
///
/// The token state and the config directory's `.keys.wrap` are read through
/// links ([`Links::Follow`]). The file store's entries and its `.key` are read
/// with [`HostPlatform::read_regular_file`] ([`Links::Refuse`]): a writer of a
/// configured store directory could otherwise swap a checked entry for a link
/// to another file, or for a FIFO that blocks the read (issues #467, #471).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Links {
    Follow,
    Refuse,
}

impl Links {
    /// Read `path`. `max_len` bounds a [`Links::Refuse`] read (see
    /// [`HostPlatform::read_regular_file`]); a [`Links::Follow`] read is
    /// unchanged.
    async fn read(
        self,
        host: &dyn HostPlatform,
        path: &Path,
        max_len: u64,
    ) -> Result<Vec<u8>, VaultError> {
        match self {
            Self::Follow => host.read_file(path).await,
            Self::Refuse => host.read_regular_file(path, max_len).await,
        }
    }
}

/// Whether `err` reports a host that cannot read without following links
/// (code `ENOTSUP`, see [`HostPlatform::read_regular_file`]).
pub(crate) fn is_unsupported_read(err: &VaultError) -> bool {
    matches!(err, VaultError::Filesystem { code: Some(code), .. } if code == "ENOTSUP")
}

/// Resolve a missing read without treating an occupied directory entry as absent.
pub async fn read_if_present(
    host: &dyn HostPlatform,
    path: &Path,
) -> Result<Option<Vec<u8>>, VaultError> {
    read_if_present_with(host, path, Links::Follow, RECORD_MAX_BYTES).await
}

/// [`read_if_present`] reading with `links`. With [`Links::Refuse`], a link
/// or special file at `path` is an error (code `ELOOP`), and a file larger
/// than `max_len` is an error (code `EFBIG`), never absence.
pub(crate) async fn read_if_present_with(
    host: &dyn HostPlatform,
    path: &Path,
    links: Links,
    max_len: u64,
) -> Result<Option<Vec<u8>>, VaultError> {
    match links.read(host, path, max_len).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code != "ENOENT") => {
            Err(err)
        }
        Err(original) => {
            match host.file_exists(path).await {
                Ok(false) => Ok(None),
                // A concurrent publisher can fill the path between the failed
                // read and the existence check.
                Ok(true) => links
                    .read(host, path, max_len)
                    .await
                    .map(Some)
                    .map_err(|retry| match &retry {
                        // The path appeared during the probe but proved unsafe to read.
                        VaultError::Filesystem {
                            code: Some(code), ..
                        } if code == "EMLINK" => retry,
                        _ => original,
                    }),
                Err(_) => Err(original),
            }
        }
    }
}

/// Open an established key without mutating the storage behind a sealed record.
pub async fn read_key(
    host: &dyn HostPlatform,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    read_key_with(host, path, Links::Follow).await
}

/// [`read_key`] reading with `links`.
pub(crate) async fn read_key_with(
    host: &dyn HostPlatform,
    path: &Path,
    links: Links,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    read_key_if_present(host, path, links)
        .await?
        .ok_or_else(|| VaultError::Decryption {
            message: "Missing key material".to_string(),
            path: path.display().to_string(),
        })
}

async fn read_key_if_present(
    host: &dyn HostPlatform,
    path: &Path,
    links: Links,
) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    let invalid = || VaultError::Decryption {
        message: "Invalid key material: expected 32 bytes".to_string(),
        path: path.display().to_string(),
    };
    let bytes = match read_if_present_with(host, path, links, KEY_FILE_MAX_BYTES).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        // An oversized key file is malformed key material, as in the
        // TypeScript library, not a file that cannot be read.
        Err(VaultError::Filesystem {
            code: Some(code), ..
        }) if code == "EFBIG" => return Err(invalid()),
        Err(err) => return Err(err),
    };
    let bytes = Zeroizing::new(bytes);
    let key = decode_key(&host.key_unlock(), &bytes, &path.display().to_string())?;
    if key.len() != KEY_BYTES {
        return Err(invalid());
    }
    Ok(Some(key))
}

/// Signing requires the dedicated atomic host operation, even on a host that
/// supports only ordinary publication for token state.
#[derive(Clone, Copy)]
pub enum Publication {
    Ordinary,
    Signing,
}

/// Permit explicitly requested repair only while opening for a write.
///
/// An already-present key is returned from [`HostPlatform::read_file`] or
/// [`HostPlatform::read_regular_file`], both of which settle any pending
/// rename-fallback publication of a key file before they return (issue
/// #469), so a record is never sealed under a key that a renamer holding
/// `.vkl` is about to replace.
#[cfg(test)]
pub(crate) async fn open_key_for_write(
    host: &dyn HostPlatform,
    path: &Path,
    repair_path: Option<&Path>,
    publication: Publication,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    open_key_for_write_with(host, path, repair_path, publication, Links::Follow).await
}

async fn open_key_for_write_with(
    host: &dyn HostPlatform,
    path: &Path,
    repair_path: Option<&Path>,
    publication: Publication,
    links: Links,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match read_key_if_present(host, path, links).await {
        Ok(Some(key)) => return Ok(key),
        Ok(None) => (),
        Err(err @ VaultError::Decryption { .. }) => {
            return match repair_path {
                Some(repair_path) => repair_key(host, path, repair_path, publication, links).await,
                None => Err(err),
            };
        }
        Err(err) => return Err(err),
    }

    let candidate = generate_key()?;
    if publish(host, path, &candidate, publication).await? {
        return Ok(candidate);
    }
    read_key_with(host, path, links).await
}

/// Where the sealed records that depend on a key live: individual files, and
/// directories whose entries with given suffixes are sealed under it.
pub struct SealedRecords<'a> {
    pub files: &'a [&'a Path],
    pub dirs: &'a [SealedDir<'a>],
}

/// A directory holding records sealed under a key.
pub struct SealedDir<'a> {
    pub path: &'a Path,
    /// Filename suffixes of the records sealed under the key.
    pub suffixes: &'a [&'a str],
    /// Another key's records that can share this directory and a suffix.
    /// Only an entry proven to belong to that other key is not counted;
    /// anything that cannot be classified still counts as a dependent record.
    pub foreign: Option<&'a dyn ForeignRecords>,
}

/// Classifies entries that share a directory and suffix with another key's
/// records.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait ForeignRecords: Sync {
    /// Whether `path` is proven not to be sealed under the key being opened.
    /// Return `false` whenever that cannot be established.
    async fn owns(&self, host: &dyn HostPlatform, path: &Path) -> bool;
}

/// File-store secrets sealed under the `.key` beside them, which can share the
/// signing directory with signing identities sealed under `.keys.wrap`. Only
/// the established `.enc` name is shared; any other suffix is never a file
/// store secret. The entry and its `.key` must both be the directory's own
/// regular entries, not links to somewhere else.
pub struct FileStoreSecrets;

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ForeignRecords for FileStoreSecrets {
    async fn owns(&self, host: &dyn HostPlatform, path: &Path) -> bool {
        if !path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(".enc"))
        {
            return false;
        }
        if crate::backend::file::ensure_unaliased_entry(host, path)
            .await
            .is_err()
        {
            return false;
        }
        // File store entries are never read through a link.
        let Ok(Some(bytes)) =
            read_if_present_with(host, path, Links::Refuse, RECORD_MAX_BYTES).await
        else {
            return false;
        };
        let Ok(envelope) = std::str::from_utf8(&bytes) else {
            return false;
        };
        matches!(
            crate::backend::file::authenticates_secret_envelope(host, path, envelope).await,
            Ok(true)
        )
    }
}

impl SealedRecords<'_> {
    /// Name one existing record, or `None` when nothing depends on the key yet.
    ///
    /// Fails closed: a record file or directory that cannot be inspected is
    /// reported as a dependent record, because treating an unreadable
    /// directory as empty would let a repair destroy the key its records need.
    ///
    /// Directory entries are always read without following links
    /// ([`Links::Refuse`]), even when the key itself is read through them: a
    /// configured file store can share a scanned directory (such as the
    /// config directory's `signing/`), so a writer of it could otherwise plant
    /// a link or FIFO there. A link or special file cannot be read, so it
    /// counts as a dependent record and the key is not created or repaired.
    ///
    /// The one error returned is a host that cannot read without following
    /// links (code `ENOTSUP`, see [`HostPlatform::read_regular_file`]): it
    /// could not inspect any record, so it is reported as itself rather than
    /// as a record that blocks the key.
    async fn first(&self, host: &dyn HostPlatform) -> Result<Option<String>, VaultError> {
        for file in self.files {
            match host.file_exists(file).await {
                Ok(false) => {}
                Ok(true) => return Ok(Some(file.display().to_string())),
                Err(err) => {
                    return Ok(Some(format!(
                        "{} (could not be inspected: {err})",
                        file.display()
                    )));
                }
            }
        }
        for dir in self.dirs {
            let names = match host.list_dir(dir.path).await {
                Ok(names) => names,
                Err(err) => {
                    return Ok(Some(format!(
                        "{} (could not be listed: {err})",
                        dir.path.display()
                    )));
                }
            };
            for name in names {
                if !dir.suffixes.iter().any(|suffix| name.ends_with(suffix)) {
                    continue;
                }
                let path = dir.path.join(&name);
                // An entry that is gone, or is not an envelope at all, is not
                // sealed under any key. One that cannot be read still counts.
                match read_if_present_with(host, &path, Links::Refuse, RECORD_MAX_BYTES).await {
                    Ok(None) => continue,
                    Ok(Some(bytes)) if !crate::backend::file::is_encrypted_entry(&bytes) => {
                        continue;
                    }
                    Err(err) if is_unsupported_read(&err) => return Err(err),
                    Ok(Some(_)) | Err(_) => {}
                }
                if let Some(foreign) = dir.foreign
                    && foreign.owns(host, &path).await
                {
                    continue;
                }
                return Ok(Some(path.display().to_string()));
            }
        }
        Ok(None)
    }

    /// Every location named for abandonment: each file, and each record
    /// pattern in each directory.
    fn locations(&self) -> String {
        self.files
            .iter()
            .map(|file| file.display().to_string())
            .chain(self.dirs.iter().flat_map(|dir| {
                dir.suffixes
                    .iter()
                    .map(|suffix| dir.path.join(format!("*{suffix}")).display().to_string())
            }))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Open a wrapping key for a write, creating or repairing it only while no sealed
/// record depends on it. Replacing a malformed key, or creating a fresh key in
/// place of a missing one, under an existing record would make that record
/// permanently undecryptable, so both cases fail closed with a typed
/// [`VaultError::Decryption`].
///
/// `links` governs how the key and its repair candidate are read: the file
/// store refuses links ([`Links::Refuse`]); the config directory's
/// `.keys.wrap` follows them. Sealed records in directories are never read
/// through a link, even when the caller permits links to the wrapping key.
pub async fn open_key_for_write_unless_sealed(
    host: &dyn HostPlatform,
    path: &Path,
    repair_path: &Path,
    publication: Publication,
    sealed: SealedRecords<'_>,
    links: Links,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (message, malformed) = match read_key_if_present(host, path, links).await {
        Ok(Some(key)) => return Ok(key),
        Ok(None) => ("Missing key material".to_string(), false),
        Err(VaultError::Decryption { message, .. }) => (message, true),
        Err(err) => return Err(err),
    };
    let Some(record) = sealed.first(host).await? else {
        let repair = malformed.then_some(repair_path);
        return open_key_for_write_with(host, path, repair, publication, links).await;
    };
    let refusal = if malformed {
        "replace it"
    } else {
        "create a new key"
    };
    // A concurrent writer may have created or repaired the key, then sealed
    // its first record under it, since the read above. Only a key that is
    // still missing or malformed is refused below: any other failure (an
    // unreadable file, a stuck publication lock) may hide a valid key, so it
    // must surface as itself rather than as advice to delete sealed records.
    match read_key_if_present(host, path, links).await {
        Ok(Some(key)) => return Ok(key),
        Ok(None) | Err(VaultError::Decryption { .. }) => {}
        Err(err) => return Err(err),
    }
    Err(VaultError::Decryption {
        message: format!(
            "{message}. Refusing to {refusal} because sealed records depend on it \
             (for example {record}); restore the original key file from a backup, or, to \
             abandon them, delete the records sealed under it ({locations}; they cannot be \
             decrypted without this key)",
            locations = sealed.locations(),
        ),
        path: path.display().to_string(),
    })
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
    let contents = encode_key(&host.key_unlock(), key, &path.display().to_string())?;
    match publication {
        Publication::Ordinary => host.publish_file_if_absent(path, &contents).await,
        Publication::Signing => host.write_file_if_absent(path, &contents, 0o600).await,
    }
}

/// Select one complete key for every repairer. Keep the shared candidate until
/// the active key is installed, so an interrupted installation can be resumed.
async fn repair_key(
    host: &dyn HostPlatform,
    path: &Path,
    repair_path: &Path,
    publication: Publication,
    links: Links,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    // A copy-then-delete rename can expose a partially written active key.
    // Refuse before publishing even the shared candidate on such hosts.
    if !host.supports_atomic_rename() {
        return Err(VaultError::Filesystem {
            message: "Cannot repair key because this host does not support atomic rename; use a host with atomic rename support to repair it".to_string(),
            path: path.display().to_string(),
            permission: "write".to_string(),
            code: Some("ENOTSUP".to_string()),
        });
    }
    let mut candidate = generate_key()?;
    if !publish(host, repair_path, &candidate, publication).await? {
        match read_key_with(host, repair_path, links).await {
            Ok(selected) => candidate = selected,
            Err(err) => return read_key_with(host, path, links).await.or(Err(err)),
        }
    }

    let active = match read_key_with(host, path, links).await {
        Ok(existing) => existing,
        Err(VaultError::Decryption { .. }) => {
            let stage = repair_stage_path(path)?;
            if !publish(host, &stage, &candidate, publication).await? {
                return Err(VaultError::Filesystem {
                    message: "Key repair staging path already exists".to_string(),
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

/// Select a private sibling for replacing malformed active key material.
fn repair_stage_path(path: &Path) -> Result<std::path::PathBuf, VaultError> {
    let mut suffix = [0; 2];
    getrandom::fill(&mut suffix)
        .map_err(|err| VaultError::Other(format!("Failed to generate key stage name: {err}")))?;
    Ok(path.with_file_name(repair_stage_name(suffix)))
}

/// Encode every two-byte repair ticket as a distinct four-byte sibling name.
fn repair_stage_name(suffix: [u8; 2]) -> String {
    // The restricted first alphabet excludes prefixes used by persistent
    // protocol entries and the native host's `.vXX` inner stages. The other
    // twelve bits retain the full two-byte namespace without increasing the
    // four-byte path budget shared with `.key` and `.k.r`.
    const FIRST: &[u8; 16] = b"0123456789abcdfg";
    const REST: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let ticket = u16::from_be_bytes(suffix);
    let mut name = String::with_capacity(4);
    name.push('.');
    name.push(char::from(FIRST[usize::from(ticket >> 12)]));
    name.push(char::from(REST[usize::from((ticket >> 6) & 0x3f)]));
    name.push(char::from(REST[usize::from(ticket & 0x3f)]));
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ExecOptions, ExecOutput, Platform};
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// A host with no atomic rename, recording every attempted mutation.
    struct NonAtomicHost {
        mutations: Mutex<Vec<&'static str>>,
        config_dir: PathBuf,
    }

    #[async_trait::async_trait]
    impl HostPlatform for NonAtomicHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            _: &str,
            _: &[&str],
            _: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            unreachable!()
        }
        async fn read_file(&self, _: &Path) -> Result<Vec<u8>, VaultError> {
            Ok(b"malformed".to_vec())
        }
        async fn read_regular_file(&self, path: &Path, _: u64) -> Result<Vec<u8>, VaultError> {
            self.read_file(path).await
        }
        async fn list_dir(&self, _: &Path) -> Result<Vec<String>, VaultError> {
            Ok(Vec::new())
        }
        async fn write_file(&self, _: &Path, _: &[u8], _: u32) -> Result<(), VaultError> {
            self.mutations.lock().unwrap().push("write");
            Ok(())
        }
        async fn publish_file_if_absent(&self, _: &Path, _: &[u8]) -> Result<bool, VaultError> {
            self.mutations.lock().unwrap().push("publish");
            Ok(true)
        }
        async fn write_file_if_absent(
            &self,
            _: &Path,
            _: &[u8],
            _: u32,
        ) -> Result<bool, VaultError> {
            self.mutations.lock().unwrap().push("publish");
            Ok(true)
        }
        async fn file_exists(&self, _: &Path) -> Result<bool, VaultError> {
            Ok(true)
        }
        async fn delete_file(&self, _: &Path) -> Result<(), VaultError> {
            self.mutations.lock().unwrap().push("delete");
            Ok(())
        }
        async fn rename_file(&self, _: &Path, _: &Path) -> Result<(), VaultError> {
            self.mutations.lock().unwrap().push("rename");
            Ok(())
        }
        fn platform(&self) -> Platform {
            Platform::Linux
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    /// Repair must refuse before creating a candidate or altering any key path.
    #[tokio::test]
    async fn repair_requires_atomic_rename_before_any_mutation() {
        for publication in [Publication::Ordinary, Publication::Signing] {
            let host = NonAtomicHost {
                mutations: Mutex::new(Vec::new()),
                config_dir: PathBuf::from("/vault"),
            };
            let err = open_key_for_write(
                &host,
                Path::new("/vault/.key"),
                Some(Path::new("/vault/.k.r")),
                publication,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "ENOTSUP"),
                "{err:?}"
            );
            let message = err.to_string();
            assert!(message.contains("Cannot repair"), "{message}");
            assert!(message.contains("atomic rename"), "{message}");
            assert!(message.contains("use a host"), "{message}");
            assert!(host.mutations.lock().unwrap().is_empty());
        }
    }

    /// A key that is missing on the first read, beside an existing sealed
    /// record, then unreadable (EACCES) on the confirming re-read.
    struct UnreadableOnRecheck {
        reads: Mutex<usize>,
        config_dir: PathBuf,
        /// The code the sealed record's read fails with.
        record_code: &'static str,
        /// Code returned once the key appears after the first read.
        key_code: &'static str,
        /// Whether the existence probe sees the raced key.
        key_present: bool,
    }

    fn fs_error(path: &Path, code: &str) -> VaultError {
        VaultError::Filesystem {
            message: format!("{code}: {}", path.display()),
            path: path.display().to_string(),
            permission: "read".to_string(),
            code: Some(code.to_string()),
        }
    }

    #[async_trait::async_trait]
    impl HostPlatform for UnreadableOnRecheck {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            _cmd: &str,
            _args: &[&str],
            _options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            unreachable!()
        }
        /// This double has no links or special files to refuse.
        async fn read_regular_file(
            &self,
            path: &Path,
            _max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.read_file(path).await
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            // The sealed record itself is unreadable, so it still counts.
            if path.ends_with("record.enc") {
                return Err(fs_error(path, self.record_code));
            }
            let mut reads = self.reads.lock().unwrap();
            *reads += 1;
            Err(fs_error(
                path,
                if *reads == 1 { "ENOENT" } else { self.key_code },
            ))
        }
        async fn write_file(&self, _: &Path, _: &[u8], _: u32) -> Result<(), VaultError> {
            unreachable!()
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            Ok(self.key_present && path.file_name().is_some_and(|name| name == ".key"))
        }
        async fn delete_file(&self, _path: &Path) -> Result<(), VaultError> {
            unreachable!()
        }
        async fn list_dir(&self, _path: &Path) -> Result<Vec<String>, VaultError> {
            Ok(vec!["record.enc".to_string()])
        }
        fn platform(&self) -> Platform {
            Platform::Linux
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    /// The confirming re-read after finding a sealed record must not turn a
    /// filesystem failure (which may hide a key a concurrent writer already
    /// published) into a missing-key refusal that advises deleting records.
    #[tokio::test]
    async fn recheck_failure_is_not_reported_as_missing_key() {
        let host = UnreadableOnRecheck {
            reads: Mutex::new(0),
            config_dir: PathBuf::from("/vault"),
            record_code: "EACCES",
            key_code: "EACCES",
            key_present: false,
        };
        let dir = Path::new("/vault/file");
        let err = open_key_for_write_unless_sealed(
            &host,
            &dir.join(".key"),
            &dir.join(".k.r"),
            Publication::Ordinary,
            SealedRecords {
                files: &[],
                dirs: &[SealedDir {
                    path: dir,
                    suffixes: &[".enc"],
                    foreign: None,
                }],
            },
            Links::Follow,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "EACCES"),
            "{err:?}"
        );
        assert_eq!(*host.reads.lock().unwrap(), 2);
    }

    /// A host that cannot read a record without following links (`ENOTSUP`)
    /// inspected nothing: the scan reports that error as itself instead of
    /// as a dependent record that advises deleting records.
    #[tokio::test]
    async fn unsupported_record_read_propagates_from_the_sealed_record_scan() {
        let host = UnreadableOnRecheck {
            reads: Mutex::new(0),
            config_dir: PathBuf::from("/vault"),
            record_code: "ENOTSUP",
            key_code: "EACCES",
            key_present: false,
        };
        let dir = Path::new("/vault/file");
        let err = open_key_for_write_unless_sealed(
            &host,
            &dir.join(".key"),
            &dir.join(".k.r"),
            Publication::Ordinary,
            SealedRecords {
                files: &[],
                dirs: &[SealedDir {
                    path: dir,
                    suffixes: &[".enc"],
                    foreign: None,
                }],
            },
            Links::Follow,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "ENOTSUP"),
            "{err:?}"
        );
        // The key is read once; no confirming re-read follows the scan.
        assert_eq!(*host.reads.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn a_raced_key_with_an_extra_link_is_refused_instead_of_reported_missing() {
        let host = UnreadableOnRecheck {
            reads: Mutex::new(0),
            config_dir: PathBuf::from("/vault"),
            record_code: "EACCES",
            key_code: "EMLINK",
            key_present: true,
        };
        let result = read_key_with(&host, Path::new("/vault/file/.key"), Links::Refuse).await;
        assert!(
            matches!(result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "EMLINK")
        );
    }

    /// The replacement stage must fit anywhere `.key`, the shortest active
    /// key filename, and its equally short repair candidate already fit.
    #[test]
    fn repair_stage_respects_shortest_key_path_budget() {
        let active = Path::new("/vault/.key");
        let stage = repair_stage_path(active).unwrap();
        assert_ne!(stage, active);
        assert!(stage.file_name().unwrap().len() <= ".key".len());
    }

    /// Every possible replacement name occupies a namespace distinct from
    /// native host publication stages and persistent protocol entries. This
    /// prevents a random repair ticket from becoming its own inner stage.
    #[test]
    fn repair_stage_namespace_is_disjoint_from_publication_protocol() {
        let mut names = std::collections::HashSet::new();
        for value in 0..=u16::MAX {
            let name = repair_stage_name(value.to_be_bytes());
            assert_eq!(name.len(), ".000".len());
            assert!(names.insert(name.clone()), "duplicate repair stage {name}");
            assert!(!name.to_ascii_lowercase().starts_with(".v"));
            for reserved in [".key", ".k.r", ".vkl", ".enc"] {
                assert!(!name.eq_ignore_ascii_case(reserved));
            }
        }
    }
}
