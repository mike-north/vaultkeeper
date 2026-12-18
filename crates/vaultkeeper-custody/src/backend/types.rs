//! Backend trait definitions and host platform abstraction.

use super::outcome::CustodyOutcome;
use crate::errors::VaultError;
use crate::types::{SigningAlgorithm, SigningPublicKey};
pub use crate::util::key_unlock::KeyUnlock;
use std::path::{Path, PathBuf};

/// Process-lifetime ownership of a file store. Dropping initiates release
/// on cancellation, while a completed mutation awaits release before returning.
#[doc(hidden)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait FileStoreGuard: Send {
    async fn release(self: Box<Self>) -> Result<(), VaultError>;
}

/// Output from a subprocess execution.
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Platform identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Darwin,
    Linux,
    Windows,
}

/// Options for [`HostPlatform::exec`] (issue #239).
///
/// Every field is optional, and omitting all of them preserves the exact
/// pre-#239 `exec` behavior: no stdin piped in, the child inherits the host
/// process's environment unchanged, and the child inherits the host
/// process's current working directory unchanged. `#[derive(Default)]`
/// (all-`None`) is exactly that pre-#239 behavior.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecOptions<'a> {
    /// Bytes piped to the child process's stdin. `None` pipes nothing in
    /// (the pre-#239 default).
    pub stdin: Option<&'a [u8]>,
    /// Extra/overriding environment variables layered onto the host
    /// process's inherited environment — existing variables not named here
    /// are preserved, mirroring the Node bridge's `{ ...process.env, ...env }`
    /// spread. `None` leaves the environment untouched (the pre-#239
    /// default).
    pub env: Option<&'a [(&'a str, &'a str)]>,
    /// Working directory for the child process. `None` inherits the host
    /// process's current working directory (the pre-#239 default).
    pub cwd: Option<&'a Path>,
}

/// A minimal HTTP request description for [`HostPlatform::http_fetch`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// The response produced by [`HostPlatform::http_fetch`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Context for a [`HostPlatform::prompt_approval`] request.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalContext<'a> {
    /// Short machine-readable identifier for the action being approved
    /// (e.g. `"delegated-fetch"`).
    pub action: &'a str,
    /// Human-readable detail shown to the approver (e.g. the resolved URL).
    pub detail: &'a str,
}

/// Metadata that identifies one published version of a file.
///
/// Device and inode distinguish atomic replacements even when size and
/// modification time coincide. Precision must come from the host filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFingerprint {
    /// Device or volume on which the file identity is unique.
    pub device: u64,
    /// File identity on the device (up to 128 bits on Windows).
    pub inode: u128,
    /// File length in bytes.
    pub size: u64,
    /// Modification time in nanoseconds since the Unix epoch.
    pub modified_ns: i128,
}

/// A host's metadata observation, including whether the host supplies the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFingerprintStatus {
    /// Metadata for the file at the requested path.
    Present(FileFingerprint),
    /// The filesystem reported that the target does not exist.
    Absent,
    /// The host supplies no fingerprint operation. Filesystem failures from
    /// an implemented operation are returned as errors instead.
    NotImplemented,
}

/// Host platform abstraction for OS interactions.
///
/// In native mode, implementations use `std::process::Command` and `std::fs`.
/// In WASM mode, implementations call back into JavaScript host functions.
///
/// # No-reentrancy contract
///
/// No `HostPlatform` method may call back into the vault (no `VaultKeeper`
/// method calls, no `authorize()`/`setup()`) during its own execution. Core
/// does not guard against reentrant calls; a host callback that violates
/// this can deadlock or corrupt in-flight state.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait HostPlatform: Send + Sync {
    /// Execute a subprocess, returning stdout, stderr, and exit code.
    ///
    /// `options` (issue #239) carries stdin, environment overrides, and a
    /// working directory — all optional. Passing `ExecOptions::default()`
    /// (or omitting all its fields) reproduces the pre-#239 3-argument
    /// `exec(cmd, args, stdin)` behavior exactly.
    async fn exec(
        &self,
        cmd: &str,
        args: &[&str],
        options: ExecOptions<'_>,
    ) -> Result<ExecOutput, VaultError>;

    /// Perform an HTTP request through the host's networking stack (native:
    /// a real HTTP client the host wires in; WASM: the global `fetch`).
    ///
    /// This is a Phase 0 primitive (issue #239): no core consumer calls it
    /// yet — the delegated-access port (a later issue) is the first real
    /// caller. The default implementation fails with [`VaultError::Fetch`]
    /// so existing hosts and test doubles don't need to implement real
    /// networking just to satisfy the trait; a host opts in by overriding
    /// this method.
    async fn http_fetch(&self, request: HttpRequest) -> Result<HttpResponse, VaultError> {
        Err(VaultError::Fetch {
            message: format!(
                "http_fetch is not implemented by this host platform (requested {})",
                request.url
            ),
            url: request.url,
        })
    }

    /// Ask a human to approve a sensitive action.
    ///
    /// This is an **optional** host capability (issue #239): hosts without an
    /// interactive approval mechanism keep this default, which fails closed
    /// (`Ok(false)`) rather than silently allowing. No consumer wires this up
    /// yet — a later phase gates a real action behind it.
    async fn prompt_approval(&self, _context: ApprovalContext<'_>) -> Result<bool, VaultError> {
        Ok(false)
    }

    /// Read a file.
    ///
    /// The core opens an existing key for a write with this read and then
    /// seals records under the bytes it returns. A host whose publication can
    /// fall back to check-then-rename under a lock (the built-in hosts' `.vkl`
    /// fallback) must not return key material that a pending rename is about
    /// to replace: for key files it waits for that lock and reads again inside
    /// it, failing (never returning the provisional bytes) if the wait times
    /// out. The native and WASM Node hosts do this for `.key`, `.k.r`,
    /// `.keys.wrap`, `.keys.wrap.r` and `keys.enc` (issue #469).
    ///
    /// This settle contract belongs to the key files, not to this method: any
    /// host method the core uses to read one of those files (this one, or any
    /// other read method added for them) must honour it the same way. A
    /// `.vkl` that is never released and cannot be reclaimed therefore makes
    /// key reads fail after the wait, not only writes.
    /// Refuse those key files with code `EMLINK` if the opened inode still
    /// has more than one name after publication settles.
    async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError>;

    /// Read a regular file of at most `max_len` bytes through one handle,
    /// without following a link at its final path component and without
    /// blocking on a special file.
    ///
    /// The file store reads every entry and its `.key` through this method
    /// (issues #467, #471). Checking a path and then reading it by name
    /// leaves a window in which a writer of the store directory can swap in
    /// a link to another file, or plant a FIFO that blocks the read forever.
    /// When `max_len` is zero, check the leaf's metadata without opening it
    /// for data access. File-store mutations use this probe so unreadable
    /// records can still be replaced or removed once their link count is checked.
    /// An otherwise valid nonempty file reports `EFBIG` after the type and link checks.
    /// For a positive cap, implementations must:
    ///
    /// - open the path without following a link at its final component
    ///   (POSIX `O_NOFOLLOW`; on Windows, refuse a path whose `lstat` is not
    ///   a regular file and require the opened handle to have the file
    ///   identity that `lstat` inspected);
    /// - never block while opening (POSIX `O_NONBLOCK`), so a FIFO is
    ///   reported rather than waited on, and never acquire a controlling
    ///   terminal (`O_NOCTTY`);
    /// - check that the **opened handle** is a regular file with at most one
    ///   hard link and no larger than `max_len` bytes. Read through that same handle,
    ///   reading no more than `max_len + 1` bytes so a file that grows past
    ///   the cap after the check is still refused without being buffered.
    ///
    /// Report a missing path as [`VaultError::Filesystem`] with code
    /// `ENOENT`; a link, directory, FIFO, socket, device or other non-regular
    /// file as [`VaultError::Filesystem`] with code `ELOOP`; a file with
    /// multiple hard links with code `EMLINK`; and a file larger than
    /// `max_len` with code `EFBIG`. When publication temporarily adds a
    /// staging link, settle the publication before retrying the check.
    /// Any other failure is a [`VaultError::Filesystem`] carrying the host's
    /// code.
    ///
    /// This method is required: a host must not fall back to
    /// [`HostPlatform::read_file`], which follows links. A host that cannot
    /// make these guarantees should fail with code `ENOTSUP`, which the file
    /// store propagates rather than treating the entry as unreadable. Hosts
    /// whose storage has no links or special files (for example an in-memory
    /// test double) can delegate to `read_file`.
    async fn read_regular_file(&self, path: &Path, max_len: u64) -> Result<Vec<u8>, VaultError>;

    /// Read a regular file for a file-store snapshot without modifying disk.
    /// Enforce the same size and link-count checks as `read_regular_file`,
    /// but refuse an unsettled publication instead of taking its lock. With
    /// `follow`, hosts may follow the final link for a signing wrapping key.
    /// Hosts whose ordinary read settles publication by writing must override
    /// this method. The default conservatively refuses links in either mode.
    async fn read_regular_file_snapshot(
        &self,
        path: &Path,
        max_len: u64,
        _follow: bool,
    ) -> Result<Vec<u8>, VaultError> {
        self.read_regular_file(path, max_len).await
    }

    /// Write a file with the given Unix permission `mode` (e.g. `0o600`).
    /// On non-Unix platforms the mode hint may be ignored.
    async fn write_file(&self, path: &Path, content: &[u8], mode: u32) -> Result<(), VaultError>;

    /// Publish a complete file only if its destination does not already exist.
    ///
    /// Returns `true` on publication or `false` if the destination is occupied.
    /// A failed write must leave the destination untouched. The default
    /// reports [`VaultError::LockingNotSupported`] without writing anything.
    async fn write_file_if_absent(
        &self,
        path: &Path,
        _content: &[u8],
        _mode: u32,
    ) -> Result<bool, VaultError> {
        Err(VaultError::LockingNotSupported {
            message: format!(
                "Atomic file creation is not supported for {}",
                path.display()
            ),
        })
    }

    /// Check whether a directory entry exists, including a dangling symlink.
    async fn file_exists(&self, path: &Path) -> Result<bool, VaultError>;

    /// Resolve a path to its canonical filesystem location if it exists.
    ///
    /// Return the input for a missing path and `None` when this host does not
    /// support alias resolution. Virtual hosts without aliases can return
    /// their input directly. Explicit file stores require this capability.
    async fn canonicalize_path(&self, _path: &Path) -> Result<Option<PathBuf>, VaultError> {
        Ok(None)
    }

    /// Delete a file. Returns `Ok(())` if the file was deleted.
    async fn delete_file(&self, path: &Path) -> Result<(), VaultError>;

    /// Publish complete bytes with owner-only permissions at an absent path.
    /// Return `false` when the destination already exists. Implementations
    /// must make the complete bytes visible atomically without replacement.
    /// Hosts that cannot provide this guarantee fail closed on initialization.
    async fn publish_file_if_absent(
        &self,
        path: &Path,
        content: &[u8],
    ) -> Result<bool, VaultError> {
        self.write_file_if_absent(path, content, 0o600).await
    }

    /// Replace `to` with `from`, e.g. for write-to-temp-then-rename
    /// persistence (see `keys::storage`). Real hosts (native, wasm) must
    /// implement this with a genuine atomic filesystem rename — on POSIX and
    /// Windows that is atomic, and callers rely on it to guarantee a
    /// concurrent reader never observes a half-written file.
    ///
    /// The default implementation (read `from`, write it to `to`, delete
    /// `from`) is **not** atomic and does **not** satisfy that requirement —
    /// it exists only so test doubles that don't exercise this path can skip
    /// overriding it. Any host backing real persistence must override this
    /// with a true atomic rename rather than relying on the default.
    async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
        let data = self.read_file(from).await?;
        self.write_file(to, &data, 0o600).await?;
        self.delete_file(from).await
    }

    /// Whether [`HostPlatform::rename_file`] is a genuine atomic rename that
    /// fails when `from` does not exist (POSIX `rename(2)`, Windows
    /// `MoveFileExW`), rather than the default read-write-delete copy.
    ///
    /// The key-state lock (see [`HostPlatform::try_create_lock_file`]) moves
    /// a lock file aside with `rename_file` so that only one writer ever acts
    /// on a given lock file (issue #459). With a non-atomic rename two
    /// writers could both "move" the same lock, so key-state writes to an
    /// existing store fail closed with [`VaultError::LockingNotSupported`]
    /// unless this returns `true`. The default is `false`, so a host that
    /// inherits the default `rename_file` cannot silently run the lock
    /// protocol on top of it. `NativeHostPlatform` and the WASM bridge (when
    /// the JS host provides `renameFile`) return `true`.
    fn supports_atomic_rename(&self) -> bool {
        false
    }

    /// Try to take an OS-level exclusive lock on the file `path` without
    /// waiting: `flock(LOCK_EX | LOCK_NB)` on Unix, `LockFileEx` on Windows,
    /// or an equivalent that the OS releases when the holder exits or
    /// crashes.
    ///
    /// Create `path` if it is missing (owner-only, never following a
    /// symbolic link) and never delete it: every process must lock the same
    /// file, so a lock file that is removed and recreated would let two
    /// holders lock different files. Return:
    ///
    /// - `Ok(Some(guard))` when this call now holds the lock. Dropping the
    ///   guard releases it.
    /// - `Ok(None)` when another holder (in this or another process) has it.
    ///   Two calls in one process must exclude each other too.
    /// - `Err(VaultError::LockingNotSupported)` when this host or this
    ///   filesystem has no such lock. This is the default.
    /// - Any other error for a genuine failure, which the caller propagates.
    ///
    /// Core's key-state storage holds this lock on `keys.enc.oslock`, beside
    /// `keys.enc`, for each whole read-modify-write of an existing
    /// `keys.enc`, outside the `keys.enc.lock` marker protocol (see
    /// [`HostPlatform::try_create_lock_file`]). The marker protocol alone has
    /// a residual window between its pre-publication check and the
    /// `keys.enc` rename (issue #459). Writers that hold this OS lock never
    /// run inside it at the same time, so among them no update can be lost.
    /// Writers without it (hosts that return `LockingNotSupported`, such as
    /// the WASM bridge, and the TypeScript library, none of which can take
    /// an OS lock from Node.js) keep interoperating through the marker
    /// protocol alone, and the residual window remains between them and
    /// any other writer. `NativeHostPlatform` implements it.
    async fn try_lock_exclusive(&self, path: &Path) -> Result<Option<Box<dyn Send>>, VaultError> {
        Err(VaultError::LockingNotSupported {
            message: format!(
                "OS-level exclusive file locking is not supported by this host platform \
                 (requested {}).",
                path.display()
            ),
        })
    }

    /// List filenames in a directory. Returns an empty vec if the dir doesn't exist.
    async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError>;

    /// List the names a backend can open as records, for inventories that
    /// derive membership from the directory rather than from an index.
    ///
    /// Apply `include` to each entry name folded to ASCII lowercase, before
    /// touching the entry, and return the folded names of included entries
    /// that resolve to regular files, following symbolic links. Omit entries
    /// that are confirmed absent at the folded spelling (a dangling or
    /// cyclic link, or an uppercase name on a case-sensitive volume) and
    /// entries that resolve to anything other than a regular file. Keep an
    /// entry whose resolution fails for any other reason, so the caller
    /// reports that failure when it reads the record. A missing directory
    /// yields an empty vec; every other enumeration failure, including a
    /// failure reading one entry, is an error.
    ///
    /// The default fails closed: a host that cannot make these guarantees
    /// must not let an unreadable directory look like an empty inventory.
    async fn list_dir_for_lowercase_lookup(
        &self,
        path: &Path,
        _include: Box<dyn for<'name> Fn(&'name str) -> bool + Send + Sync>,
    ) -> Result<Vec<String>, VaultError> {
        Err(VaultError::Filesystem {
            message: format!(
                "Cannot list records in {}: this host platform does not support strict \
                 record listing",
                path.display()
            ),
            path: path.display().to_string(),
            permission: "read".to_string(),
            code: Some("ENOTSUP".to_string()),
        })
    }

    /// Atomically create `path` if and only if it does not already exist
    /// (POSIX `O_EXCL` semantics), writing `content` as its bytes. This is
    /// the sole primitive an advisory cross-process lock is built on (issue
    /// #322): "holding the lock" *is* "having successfully created this
    /// file"; releasing it is an ordinary [`HostPlatform::delete_file`] call
    /// on the same path. Core's key-state storage takes this lock for every
    /// read-modify-write of an existing `keys.enc`: lease revocations
    /// (`mutate_revocation_state`) and token-key rotation/revocation
    /// (`VaultKeeper::rotate_key`/`revoke_key`). The lock file holds an
    /// epoch-millisecond timestamp and a per-holder random nonce. A stale
    /// lock is taken over, and a holder's own lock is released, by first
    /// moving it to a unique sibling name with [`HostPlatform::rename_file`]
    /// (so only one writer ever acts on a given lock file) and then
    /// inspecting what was moved; a lock that turns out to be another
    /// writer's is put back with this method. Hosts implementing this method
    /// must therefore also implement `rename_file` as a genuine atomic
    /// rename that fails when `from` no longer exists, and report it through
    /// [`HostPlatform::supports_atomic_rename`]; without that the lock fails
    /// closed with [`VaultError::LockingNotSupported`].
    ///
    /// # Contention
    ///
    /// A caller that loses the race (the file already exists) gets
    /// [`VaultError::Filesystem`] with `permission: "lock"` and, when the
    /// host can supply one, `code: Some("EEXIST".to_string())` — that is the
    /// specific shape callers match on to distinguish "someone else holds
    /// this lock right now" from a genuine I/O failure (wrong permissions,
    /// disk full, etc., which propagate as `Filesystem` with a different or
    /// absent `code` and must not be treated as contention). The caller
    /// decides whether to retry, and whether a sufficiently old lock counts
    /// as abandoned and eligible for takeover — this primitive itself has no
    /// concept of staleness.
    ///
    /// # Default implementation — fails closed, not a silent no-op
    ///
    /// The default implementation refuses with the dedicated
    /// [`VaultError::LockingNotSupported`] variant (not `VaultError::Other`,
    /// which callers must be able to treat as a genuine failure rather than
    /// this specific "no locking on this host" signal) rather than silently
    /// succeeding. A permissive no-op default here (e.g. always returning
    /// `Ok(())`) would let two overlapping writers both believe they hold an
    /// exclusive lock — recreating exactly the last-writer-wins bug issue
    /// #322 exists to fix, just one layer up.
    ///
    /// Key-state writes to an existing store propagate that error: on a host
    /// that does not override this method, rotating or revoking the token key
    /// and revoking a lease fail with `LockingNotSupported` (issue #382).
    /// Reading key state and creating it for the first time (which uses
    /// [`HostPlatform::publish_file_if_absent`]) do not need the lock.
    /// `NativeHostPlatform` (`crates/vaultkeeper-cli/src/host.rs`) overrides
    /// this with a real `O_EXCL` file create, and the WASM bridge forwards it
    /// to the JS host's `tryCreateLockFile`.
    async fn try_create_lock_file(&self, path: &Path, content: &[u8]) -> Result<(), VaultError> {
        let _ = content;
        Err(VaultError::LockingNotSupported {
            message: format!(
                "Exclusive lock-file creation is not supported by this host platform \
                 (requested {}).",
                path.display()
            ),
        })
    }

    /// When `path` was last modified, in milliseconds since the Unix epoch,
    /// or `Ok(None)` when it does not exist or the host cannot tell.
    ///
    /// Hosts should judge the directory entry itself, without following a
    /// symbolic link, and report `Ok(None)` for anything other than a regular
    /// file: the key-state lock's sweep of stale aside files reads an entry
    /// only after this reports a time for it, so it never reads through a
    /// link or opens a FIFO on such a host.
    ///
    /// The key-state lock (see [`HostPlatform::try_create_lock_file`]) uses
    /// it to reclaim a lock file whose marker is empty or not a timestamp —
    /// left by a writer killed between creating the file and writing its
    /// marker — once the file itself is older than the stale-lock threshold.
    /// With the default `Ok(None)`, such a lock file is never reclaimed
    /// automatically. `NativeHostPlatform` and the WASM bridge (through the
    /// optional JS `fileModifiedMs`) implement it.
    async fn file_modified_ms(&self, path: &Path) -> Result<Option<u64>, VaultError> {
        let _ = path;
        Ok(None)
    }

    /// Optional process-lifetime guard for a file-store transaction. The
    /// built-in hosts use a common owner-marker directory so a live process
    /// cannot lose exclusion to the marker lock's age-based takeover.
    /// With `wait` false, contention is reported as an `EEXIST` lock error.
    #[doc(hidden)]
    async fn lock_file_store(
        &self,
        _directory: &Path,
        _wait: bool,
    ) -> Result<Option<Box<dyn FileStoreGuard>>, VaultError> {
        Ok(None)
    }

    /// Publish a recovered record only if its primary name is still absent.
    /// Filesystem hosts stage recovery writes inside the backup directory so
    /// interrupted writes leave no copy outside the recovery inventory.
    #[doc(hidden)]
    async fn publish_recovered_entry(
        &self,
        path: &Path,
        content: &[u8],
        _backup_directory: &Path,
    ) -> Result<bool, VaultError> {
        self.write_file_if_absent(path, content, 0o600).await
    }

    /// Sample one file's metadata without reading its contents, following
    /// symbolic links like [`HostPlatform::read_file`]. A token-state file
    /// with multiple hard links must report `EMLINK` after publication settles
    /// so its fingerprint cannot authorize reuse of cached keys. The default reports
    /// [`FileFingerprintStatus::NotImplemented`]. An implemented metadata
    /// read reports filesystem errors through `Err`, including `ENOTSUP`
    /// from a filesystem that does not support the operation.
    async fn file_fingerprint(&self, _path: &Path) -> Result<FileFingerprintStatus, VaultError> {
        Ok(FileFingerprintStatus::NotImplemented)
    }

    /// Acquire the exclusive trust-manifest lock for this config directory.
    ///
    /// `path` names the lock and `nonce` uniquely identifies this acquisition
    /// for protocols that store an owner marker.
    ///
    /// Return the resolved directory containing the acquired lock and a guard
    /// that holds it until dropped, including on error or cancellation. The
    /// caller uses that directory for every manifest operation in the
    /// transaction, so the host must resolve config aliases before waiting for
    /// the lock and use the same resolved directory throughout acquisition
    /// and release. Hosts sharing a config directory must use
    /// the same interprocess locking protocol and atomic manifest rename.
    /// Hosts without this capability cannot publish new trust approvals.
    async fn lock_trust_manifest(
        &self,
        _path: &Path,
        _nonce: &str,
    ) -> Result<(PathBuf, Box<dyn Send>), VaultError> {
        Err(VaultError::LockingNotSupported {
            message: "Trust manifest locking is not supported by this host platform".to_string(),
        })
    }

    /// Get platform type.
    fn platform(&self) -> Platform;

    /// Current host wall time as Unix seconds, for dating observations of presence.
    /// With no clock, custody can still return an operation's result without evidence.
    fn unix_time_secs(&self) -> Option<u64> {
        None
    }

    /// Get config directory.
    fn config_dir(&self) -> &Path;

    /// How store keys are opened on this host: the passphrase that wraps them,
    /// and whether a plain key file may be used (development only).
    ///
    /// The default is locked, so a host must supply a passphrase before any
    /// file store or signing key can be created or opened.
    fn key_unlock(&self) -> KeyUnlock {
        KeyUnlock::locked()
    }

    /// Return the pre-#99 file-store directory when this host shares storage
    /// with clients that still consult `$HOME/.vaultkeeper/file`.
    ///
    /// Hosts return `None` when no legacy lookup location exists. A host that
    /// returns `Some` must also override [`HostPlatform::canonicalize_path`]
    /// with genuine filesystem alias resolution. File-backed deletion uses
    /// both capabilities to retire every location that can expose a credential
    /// with the requested id without unlinking one store twice. A file
    /// backend with a configured storage path never consults this location.
    fn legacy_file_store_dir(&self) -> Option<&Path> {
        None
    }
}

/// Secret custody operations over caller-owned, zeroizing byte values.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait SecretBackend: Send + Sync {
    /// Unique type identifier for this backend.
    fn backend_type(&self) -> &str;

    /// Human-readable display name for this backend.
    fn display_name(&self) -> &str;

    /// Check whether this backend is available on the current system.
    async fn is_available(&self) -> bool;

    /// Store the bytes under `id`. A backend with a text-only transport must
    /// reject unsupported values before making a write.
    async fn store(&self, id: &str, secret: &crate::SecretValue) -> Result<(), VaultError>;

    /// Retrieve the stored bytes by id. The returned value erases its allocation on drop.
    async fn retrieve(&self, id: &str) -> Result<crate::SecretValue, VaultError>;

    /// Delete a secret by id.
    async fn delete(&self, id: &str) -> Result<(), VaultError>;

    /// Check whether a secret exists for the given id.
    async fn exists(&self, id: &str) -> Result<bool, VaultError>;

    /// Store a secret and return any version or fresh presence established by that write.
    /// The default delegates to [`Self::store`] without claiming either fact.
    /// A wrapping backend must forward this method to preserve the inner outcome;
    /// delegating only `store` loses its evidence and version.
    async fn store_with_outcome(
        &self,
        id: &str,
        secret: &crate::SecretValue,
    ) -> Result<CustodyOutcome<()>, VaultError> {
        self.store(id, secret).await.map(CustodyOutcome::new)
    }

    /// Retrieve a secret and return any version or fresh presence established by that read.
    /// The default delegates to [`Self::retrieve`] without claiming either fact.
    /// A wrapping backend must forward this method to preserve the inner outcome;
    /// delegating only `retrieve` loses its evidence and version.
    async fn retrieve_with_outcome(
        &self,
        id: &str,
    ) -> Result<CustodyOutcome<crate::SecretValue>, VaultError> {
        self.retrieve(id).await.map(CustodyOutcome::new)
    }

    /// Delete a secret and return any version or fresh presence established by that removal.
    /// The default delegates to [`Self::delete`] without claiming either fact.
    /// A wrapping backend must forward this method to preserve the inner outcome;
    /// delegating only `delete` loses its evidence and version.
    async fn delete_with_outcome(&self, id: &str) -> Result<CustodyOutcome<()>, VaultError> {
        self.delete(id).await.map(CustodyOutcome::new)
    }

    /// Returns this backend's presence-capability view when it implements
    /// [`PresenceCapableBackend`], or `None` otherwise.
    ///
    /// Mirrors the TypeScript library's `isPresenceCapableBackend` runtime
    /// duck-type check (`packages/vaultkeeper/src/backend/types.ts`) via a
    /// static probe, since Rust has no structural interface check on trait
    /// objects: a backend that implements [`PresenceCapableBackend`] MUST
    /// override this to return `Some(self)`. The default `None` is what makes
    /// [`get_backend_capabilities`] safely report `presence_per_use: false`
    /// for a backend that never opted in — an unknown backend never silently
    /// claims presence.
    fn as_presence_capable(&self) -> Option<&dyn PresenceCapableBackend> {
        None
    }
}

/// Backend that can enumerate stored secret IDs.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait ListableBackend: SecretBackend {
    /// List IDs of all secrets managed by this backend.
    async fn list(&self) -> Result<Vec<String>, VaultError>;
}

/// A keyed backend operation that a presence-per-use requirement can gate.
///
/// Mirrors the TypeScript library's `PresenceOperation`
/// (`packages/vaultkeeper/src/backend/types.ts`). Used by
/// [`BackendCapabilities::presence_enforced_operations`] to express that an
/// instance forces a fresh per-use action for only *some* operations. `Read`
/// covers a backend retrieve; `Store`, `Delete`, and `Sign` are the write,
/// removal, and signing paths.
///
/// In the TypeScript library, `Read` gates the secret read behind
/// `setup`/`exec` (`setup` fetches the secret from the backend before minting
/// the token). `vaultkeeper-core`'s `VaultKeeper::setup()` does not — it mints
/// a token directly from the caller-supplied secret value with no backend
/// read, and its CLI `exec` gets the secret from the JWE claims rather than a
/// live retrieve. `Read` here names the
/// backend operation the capability model gates, independent of which
/// caller-facing operation eventually performs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresenceOperation {
    Read,
    Store,
    Delete,
    Sign,
}

impl PresenceOperation {
    /// Stable lowercase name matching the TypeScript `PresenceOperation`
    /// string-literal union (`'read' | 'store' | 'delete' | 'sign'`), used in
    /// `NotCapable` error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            PresenceOperation::Read => "read",
            PresenceOperation::Store => "store",
            PresenceOperation::Delete => "delete",
            PresenceOperation::Sign => "sign",
        }
    }
}

impl std::fmt::Display for PresenceOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The set of security capabilities a configured backend instance advertises.
///
/// Mirrors the TypeScript library's `BackendCapabilities`
/// (`packages/vaultkeeper/src/backend/types.ts`).
///
/// Capabilities describe what a **specific configured instance** guarantees,
/// not what its backend *type* is generally able to do. Two instances of the
/// same backend type can report different capabilities depending on their
/// configuration (e.g. a YubiKey slot with a touch policy vs. one without, or
/// 1Password in `per-access` vs. `session` mode). Never derive a capability
/// from [`SecretBackend::backend_type`] alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// `true` when this configured instance can force a distinct, fresh
    /// physical human action (e.g. a YubiKey touch, a gpg-smartcard tap, or a
    /// 1Password per-use biometric approval) — a deliberate action taken *for
    /// this operation, right now*, not merely "a vault was unlocked at some
    /// point."
    ///
    /// The guarantee is **operation-scoped**, not blanket: see
    /// [`BackendCapabilities::presence_enforced_operations`] and
    /// [`BackendCapabilities::enforces`].
    ///
    /// Backends that do not implement [`PresenceCapableBackend`] are treated
    /// as `false` by [`get_backend_capabilities`] — an unknown backend never
    /// silently claims presence.
    pub presence_per_use: bool,

    /// The keyed operations for which this instance actually forces a fresh
    /// per-use human action. When `None`, a `presence_per_use: true` instance
    /// is taken to force presence for **all** keyed operations.
    ///
    /// A backend that can force presence for only *some* operations must list
    /// exactly those, so a presence-per-use request for an **uncovered**
    /// operation fails closed with [`VaultError::NotCapable`] rather than
    /// silently passing without a fresh action. For example, 1Password
    /// `per-access` forces a fresh biometric on reads (`setup`/`exec`) but
    /// routes `store`/`delete` through the cached session client, so it
    /// reports `Some(vec![PresenceOperation::Read])` — a flagged
    /// `store`/`delete` is then correctly refused.
    ///
    /// Ignored when [`BackendCapabilities::presence_per_use`] is `false`.
    pub presence_enforced_operations: Option<Vec<PresenceOperation>>,
}

impl BackendCapabilities {
    /// The safe default reported for a backend that does not implement
    /// [`PresenceCapableBackend`] — never silently claims presence.
    pub fn none() -> Self {
        Self {
            presence_per_use: false,
            presence_enforced_operations: None,
        }
    }

    /// Whether this capability report forces a fresh per-use human action for
    /// `operation`.
    ///
    /// `false` whenever [`BackendCapabilities::presence_per_use`] is `false`.
    /// When `presence_per_use` is `true` and
    /// [`BackendCapabilities::presence_enforced_operations`] is `None`, every
    /// keyed operation is covered (a touch device). Otherwise only the listed
    /// operations are covered.
    pub fn enforces(&self, operation: PresenceOperation) -> bool {
        if !self.presence_per_use {
            return false;
        }
        match &self.presence_enforced_operations {
            None => true,
            Some(ops) => ops.contains(&operation),
        }
    }
}

/// Backend that can report its security [`BackendCapabilities`] for its
/// configured instance.
///
/// Mirrors the TypeScript library's `PresenceCapableBackend`
/// (`packages/vaultkeeper/src/backend/types.ts`).
///
/// This is an optional extension interface, mirroring [`ListableBackend`]: it
/// is **not** a required member of [`SecretBackend`]. Prefer
/// [`get_backend_capabilities`] over calling
/// [`PresenceCapableBackend::get_capabilities`] directly, so a backend that
/// does not implement the interface safely defaults to no capabilities rather
/// than being assumed to have them.
///
/// [`PresenceCapableBackend::get_capabilities`] must reflect the **current
/// configured/live state** of the instance (configuration, or a live
/// device/session probe) rather than a hardcoded per-type answer, and must
/// not itself trigger a human-presence prompt. A capability report describes
/// what the backend can enforce. Evidence for an individual action comes from
/// the outcome of the operation that forced it.
///
/// # Capability self-report trust limit (issue #242 AC5)
///
/// [`BackendCapabilities`] is **host-attested**: the core trusts the value a
/// backend implementation chooses to report rather than independently
/// verifying it. Core-owned backends (e.g. [`super::FileBackend`],
/// [`super::InMemoryBackend`], and other backends implemented directly in
/// this crate) are trustworthy self-reporters because their
/// `get_capabilities` bodies ship as part of this codebase and are reviewed
/// like any other core logic. A backend bridged from a **dishonest host**
/// (for example, a JS-callback backend running under a compromised embedder)
/// that falsely reports `presence_per_use: true` could defeat this guarantee.
/// Defending against a dishonest host is explicitly out of scope — the trust
/// boundary is the host itself, which is assumed to be the trusted embedder
/// (see `docs/specs/005-single-core-consolidation.md`).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait PresenceCapableBackend: SecretBackend {
    /// Report the capabilities of this configured instance.
    async fn get_capabilities(&self) -> Result<BackendCapabilities, VaultError>;
}

/// Type-level probe for backends that implement the capability-reporting
/// contract, mirroring the TypeScript library's `isPresenceCapableBackend`.
///
/// Prefer [`get_backend_capabilities`] for actually reading capabilities;
/// this is exposed for parity with the TS API and for callers that only need
/// the yes/no answer.
pub fn is_presence_capable_backend(backend: &dyn SecretBackend) -> bool {
    backend.as_presence_capable().is_some()
}

/// Resolve a backend's [`BackendCapabilities`], defaulting safely for
/// backends that do not implement [`PresenceCapableBackend`].
///
/// Mirrors the TypeScript library's `getBackendCapabilities`
/// (`packages/vaultkeeper/src/backend/types.ts`).
///
/// A backend without the capability interface reports
/// [`BackendCapabilities::none`] (`presence_per_use: false`) — an unknown
/// backend never silently claims a security guarantee it cannot prove. This
/// is the only supported way to query capabilities; callers must not assume a
/// capability from [`SecretBackend::backend_type`] alone.
///
/// Propagates whatever error a capable backend's own `get_capabilities()`
/// call returns, so a backend whose capability probe itself fails is refused
/// by callers rather
/// than silently treated as either capable or non-capable.
pub async fn get_backend_capabilities(
    backend: &dyn SecretBackend,
) -> Result<BackendCapabilities, VaultError> {
    match backend.as_presence_capable() {
        Some(capable) => capable.get_capabilities().await,
        None => Ok(BackendCapabilities::none()),
    }
}

/// Backend that can enroll and use signing keys entirely on its own side.
///
/// Signing keys are a distinct resource from secrets: a private key must
/// never flow through [`SecretBackend::store`]/[`SecretBackend::retrieve`] or
/// a capability token's claims. A signing backend generates the keypair,
/// exposes only the public half, and performs the signature itself — the
/// private key never leaves the backend. This is what keeps a key out of any
/// JWE claims token and lets callers assemble a detached JWS without seeing
/// private key material. The caller invokes
/// [`SigningBackend::sign_with_key`] and only ever handles the resulting
/// signature bytes.
///
/// Implementations must keep signing keys in a namespace that cannot collide
/// with or be read as ordinary secrets. Mirrors the TypeScript
/// `SigningBackend` (`packages/vaultkeeper/src/backend/types.ts`).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait SigningBackend: SecretBackend {
    /// Probe the suites this configured instance can create and use now.
    /// An implementation that cannot report its capabilities claims none.
    async fn signing_suites(&self) -> Result<Vec<SigningAlgorithm>, VaultError> {
        Ok(Vec::new())
    }

    /// Enroll a new signing keypair under `id`.
    /// Implementations must probe `signing_suites` on each call and refuse an
    /// unadvertised suite before generating or writing any key material.
    ///
    /// # Errors
    /// Returns [`VaultError::SigningKeyAlreadyExists`] if a signing key
    /// already exists under `id`, or [`VaultError::InvalidAlgorithm`] if
    /// `algorithm` is not supported by this backend.
    async fn generate_signing_key(
        &self,
        id: &str,
        algorithm: SigningAlgorithm,
    ) -> Result<(), VaultError>;

    /// Return the public half of the signing key stored under `id`.
    ///
    /// # Errors
    /// Returns [`VaultError::SigningKeyNotFound`] if no signing key exists
    /// under `id`.
    async fn get_public_key(&self, id: &str) -> Result<SigningPublicKey, VaultError>;

    /// Sign `data` with the private key stored under `id`, returning the raw
    /// signature bytes. The private key never leaves the backend.
    ///
    /// # Errors
    /// Returns [`VaultError::SigningKeyNotFound`] if no signing key exists
    /// under `id`.
    async fn sign_with_key(&self, id: &str, data: &[u8]) -> Result<Vec<u8>, VaultError>;

    /// Sign and return any key version or fresh presence established by that signature.
    /// The default delegates to [`Self::sign_with_key`] without claiming either fact.
    /// A wrapping backend must forward this method to preserve the inner outcome;
    /// delegating only `sign_with_key` loses its evidence and version.
    async fn sign_with_outcome(
        &self,
        id: &str,
        data: &[u8],
    ) -> Result<CustodyOutcome<Vec<u8>>, VaultError> {
        self.sign_with_key(id, data).await.map(CustodyOutcome::new)
    }

    /// Sign with the key at `id` only if its fingerprint and suite match the
    /// authorization. The identity check and signature must use the same
    /// key instance, even if the key can be replaced at `id` concurrently.
    /// Return evidence only for an action enforced by this call.
    /// Implementations without a key-bound operation refuse by default.
    async fn sign_for_key(
        &self,
        _id: &str,
        _kid: &str,
        _algorithm: SigningAlgorithm,
        _data: &[u8],
    ) -> Result<CustodyOutcome<Vec<u8>>, VaultError> {
        Err(VaultError::NotCapable {
            message: "Signing was refused because the backend cannot bind a signature to the \
                      authorized key and suite. Use a backend that supports key-bound signing."
                .into(),
            backend_type: self.backend_type().into(),
            capability: "keyBoundSigning".into(),
        })
    }
}

/// Refuse an unadvertised suite before generating or persisting key material.
pub(crate) fn require_signing_suite(
    algorithm: SigningAlgorithm,
    suites: &[SigningAlgorithm],
) -> Result<(), VaultError> {
    if suites.contains(&algorithm) {
        return Ok(());
    }
    Err(VaultError::InvalidAlgorithm {
        message: format!(
            "Signing suite {algorithm} is unavailable because this backend does not advertise it; choose an advertised suite or another backend."
        ),
        algorithm: algorithm.to_string(),
        allowed: suites.iter().map(ToString::to_string).collect(),
    })
}
