//! Admission ordering tests using the native filesystem and key operations.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use tokio::sync::Notify;
use vaultkeeper_core::backend::{ExecOptions, ExecOutput, HostPlatform, Platform};
use vaultkeeper_core::errors::VaultError;
use vaultkeeper_core::types::VaultClaims;
use vaultkeeper_core::vault::{SetupOptions, VaultKeeper, VaultKeeperOptions};

use crate::host::NativeHostPlatform;

/// Pause the admission's first fresh read once it holds the old encrypted
/// snapshot; later reads pass straight through. The revoker uses its own
/// native host for the same directory.
struct SnapshotGate<'a> {
    native: &'a NativeHostPlatform,
    paused: AtomicBool,
    captured: Notify,
    resume: Notify,
}

#[async_trait::async_trait]
impl HostPlatform for SnapshotGate<'_> {
    fn key_unlock(&self) -> vaultkeeper_core::backend::KeyUnlock {
        self.native.key_unlock()
    }
    async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
        let bytes = self.native.read_file(path).await?;
        if path == self.config_dir().join("keys.enc") && !self.paused.swap(true, Ordering::SeqCst) {
            self.captured.notify_one();
            self.resume.notified().await;
        }
        Ok(bytes)
    }

    async fn read_regular_file(&self, path: &Path, max_len: u64) -> Result<Vec<u8>, VaultError> {
        self.native.read_regular_file(path, max_len).await
    }

    async fn exec(
        &self,
        cmd: &str,
        args: &[&str],
        options: ExecOptions<'_>,
    ) -> Result<ExecOutput, VaultError> {
        self.native.exec(cmd, args, options).await
    }

    async fn write_file(&self, path: &Path, bytes: &[u8], mode: u32) -> Result<(), VaultError> {
        self.native.write_file(path, bytes, mode).await
    }

    async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
        self.native.file_exists(path).await
    }

    async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
        self.native.delete_file(path).await
    }

    async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
        self.native.list_dir(path).await
    }

    fn platform(&self) -> Platform {
        self.native.platform()
    }

    fn config_dir(&self) -> &Path {
        self.native.config_dir()
    }
}

/// A revoker cannot finish once admission reads the old snapshot and before
/// that admission commits its durable reservation.
#[tokio::test]
async fn revoke_key_cannot_finish_between_snapshot_read_and_usage_commit() {
    let dir = tempfile::tempdir().unwrap();
    let native = NativeHostPlatform::new(dir.path().to_owned());
    let mut vault = VaultKeeper::init(
        &native,
        Some(VaultKeeperOptions {
            skip_doctor: true,
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    let token = vault
        .setup(
            &native,
            "test-token",
            "fixture-value",
            Some(&SetupOptions {
                ttl_minutes: None,
                use_limit: Some(2),
                executable_path: None,
                skip_trust: Some(true),
                trust_tier: None,
                backend_type: None,
            }),
        )
        .await
        .unwrap();
    let (handle, claims, _) = vault.authorize(&native, &token).await.unwrap();
    vault.release_handle(&handle);
    let fingerprint = vaultkeeper_core::identity::hash::hash_bytes(claims.jti.as_bytes());
    let counter = dir
        .path()
        .join("token-usage")
        .join(format!("{fingerprint}.json"));
    let gate = SnapshotGate {
        native: &native,
        paused: AtomicBool::new(false),
        captured: Notify::new(),
        resume: Notify::new(),
    };
    let mut revocation = std::pin::pin!(crate::cmd_change_key(&native, crate::KeyChange::Revoke));
    let before_commit = {
        let mut admission = std::pin::pin!(super::reserve(
            &gate,
            &token,
            &claims,
            vault.key_manager_mut()
        ));
        tokio::select! {
            () = gate.captured.notified() => {},
            result = &mut admission => panic!("admission finished before snapshot pause: {result:?}"),
        }
        assert!(!counter.exists());

        // Native key I/O completes synchronously when uncontended. Polling
        // drives the actual command to completion or lock contention.
        let state = revocation
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        gate.resume.notify_one();
        admission.await.unwrap();
        state
    };
    assert_eq!(super::read_usage(&counter).unwrap(), 1);
    assert!(
        matches!(before_commit, Poll::Pending),
        "emergency revocation finished before the old key's admission committed"
    );
    assert_eq!(revocation.await, 0);
    assert!(matches!(
        super::reserve(&native, &token, &claims, vault.key_manager_mut()).await,
        Err(VaultError::KeyRevoked { .. })
    ));
    assert_eq!(super::read_usage(&counter).unwrap(), 1);
}

/// TypeScript and WASM revocations take only `keys.enc.lock`, not the native
/// admission lock (issue #474). Such a revocation published after the
/// admission's eligibility read but before it returns must refuse admission.
#[tokio::test]
async fn revoke_without_admission_lock_during_admission_refuses_token() {
    let dir = tempfile::tempdir().unwrap();
    let native = NativeHostPlatform::new(dir.path().to_owned());
    let options = || {
        Some(VaultKeeperOptions {
            skip_doctor: true,
            ..Default::default()
        })
    };
    let mut vault = VaultKeeper::init(&native, options()).await.unwrap();
    let token = vault
        .setup(
            &native,
            "test-token",
            "fixture-value",
            Some(&SetupOptions {
                ttl_minutes: None,
                use_limit: Some(2),
                executable_path: None,
                skip_trust: Some(true),
                trust_tier: None,
                backend_type: None,
            }),
        )
        .await
        .unwrap();
    let (handle, claims, _) = vault.authorize(&native, &token).await.unwrap();
    vault.release_handle(&handle);
    let fingerprint = vaultkeeper_core::identity::hash::hash_bytes(claims.jti.as_bytes());
    let counter = dir
        .path()
        .join("token-usage")
        .join(format!("{fingerprint}.json"));
    let gate = SnapshotGate {
        native: &native,
        paused: AtomicBool::new(false),
        captured: Notify::new(),
        resume: Notify::new(),
    };
    // The core revocation is what the WASM SDK runs; like the TypeScript
    // library it takes `keys.enc.lock` but not `.token-admission.lock`.
    let mut revoker = VaultKeeper::init(&native, options()).await.unwrap();
    let result = {
        let mut admission = std::pin::pin!(super::reserve(
            &gate,
            &token,
            &claims,
            vault.key_manager_mut()
        ));
        tokio::select! {
            () = gate.captured.notified() => {},
            result = &mut admission => panic!("admission finished before snapshot pause: {result:?}"),
        }
        revoker.revoke_key(&native).await.unwrap();
        gate.resume.notify_one();
        admission.await
    };
    assert!(
        matches!(result, Err(VaultError::KeyRevoked { .. })),
        "admission under a key revoked mid-admission succeeded: {result:?}"
    );
    // The reservation was already durable; failing closed keeps it spent.
    assert_eq!(super::read_usage(&counter).unwrap(), 1);
    assert!(matches!(
        super::reserve(&native, &token, &claims, vault.key_manager_mut()).await,
        Err(VaultError::KeyRevoked { .. })
    ));
}

/// Fail chosen reads of `keys.enc` (counted from 1) with a filesystem error.
struct FlakyKeys<'a> {
    native: &'a NativeHostPlatform,
    reads: std::sync::atomic::AtomicUsize,
    failing: &'a [usize],
}

#[async_trait::async_trait]
impl HostPlatform for FlakyKeys<'_> {
    fn key_unlock(&self) -> vaultkeeper_core::backend::KeyUnlock {
        self.native.key_unlock()
    }
    async fn read_regular_file(&self, path: &Path, max_len: u64) -> Result<Vec<u8>, VaultError> {
        self.native.read_regular_file(path, max_len).await
    }
    async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
        if path == self.config_dir().join("keys.enc") {
            let read = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
            if self.failing.contains(&read) {
                return Err(VaultError::Filesystem {
                    message: "injected transient read failure".to_string(),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    // A real I/O error code, so core's present-file recheck
                    // does not absorb it.
                    code: Some("EIO".to_string()),
                });
            }
        }
        self.native.read_file(path).await
    }

    async fn exec(
        &self,
        cmd: &str,
        args: &[&str],
        options: ExecOptions<'_>,
    ) -> Result<ExecOutput, VaultError> {
        self.native.exec(cmd, args, options).await
    }

    async fn write_file(&self, path: &Path, bytes: &[u8], mode: u32) -> Result<(), VaultError> {
        self.native.write_file(path, bytes, mode).await
    }

    async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
        self.native.file_exists(path).await
    }

    async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
        self.native.delete_file(path).await
    }

    async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
        self.native.list_dir(path).await
    }

    fn platform(&self) -> Platform {
        self.native.platform()
    }

    fn config_dir(&self) -> &Path {
        self.native.config_dir()
    }
}

fn vault_options() -> Option<VaultKeeperOptions> {
    Some(VaultKeeperOptions {
        skip_doctor: true,
        ..Default::default()
    })
}

/// A persisted vault, one authorized token with `use_limit`, and the path of
/// that token's usage counter.
async fn fixture(
    native: &NativeHostPlatform,
    use_limit: Option<u64>,
) -> (VaultKeeper, String, VaultClaims, std::path::PathBuf) {
    let mut vault = VaultKeeper::init(native, vault_options()).await.unwrap();
    let token = vault
        .setup(
            native,
            "test-token",
            "fixture-value",
            Some(&SetupOptions {
                ttl_minutes: None,
                use_limit,
                executable_path: None,
                skip_trust: Some(true),
                trust_tier: None,
                backend_type: None,
            }),
        )
        .await
        .unwrap();
    let (handle, claims, _) = vault.authorize(native, &token).await.unwrap();
    vault.release_handle(&handle);
    let fingerprint = vaultkeeper_core::identity::hash::hash_bytes(claims.jti.as_bytes());
    let counter = native
        .config_dir()
        .join("token-usage")
        .join(format!("{fingerprint}.json"));
    (vault, token, claims, counter)
}

/// An unlimited token has no ledger, but a revocation published after this
/// process loaded its keys must still refuse it.
#[tokio::test]
async fn unlimited_token_is_refused_after_revocation_since_init() {
    let dir = tempfile::tempdir().unwrap();
    let native = NativeHostPlatform::new(dir.path().to_owned());
    let (mut vault, token, claims, _) = fixture(&native, None).await;
    assert!(claims.use_limit.is_none());

    super::reserve(&native, &token, &claims, vault.key_manager_mut())
        .await
        .unwrap();

    let mut revoker = VaultKeeper::init(&native, vault_options()).await.unwrap();
    revoker.revoke_key(&native).await.unwrap();
    let result = super::reserve(&native, &token, &claims, vault.key_manager_mut()).await;
    assert!(
        matches!(result, Err(VaultError::KeyRevoked { .. })),
        "unlimited token admitted under a revoked key: {result:?}"
    );
    // Unlimited tokens never touch the ledger.
    assert!(!dir.path().join("token-usage").exists());
}

/// One transient failure re-reading key state after the commit is retried
/// rather than burning the use without admitting the token.
#[tokio::test]
async fn transient_failure_in_post_commit_recheck_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    let native = NativeHostPlatform::new(dir.path().to_owned());
    let (mut vault, token, claims, counter) = fixture(&native, Some(2)).await;
    let flaky = FlakyKeys {
        native: &native,
        reads: std::sync::atomic::AtomicUsize::new(0),
        failing: &[2],
    };

    super::reserve(&flaky, &token, &claims, vault.key_manager_mut())
        .await
        .unwrap();
    assert_eq!(flaky.reads.load(Ordering::SeqCst), 3);
    assert_eq!(super::read_usage(&counter).unwrap(), 1);
}

/// A re-read that keeps failing fails closed: the use stays spent and the
/// caller never reaches the secret.
#[tokio::test]
async fn persistent_failure_in_post_commit_recheck_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let native = NativeHostPlatform::new(dir.path().to_owned());
    let (mut vault, token, claims, counter) = fixture(&native, Some(2)).await;
    let flaky = FlakyKeys {
        native: &native,
        reads: std::sync::atomic::AtomicUsize::new(0),
        failing: &[2, 3],
    };

    let result = super::reserve(&flaky, &token, &claims, vault.key_manager_mut()).await;
    assert!(
        matches!(result, Err(VaultError::Filesystem { .. })),
        "admission succeeded without a readable key state: {result:?}"
    );
    assert_eq!(flaky.reads.load(Ordering::SeqCst), 3);
    assert_eq!(super::read_usage(&counter).unwrap(), 1);
}

/// Key state deleted while admission commits refuses the token.
#[tokio::test]
async fn absent_key_state_during_post_commit_recheck_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let native = NativeHostPlatform::new(dir.path().to_owned());
    let (mut vault, token, claims, counter) = fixture(&native, Some(2)).await;
    let gate = SnapshotGate {
        native: &native,
        paused: AtomicBool::new(false),
        captured: Notify::new(),
        resume: Notify::new(),
    };
    let result = {
        let mut admission = std::pin::pin!(super::reserve(
            &gate,
            &token,
            &claims,
            vault.key_manager_mut()
        ));
        tokio::select! {
            () = gate.captured.notified() => {},
            result = &mut admission => panic!("admission finished before snapshot pause: {result:?}"),
        }
        std::fs::remove_file(dir.path().join("keys.enc")).unwrap();
        gate.resume.notify_one();
        admission.await
    };
    assert!(
        matches!(result, Err(VaultError::KeyRevoked { .. })),
        "admission succeeded without persisted key state: {result:?}"
    );
    assert_eq!(super::read_usage(&counter).unwrap(), 1);
}

/// A rotation published during admission leaves the old key in grace, so the
/// re-check must still admit a token that names it.
#[tokio::test]
async fn rotation_within_grace_during_admission_is_admitted() {
    let dir = tempfile::tempdir().unwrap();
    let native = NativeHostPlatform::new(dir.path().to_owned());
    let (mut vault, token, claims, counter) = fixture(&native, Some(2)).await;
    let gate = SnapshotGate {
        native: &native,
        paused: AtomicBool::new(false),
        captured: Notify::new(),
        resume: Notify::new(),
    };
    let mut rotator = VaultKeeper::init(&native, vault_options()).await.unwrap();
    let result = {
        let mut admission = std::pin::pin!(super::reserve(
            &gate,
            &token,
            &claims,
            vault.key_manager_mut()
        ));
        tokio::select! {
            () = gate.captured.notified() => {},
            result = &mut admission => panic!("admission finished before snapshot pause: {result:?}"),
        }
        rotator.rotate_key(&native).await.unwrap();
        gate.resume.notify_one();
        admission.await
    };
    result.unwrap();
    assert_eq!(super::read_usage(&counter).unwrap(), 1);
    let state = vaultkeeper_core::keys::load_key_state(&native)
        .await
        .unwrap()
        .unwrap();
    assert!(
        state.previous.is_some(),
        "rotation did not leave a grace key"
    );
}
