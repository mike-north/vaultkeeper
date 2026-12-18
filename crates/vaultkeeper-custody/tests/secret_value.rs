//! Custody values preserve arbitrary bytes without exposing them in diagnostics.

use vaultkeeper_custody::backend::{SecretBackend, SigningBackend};
use vaultkeeper_custody::{InMemoryBackend, SecretValue, SigningAlgorithm};

#[tokio::test]
async fn memory_backend_round_trips_non_utf8_bytes() {
    let backend = InMemoryBackend::new();
    let value = SecretValue::from(vec![0, 0xff, b'a']);
    backend.store("binary", &value).await.unwrap();
    assert_eq!(
        backend.retrieve("binary").await.unwrap().as_bytes(),
        &[0, 0xff, b'a']
    );
}

#[test]
fn debug_does_not_disclose_secret_material() {
    let value = SecretValue::from(b"private material".to_vec());
    assert!(!format!("{value:?}").contains("private material"));
}

/// A backend with no human action can complete custody operations without supplying evidence.
#[tokio::test]
async fn memory_custody_reports_success_without_presence() {
    let backend = InMemoryBackend::new();
    let secrets: &dyn SecretBackend = &backend;
    let signing: &dyn SigningBackend = &backend;

    let written = secrets
        .store_with_outcome("sample", &SecretValue::from(vec![0, 0xff]))
        .await
        .unwrap();
    assert!(written.evidence.is_none());
    assert!(written.version.is_none());
    let revealed = secrets.retrieve_with_outcome("sample").await.unwrap();
    assert_eq!(revealed.value.as_bytes(), &[0, 0xff]);
    assert!(revealed.evidence.is_none());
    assert!(revealed.version.is_none());

    signing
        .generate_signing_key("sample", SigningAlgorithm::MlDsa87)
        .await
        .unwrap();
    let public = signing.get_public_key("sample").await.unwrap();
    let signed = signing
        .sign_for_key("sample", &public.kid, public.algorithm, b"payload")
        .await
        .unwrap();
    assert!(!signed.value.is_empty());
    assert!(signed.evidence.is_none());
    assert!(signed.version.is_none());

    let deleted = secrets.delete_with_outcome("sample").await.unwrap();
    assert!(deleted.evidence.is_none());
    assert!(deleted.version.is_none());
    assert!(!secrets.exists("sample").await.unwrap());
    assert!(matches!(
        secrets.retrieve_with_outcome("sample").await,
        Err(vaultkeeper_custody::VaultError::SecretNotFound { .. })
    ));
}
