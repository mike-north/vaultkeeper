//! Custody values preserve arbitrary bytes without exposing them in diagnostics.

use vaultkeeper_custody::backend::SecretBackend;
use vaultkeeper_custody::{InMemoryBackend, SecretValue};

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
