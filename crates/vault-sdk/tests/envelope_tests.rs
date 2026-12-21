//! Local envelope + DEK cache tests that need no live vault.
//! `seal_local`/`open_local` are private, so these tests exercise the
//! public surface that does not require HTTP plus cache-visible behavior
//! through envelope parsing errors. Fixed-DEK round-trip coverage lives
//! in `src/lib.rs` unit tests.

use vault_sdk::{Client, ClientConfig, LOCAL_ENVELOPE_PREFIX};

#[test]
fn envelope_prefix_is_stable() {
    assert_eq!(LOCAL_ENVELOPE_PREFIX, "tcsdk:v1:");
}

#[tokio::test]
async fn decrypt_local_rejects_foreign_envelope_without_network() {
    let client = Client::new(ClientConfig {
        base_url: "http://127.0.0.1:1".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    let err = client
        .decrypt_local("ns", "k", "tc:v1:not-a-local-envelope", b"", )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("tcsdk:v1"), "got: {err}");
}

#[tokio::test]
async fn decrypt_local_rejects_malformed_envelope() {
    let client = Client::new(ClientConfig::default()).unwrap();
    let err = client
        .decrypt_local("ns", "k", "tcsdk:v1:only-one-part", b"")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("malformed"), "got: {err}");
}
