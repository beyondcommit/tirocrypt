//! Local envelope + DEK cache tests that need no live vault.
//! `seal_local`/`open_local` are private, so these tests exercise the
//! public surface that does not require HTTP plus cache-visible behavior
//! through envelope parsing errors. Fixed-DEK round-trip coverage lives
//! in `src/lib.rs` unit tests.

use vault_sdk::{
    Client, ClientConfig, TransformMethod, TransformOutput, LOCAL_ENVELOPE_PREFIX,
};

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
async fn transform_reports_reversibility_and_handles_local_methods() {
    assert!(TransformMethod::Encrypt.reversible());
    assert!(!TransformMethod::Redact.reversible());
    let client = Client::new(ClientConfig {
        base_url: "http://127.0.0.1:1".into(),
        ..ClientConfig::default()
    })
    .unwrap();

    let masked = client
        .transform("ns", "k", b"4111111111111111", b"", &TransformMethod::MaskLast(4), None)
        .await
        .unwrap();
    assert_eq!(masked, TransformOutput::Masked("************1111".into()));
    assert!(!masked.reversible());

    let pseudonym = client
        .transform(
            "ns",
            "k",
            b"a@example.com",
            b"",
            &TransformMethod::Pseudonymize {
                context: "customer.email".into(),
            },
            Some(&[3u8; 32]),
        )
        .await
        .unwrap();
    assert_eq!(
        pseudonym.as_str(),
        "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU"
    );

    let missing_key = client
        .transform(
            "ns",
            "k",
            b"a@example.com",
            b"",
            &TransformMethod::Pseudonymize {
                context: "customer.email".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(missing_key.to_string().contains("pseudonym key"), "got: {missing_key}");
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
