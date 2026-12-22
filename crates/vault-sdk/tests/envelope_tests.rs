//! Local envelope + DEK cache tests that need no live vault.
//! `seal_local`/`open_local` are private, so these tests exercise the
//! public surface that does not require HTTP plus cache-visible behavior
//! through envelope parsing errors. Fixed-DEK round-trip coverage lives
//! in `src/lib.rs` unit tests.

use vault_sdk::{
    Client, ClientConfig, TransformJsonRequest, TransformMethod, TransformOutput,
    LOCAL_ENVELOPE_PREFIX,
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
async fn transform_json_protects_selected_field_and_rejects_unsafe_selectors() {
    let client = Client::new(ClientConfig {
        base_url: "http://127.0.0.1:1".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    let mut document = serde_json::json!({
        "customer": {"contact": {"email": "a@example.com", "name": "Ada"}},
        "amount": 42
    });
    let output = client
        .transform_json(
            &mut document,
            TransformJsonRequest {
                namespace: "ns",
                key: "k",
                path: "customer.contact.email",
                aad: b"",
                method: &TransformMethod::Pseudonymize {
                    context: "customer.email".into(),
                },
                pseudonym_key: Some(&[3u8; 32]),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        document["customer"]["contact"]["email"],
        "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU"
    );
    assert_eq!(document["customer"]["contact"]["name"], "Ada");
    assert_eq!(output.as_str(), document["customer"]["contact"]["email"]);

    for path in [
        "customer.*.email",
        "customer..email",
        "customer.contact[0]",
        "customer.missing.email",
        "amount",
        "",
    ] {
        let before = document.clone();
        let err = client
            .transform_json(
                &mut document,
                TransformJsonRequest {
                    namespace: "ns",
                    key: "k",
                    path,
                    aad: b"",
                    method: &TransformMethod::Redact,
                    pseudonym_key: None,
                },
            )
            .await
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(document, before, "failed selector must not mutate: {path}");
    }
}

#[tokio::test]
async fn transform_json_with_schema_validates_before_transform() {
    let client = Client::new(ClientConfig {
        base_url: "http://127.0.0.1:1".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    let schema = serde_json::json!({
        "type": "object",
        "required": ["customer"],
        "properties": {
            "customer": {
                "type": "object",
                "required": ["email"],
                "properties": {"email": {"type": "string"}}
            },
            "amount": {"type": "integer"}
        }
    });
    let request = |path: &'static str| TransformJsonRequest {
        namespace: "ns",
        key: "k",
        path,
        aad: b"",
        method: &TransformMethod::Redact,
        pseudonym_key: None,
    };

    let mut document = serde_json::json!({"customer": {"email": "a@example.com"}, "amount": 42});
    client
        .transform_json_with_schema(&mut document, &schema, request("customer.email"))
        .await
        .unwrap();
    assert_eq!(document["customer"]["email"], "***");

    // Missing required property and type mismatch fail without mutation.
    for bad in [
        serde_json::json!({"customer": {}, "amount": 42}),
        serde_json::json!({"customer": {"email": 7}, "amount": 42}),
        serde_json::json!({"customer": {"email": "a@example.com"}, "amount": "42"}),
    ] {
        let mut doc = bad.clone();
        let err = client
            .transform_json_with_schema(&mut doc, &schema, request("customer.email"))
            .await
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(doc, bad);
    }

    // Unsupported schema types fail closed.
    let mut doc = serde_json::json!({"customer": {"email": "a@example.com"}});
    let err = client
        .transform_json_with_schema(
            &mut doc,
            &serde_json::json!({"type": "date-time"}),
            request("customer.email"),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("unsupported"), "got: {err}");
}

#[tokio::test]
async fn detokenize_rejects_foreign_token_without_network() {
    let client = Client::new(ClientConfig {
        base_url: "http://127.0.0.1:1".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    let err = client
        .detokenize("ns", "k", "tcsdk:v1:not-a-token", b"")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("tctok:v1"), "got: {err}");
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
