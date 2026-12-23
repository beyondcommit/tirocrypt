//! Local envelope + DEK cache tests that need no live vault.
//! `seal_local`/`open_local` are private, so these tests exercise the
//! public surface that does not require HTTP plus cache-visible behavior
//! through envelope parsing errors. Fixed-DEK round-trip coverage lives
//! in `src/lib.rs` unit tests.

use vault_sdk::{
    blind_index, evaluate_scan, posture_json, protect_text, protect_tool_calls,
    protection_events, pseudonymize, remediation_plan, scan_json, scan_json_kinds, scan_text,
    scan_text_kinds, validate_json_schema, Client, ClientConfig, PiiKind, PromptAction,
    PromptPolicy, ScanCase, SyntheticData, TransformJsonRequest, TransformMethod, TransformOutput,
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

#[test]
fn pii_scan_text_detects_synthetic_fixtures() {
    let text = "Contact Ada at ada@example.com or call (415) 555-0132. \
                Card 4111 1111 1111 1111, backup 4111-1111-1111-1112, \
                SSN 078-05-1120, noted 2026-12-20.";
    let findings = scan_text(text);
    let kinds: Vec<PiiKind> = findings.iter().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        vec![PiiKind::Email, PiiKind::Phone, PiiKind::CreditCard, PiiKind::Ssn],
        "findings: {findings:?}"
    );
    // Spans slice back to the detected synthetic values.
    assert_eq!(&text[findings[0].start..findings[0].end], "ada@example.com");
    assert_eq!(&text[findings[2].start..findings[2].end], "4111 1111 1111 1111");
    assert_eq!(&text[findings[3].start..findings[3].end], "078-05-1120");
    assert!(findings.iter().all(|f| f.confidence > 0.0 && f.confidence <= 1.0));
    // The Luhn-invalid backup card and the date produce no findings.
    assert_eq!(findings.iter().filter(|f| f.kind == PiiKind::CreditCard).count(), 1);

    // Configured subsets restrict recognizers.
    let emails = scan_text_kinds(text, &[PiiKind::Email]);
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].kind, PiiKind::Email);
    assert!(scan_text_kinds(text, &[]).is_empty());
    assert!(scan_text("no identifiers here").is_empty());
    assert!(scan_text("bad@x, a@b.c, plain").is_empty());
}

#[test]
fn pii_scan_json_inventories_fields_without_mutation() {
    let document = serde_json::json!({
        "customer": {"contact": {"email": "ada@example.com", "name": "Ada"}},
        "cards": ["4111111111111111"],
        "amount": 42
    });
    let before = document.clone();
    let findings = scan_json(&document);
    assert_eq!(document, before, "scanning must never mutate");
    let paths: Vec<(&str, PiiKind)> = findings.iter().map(|f| (f.path.as_str(), f.kind)).collect();
    // serde_json object iteration is key-sorted, so findings are too.
    assert_eq!(
        paths,
        vec![
            ("cards[0]", PiiKind::CreditCard),
            ("customer.contact.email", PiiKind::Email),
        ]
    );
    let cards_only = scan_json_kinds(&document, &[PiiKind::CreditCard]);
    assert_eq!(cards_only.len(), 1);
    assert_eq!(cards_only[0].path, "cards[0]");
}

#[test]
fn protect_text_applies_prompt_policy() {
    let text = "Email ada@example.com, card 4111 1111 1111 1111, \
                SSN 078-05-1120, call (415) 555-0132.";
    let key = [3u8; 32];
    let protected = protect_text(text, &PromptPolicy::default(), Some(&key), "conversation-42")
        .unwrap();
    assert_eq!(protected.findings.len(), 4);
    assert!(!protected.text.contains("ada@example.com"));
    assert!(!protected.text.contains("4111"));
    assert!(!protected.text.contains("078-05-1120"));
    assert!(!protected.text.contains("555-0132"));
    assert!(protected.text.contains("0132"), "phone keeps last 4: {}", protected.text);
    assert!(protected.text.contains("tcpseudo:v1:"), "email pseudonymized: {}", protected.text);
    assert!(protected.text.contains("card ***, SSN ***"), "card and SSN redacted: {}", protected.text);

    // Pseudonym value matches the scoped pseudonym primitive exactly.
    let expected = pseudonymize(&key, "conversation-42:email", "ada@example.com").unwrap();
    assert!(protected.text.contains(&expected));

    // Conversation scoping: same conversation repeats, others differ.
    let again = protect_text(text, &PromptPolicy::default(), Some(&key), "conversation-42")
        .unwrap();
    assert_eq!(protected.text, again.text);
    let other = protect_text(text, &PromptPolicy::default(), Some(&key), "conversation-43")
        .unwrap();
    assert_ne!(protected.text, other.text);

    // Missing pseudonym key fails closed; Leave changes nothing.
    assert!(protect_text(text, &PromptPolicy::default(), None, "conversation-42").is_err());
    let leave_all = PromptPolicy {
        email: PromptAction::Leave,
        credit_card: PromptAction::Leave,
        ssn: PromptAction::Leave,
        phone: PromptAction::Leave,
    };
    let left = protect_text(text, &leave_all, None, "conversation-42").unwrap();
    assert_eq!(left.text, text);
    assert_eq!(left.findings.len(), 4);

    let clean = protect_text("nothing sensitive", &PromptPolicy::default(), None, "c").unwrap();
    assert_eq!(clean.text, "nothing sensitive");
    assert!(clean.findings.is_empty());
}

#[test]
fn protection_events_summarize_counts_only() {
    let policy = PromptPolicy::default();
    let kinds = [
        PiiKind::Email,
        PiiKind::CreditCard,
        PiiKind::Email,
        PiiKind::Phone,
    ];
    let events = protection_events(&kinds, &policy);
    // Canonical kind order, one entry per present kind, counts only:
    // no values, spans, or paths are carried.
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].kind, PiiKind::Email);
    assert_eq!(events[0].action, PromptAction::Pseudonymize);
    assert_eq!(events[0].count, 2);
    assert_eq!(events[1].kind, PiiKind::CreditCard);
    assert_eq!(events[1].action, PromptAction::Redact);
    assert_eq!(events[1].count, 1);
    assert_eq!(events[2].kind, PiiKind::Phone);
    assert_eq!(events[2].action, PromptAction::Mask);
    assert_eq!(events[2].count, 1);
    // Canonical kind order holds for scrambled input, and the
    // default ssn action (redact) is reported.
    let scrambled = protection_events(
        &[PiiKind::Phone, PiiKind::Ssn, PiiKind::Email],
        &policy,
    );
    assert_eq!(
        scrambled.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [PiiKind::Email, PiiKind::Ssn, PiiKind::Phone]
    );
    assert_eq!(scrambled[1].action, PromptAction::Redact);
    // Kinds absent from the input produce no entry; empty input is empty.
    assert!(protection_events(&[], &policy).is_empty());
    // A Leave policy still reports the kind, with the leave action.
    let leave = protection_events(
        &[PiiKind::Ssn],
        &PromptPolicy {
            email: PromptAction::Leave,
            credit_card: PromptAction::Leave,
            ssn: PromptAction::Leave,
            phone: PromptAction::Leave,
        },
    );
    assert_eq!(leave.len(), 1);
    assert_eq!(leave[0].action, PromptAction::Leave);
}

#[test]
fn protect_tool_calls_handles_structured_and_stringified_arguments() {
    let key = [7u8; 32];
    let policy = PromptPolicy::default();
    // OpenAI-style tool call: arguments are a JSON-encoded string;
    // Anthropic-style: input is a structured object; tool output is
    // plain text. All three surfaces are protected in one pass.
    let calls = serde_json::json!([
        {"name": "send_email", "arguments": "{\"email\": \"ada@example.com\", \"note\": \"call 555-123-4567\", \"amount\": 1.10}"},
        {"name": "lookup", "input": {"email": "bob@example.com"}},
        {"name": "fetch", "output": "contact ada@example.com"}
    ]);
    let original = calls.clone();
    let protected = protect_tool_calls(&calls, &policy, Some(&key), "conv-1").unwrap();
    assert_eq!(calls, original, "input must not be mutated");
    let doc = &protected.document;
    // Structured input: email pseudonymized in place.
    assert!(doc[1]["input"]["email"]
        .as_str()
        .unwrap()
        .starts_with("tcpseudo:v1:"));
    // Plain-text output protected as text.
    assert!(doc[2]["output"].as_str().unwrap().starts_with("contact tcpseudo:v1:"));
    // Stringified arguments: still valid JSON, email pseudonymized,
    // phone masked inside, and numeric literals preserved exactly
    // (no re-serialization normalization).
    let raw_args = doc[0]["arguments"].as_str().unwrap();
    assert!(raw_args.contains("1.10"), "raw arguments: {raw_args}");
    let args: serde_json::Value = serde_json::from_str(raw_args).unwrap();
    assert!(args["email"].as_str().unwrap().starts_with("tcpseudo:v1:"));
    assert_eq!(args["note"], "call ********4567");
    // Findings cover all three surfaces; stringified findings are
    // reported at the field path with spans in the raw string.
    let paths: Vec<&str> = protected.findings.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths.iter().filter(|p| **p == "[0].arguments").count(),
        2,
        "paths: {paths:?}"
    );
    assert!(paths.contains(&"[1].input.email"), "paths: {paths:?}");
    assert!(paths.contains(&"[2].output"), "paths: {paths:?}");
    // A string that is JSON but not an object/array is treated as text.
    let scalar = serde_json::json!({"arguments": "42"});
    let protected = protect_tool_calls(&scalar, &policy, Some(&key), "conv-1").unwrap();
    assert_eq!(protected.document["arguments"], "42");
    assert!(protected.findings.is_empty());
}

#[test]
fn posture_and_remediation_plan_shared_fixture() {
    // Keys are written in sorted order so traversal order matches
    // across SDKs.
    let document = serde_json::json!({
        "amount": 42,
        "card": "4111111111111111",
        "customer": {"email": "ada@example.com"},
        "name": "Ada",
        "note": "call (415) 555-0132",
        "token": "tctok:v1:3:dGVzdA:c2VhbGVk",
        "wrapped": "tcsdk:v1:3:dGVzdA:c2VhbGVk"
    });
    let report = posture_json(&document);
    assert_eq!(report.string_fields, 6);
    assert_eq!(report.protected_fields, 2);
    assert!((report.protected_ratio() - (2.0 / 6.0)).abs() < 1e-9);
    let unprotected: Vec<(&str, PiiKind)> = report
        .unprotected_pii
        .iter()
        .map(|f| (f.path.as_str(), f.kind))
        .collect();
    assert_eq!(
        unprotected,
        vec![
            ("card", PiiKind::CreditCard),
            ("customer.email", PiiKind::Email),
            ("note", PiiKind::Phone),
        ]
    );

    let plan = remediation_plan(&document);
    let actions: Vec<(&str, PiiKind, &str, bool)> = plan
        .iter()
        .map(|a| (a.path.as_str(), a.kind, a.action, a.reversible))
        .collect();
    assert_eq!(
        actions,
        vec![
            ("card", PiiKind::CreditCard, "tokenize", true),
            ("customer.email", PiiKind::Email, "pseudonymize", false),
            ("note", PiiKind::Phone, "mask", false),
        ]
    );

    let empty = posture_json(&serde_json::json!({"amount": 42}));
    assert_eq!(empty.string_fields, 0);
    assert_eq!(empty.protected_ratio(), 1.0);
    assert!(remediation_plan(&serde_json::json!({"amount": 42})).is_empty());
}

#[test]
fn pii_evaluate_scan_shared_corpus() {
    let cases = [
        ScanCase { text: "Contact ada@example.com", expected: &[PiiKind::Email] },
        ScanCase { text: "Card 4111 1111 1111 1111", expected: &[PiiKind::CreditCard] },
        // Unformatted phone numbers are a known miss (formatting required).
        ScanCase { text: "call 4155550132", expected: &[PiiKind::Phone] },
        ScanCase { text: "noted 2026-12-20", expected: &[] },
        ScanCase {
            text: "SSN 078-05-1120 and ada@example.com",
            expected: &[PiiKind::Ssn, PiiKind::Email],
        },
        // The synthetic test card is ground-truth negative here.
        ScanCase { text: "tracking test card 4111 1111 1111 1111 shipped", expected: &[] },
    ];
    let evaluation = evaluate_scan(&cases);
    assert_eq!(evaluation.cases, 6);
    assert_eq!(evaluation.true_positives, 4);
    assert_eq!(evaluation.false_positives, 1);
    assert_eq!(evaluation.false_negatives, 1);
    assert!((evaluation.precision - 0.8).abs() < 1e-9);
    assert!((evaluation.recall - 0.8).abs() < 1e-9);

    let empty = evaluate_scan(&[]);
    assert_eq!(empty.cases, 0);
    assert_eq!(empty.precision, 1.0);
    assert_eq!(empty.recall, 1.0);
}

#[test]
fn blind_index_shared_vector_and_scoping() {
    let key = [3u8; 32];
    let index = blind_index(&key, "tenant-a:customer.email", "a@example.com").unwrap();
    assert_eq!(
        index,
        "tcidx:v1:hb-ptRcgyMTQCEbYnIQA061P83XXqEyDBsK-JqSfr34"
    );
    // Deterministic within scope; separated by context, value, and key.
    assert_eq!(
        index,
        blind_index(&key, "tenant-a:customer.email", "a@example.com").unwrap()
    );
    assert_ne!(
        index,
        blind_index(&key, "tenant-b:customer.email", "a@example.com").unwrap()
    );
    assert_ne!(
        index,
        blind_index(&key, "tenant-a:customer.email", "b@example.com").unwrap()
    );
    assert_ne!(
        index,
        blind_index(&[4u8; 32], "tenant-a:customer.email", "a@example.com").unwrap()
    );
    // Domain-separated from pseudonyms even with identical inputs.
    assert_ne!(
        index,
        pseudonymize(&key, "tenant-a:customer.email", "a@example.com").unwrap()
    );
    assert!(blind_index(&[3u8; 31], "tenant-a:customer.email", "a@example.com").is_err());
    assert!(blind_index(&key, "  ", "a@example.com").is_err());
}

#[test]
fn synthetic_data_environment_policy() {
    for env in ["dev", "test", "staging", "qa-eu", "nonprod"] {
        let mut generator = SyntheticData::for_environment(42, env).unwrap();
        assert_eq!(
            generator.record(),
            serde_json::json!({
                "name": "Edsger Hopper",
                "email": "user255764@example.invalid",
                "card": "4111110258547681",
                "token": "851f977347ed6db7aa47e31c02e78edc"
            }),
            "environment {env} must produce the shared record"
        );
    }
    for env in ["", "   ", "prod", "Production", "prod-eu-1", "live", "prd", "env.production", "PROD"] {
        let err = SyntheticData::for_environment(42, env)
            .err()
            .expect("production environment must fail");
        assert!(!err.to_string().is_empty(), "environment {env:?} must fail");
    }
}

#[test]
fn json_schema_subset_v2_keywords() {
    let schema = serde_json::json!({
        "type": "object",
        "required": ["customer", "tags"],
        "minProperties": 2,
        "maxProperties": 3,
        "additionalProperties": false,
        "properties": {
            "customer": {
                "type": "object",
                "required": ["email", "plan"],
                "additionalProperties": false,
                "properties": {
                    "email": {"type": "string", "minLength": 3, "maxLength": 30},
                    "plan": {"enum": ["free", "pro"]},
                    "age": {"type": "integer", "minimum": 18, "maximum": 130},
                    "score": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 100}
                }
            },
            "tags": {"type": "array", "minItems": 1, "maxItems": 3, "items": {"type": "string", "minLength": 2}},
            "amount": {"const": 42}
        }
    });
    let valid = serde_json::json!({
        "customer": {"email": "a@example.com", "plan": "pro", "age": 33, "score": 50.5},
        "tags": ["ok"],
        "amount": 42
    });
    validate_json_schema(&valid, &schema, "$").unwrap();

    let mut violations = Vec::new();
    let mut doc = valid.clone();
    doc["customer"]["email"] = serde_json::json!("ab");
    violations.push(doc);
    let mut doc = valid.clone();
    doc["customer"]["plan"] = serde_json::json!("enterprise");
    violations.push(doc);
    let mut doc = valid.clone();
    doc["customer"]["age"] = serde_json::json!(17);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["customer"]["age"] = serde_json::json!(131);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["customer"]["score"] = serde_json::json!(0);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["customer"]["score"] = serde_json::json!(100);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["customer"]["extra"] = serde_json::json!(1);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["tags"] = serde_json::json!([]);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["tags"] = serde_json::json!(["a"]);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["amount"] = serde_json::json!(41);
    violations.push(doc);
    let mut doc = valid.clone();
    doc["extra"] = serde_json::json!(1);
    violations.push(doc);
    for bad in &violations {
        assert!(
            validate_json_schema(bad, &schema, "$").is_err(),
            "must reject: {bad}"
        );
    }

    // Malformed keyword values fail closed instead of being ignored.
    for bad_schema in [
        serde_json::json!({"minLength": -1}),
        serde_json::json!({"minimum": "0"}),
        serde_json::json!({"enum": []}),
        serde_json::json!({"exclusiveMinimum": true}),
        serde_json::json!({"items": [{"type": "string"}]}),
        serde_json::json!({"additionalProperties": "no"}),
    ] {
        assert!(
            validate_json_schema(&valid, &bad_schema, "$").is_err(),
            "must fail closed: {bad_schema}"
        );
    }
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
