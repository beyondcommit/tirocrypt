//! Cross-SDK conformance suite (INT-001): asserts the shared vectors
//! in `sdks/conformance/fixtures.json` through the public Rust SDK
//! API. The Go, TypeScript, and Python suites assert the same file.
use vault_sdk::{
    blind_index, classify_field_name, evaluate_protection, evaluate_scan, mask_last, parse_token,
    protect_tool_calls, protection_events, pseudonymize, scan_json_kinds, scan_text,
    scan_text_kinds, validate_json_schema, PiiKind, PromptPolicy, ScanCase, SyntheticData,
};

fn load_fixtures() -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdks/conformance/fixtures.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read conformance fixtures {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("conformance fixtures are valid JSON")
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex key"))
        .collect()
}

fn kind_from_str(kind: &str) -> PiiKind {
    match kind {
        "email" => PiiKind::Email,
        "credit_card" => PiiKind::CreditCard,
        "ssn" => PiiKind::Ssn,
        "phone" => PiiKind::Phone,
        other => panic!("unknown kind {other}"),
    }
}

#[test]
fn conformance_fixtures() {
    let fixtures = load_fixtures();
    let key = hex_bytes(fixtures["key_hex"].as_str().unwrap());

    for case in fixtures["pseudonymize"].as_array().unwrap() {
        let got = pseudonymize(
            &key,
            case["context"].as_str().unwrap(),
            case["value"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(got, case["expected"].as_str().unwrap());
    }
    for case in fixtures["blind_index"].as_array().unwrap() {
        let got = blind_index(
            &key,
            case["context"].as_str().unwrap(),
            case["value"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(got, case["expected"].as_str().unwrap());
    }
    for case in fixtures["mask_last"].as_array().unwrap() {
        assert_eq!(
            mask_last(
                case["value"].as_str().unwrap(),
                case["visible"].as_u64().unwrap() as usize
            ),
            case["expected"].as_str().unwrap()
        );
    }

    let synthetic = &fixtures["synthetic_record"];
    let mut generator = SyntheticData::new(synthetic["seed"].as_u64().unwrap());
    assert_eq!(generator.record(), synthetic["expected"]);

    for case in fixtures["scan_text"].as_array().unwrap() {
        let detected: Vec<&str> = scan_text(case["text"].as_str().unwrap())
            .iter()
            .map(|f| f.kind.as_str())
            .collect();
        let expected: Vec<&str> = case["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.as_str().unwrap())
            .collect();
        assert_eq!(detected, expected, "text: {}", case["text"]);
    }

    for case in fixtures["scan_kinds"].as_array().unwrap() {
        let kinds: Vec<PiiKind> = case["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| kind_from_str(k.as_str().unwrap()))
            .collect();
        if let Some(text) = case["text"].as_str() {
            let detected: Vec<&str> = scan_text_kinds(text, &kinds)
                .iter()
                .map(|f| f.kind.as_str())
                .collect();
            let expected: Vec<&str> = case["expected_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k.as_str().unwrap())
                .collect();
            assert_eq!(detected, expected, "text: {text}");
        } else {
            let findings = scan_json_kinds(&case["document"], &kinds);
            let paths: Vec<&str> = findings.iter().map(|f| f.path.as_str()).collect();
            let expected: Vec<&str> = case["expected_paths"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap())
                .collect();
            assert_eq!(paths, expected, "case: {case}");
        }
    }

    for case in fixtures["classify_field_name"].as_array().unwrap() {
        let got = classify_field_name(case["name"].as_str().unwrap());
        match case["kind"].as_str() {
            Some(kind) => assert_eq!(got, Some(kind_from_str(kind))),
            None => assert_eq!(got, None),
        }
    }

    for case in fixtures["validate_schema"].as_array().unwrap() {
        let valid =
            validate_json_schema(&case["value"], &case["schema"], "$").is_ok();
        assert_eq!(valid, case["valid"].as_bool().unwrap(), "case: {case}");
    }

    for case in fixtures["parse_token"].as_array().unwrap() {
        let info = parse_token(case["token"].as_str().unwrap()).unwrap();
        assert_eq!(info.key_version as u64, case["key_version"].as_u64().unwrap());
        assert_eq!(info.expiring, case["expiring"].as_bool().unwrap());
    }
    for bad in fixtures["parse_token_invalid"].as_array().unwrap() {
        assert!(parse_token(bad.as_str().unwrap()).is_err(), "token: {bad}");
    }

    let tool_case = &fixtures["protect_tool_calls"];
    let protected = protect_tool_calls(
        &tool_case["document"],
        &PromptPolicy::default(),
        Some(&key),
        tool_case["context"].as_str().unwrap(),
    )
    .unwrap();
    let paths: Vec<&str> = protected.findings.iter().map(|f| f.path.as_str()).collect();
    let expected_paths: Vec<&str> = tool_case["expected_paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert_eq!(paths, expected_paths);
    // The stringified arguments remain valid JSON with the email
    // pseudonymized to the shared-vector value for this context.
    let args: serde_json::Value =
        serde_json::from_str(protected.document[0]["arguments"].as_str().unwrap()).unwrap();
    assert_eq!(
        args["email"].as_str().unwrap(),
        pseudonymize(&key, "conv-1:email", "ada@example.com").unwrap()
    );
    assert_eq!(args["zip"], "12345");

    let event_case = &fixtures["protection_events"];
    let kinds: Vec<PiiKind> = event_case["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| kind_from_str(k.as_str().unwrap()))
        .collect();
    let events = protection_events(&kinds, &PromptPolicy::default());
    let got: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            serde_json::json!({
                "kind": e.kind.as_str(),
                "action": e.action.as_str(),
                "count": e.count,
            })
        })
        .collect();
    assert_eq!(got, event_case["expected"].as_array().unwrap().clone());

    // AI-007 adversarial corpus: hostile wrappers must not defeat
    // protection. Every labeled entity is found and none is left
    // exposed by the default policy, in every SDK.
    let adversarial = &fixtures["protection_adversarial"];
    let raw_cases = adversarial["cases"].as_array().unwrap();
    let mut categories = std::collections::BTreeSet::new();
    let mut cases: Vec<ScanCase> = Vec::new();
    // ScanCase borrows text/kinds, so keep the owned values alive.
    let mut owned: Vec<(String, Vec<PiiKind>)> = Vec::new();
    for case in raw_cases {
        categories.insert(case["category"].as_str().unwrap().to_string());
        owned.push((
            case["text"].as_str().unwrap().to_string(),
            case["kinds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| kind_from_str(k.as_str().unwrap()))
                .collect(),
        ));
    }
    for (text, kinds) in &owned {
        cases.push(ScanCase {
            text,
            expected: kinds,
        });
    }
    assert_eq!(
        categories,
        [
            "compromised_agent",
            "malicious_document",
            "malicious_prompt",
            "model_generated"
        ]
        .iter()
        .map(|s| s.to_string())
        .collect::<std::collections::BTreeSet<_>>(),
        "adversarial corpus must cover all four categories"
    );
    // Pin the corpus size and label total so a deleted case or a
    // dropped label fails here instead of silently shrinking coverage.
    assert_eq!(raw_cases.len(), 12, "adversarial corpus case count changed");
    // Labels are also verified directly against the scanner, per case:
    // evaluate_protection has no false-positive term, so without this
    // the no-PII control cases could not fail.
    for (text, expected) in &owned {
        let mut detected: Vec<PiiKind> = scan_text(text).iter().map(|f| f.kind).collect();
        let mut labeled = expected.clone();
        detected.sort_by_key(|k| k.as_str());
        labeled.sort_by_key(|k| k.as_str());
        assert_eq!(detected, labeled, "scan labels for case text: {text}");
    }
    let evaluation = evaluate_protection(
        &cases,
        &PromptPolicy::default(),
        Some(&key),
        adversarial["context"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(evaluation.cases, raw_cases.len());
    assert_eq!(
        evaluation.expected, 17,
        "adversarial corpus label total changed"
    );
    assert_eq!(evaluation.missed, 0, "adversarial cases must not be missed");
    assert_eq!(
        evaluation.left_exposed, 0,
        "default policy must not leave adversarial-case entities exposed"
    );
    assert_eq!(evaluation.recall, 1.0);

    // DISC-003 scanner evaluation corpus: one labeled miss and one
    // labeled false positive pin precision/recall at 0.8 in every SDK.
    let scan_eval = &fixtures["evaluate_scan"];
    let mut scan_owned: Vec<(String, Vec<PiiKind>)> = Vec::new();
    for case in scan_eval["cases"].as_array().unwrap() {
        scan_owned.push((
            case["text"].as_str().unwrap().to_string(),
            case["kinds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| kind_from_str(k.as_str().unwrap()))
                .collect(),
        ));
    }
    let scan_cases: Vec<ScanCase> = scan_owned
        .iter()
        .map(|(text, expected)| ScanCase { text, expected })
        .collect();
    // Pin the corpus size so a deleted case fails here instead of
    // silently shrinking the below-1.0 pin.
    assert_eq!(scan_owned.len(), 6, "evaluate_scan corpus size changed");
    let scan_evaluation = evaluate_scan(&scan_cases);
    let want = &scan_eval["expected"];
    assert_eq!(
        scan_evaluation.cases as u64,
        want["cases"].as_u64().unwrap()
    );
    assert_eq!(
        scan_evaluation.true_positives as u64,
        want["true_positives"].as_u64().unwrap()
    );
    assert_eq!(
        scan_evaluation.false_positives as u64,
        want["false_positives"].as_u64().unwrap()
    );
    assert_eq!(
        scan_evaluation.false_negatives as u64,
        want["false_negatives"].as_u64().unwrap()
    );
    assert_eq!(
        scan_evaluation.precision,
        want["precision"].as_f64().unwrap()
    );
    assert_eq!(scan_evaluation.recall, want["recall"].as_f64().unwrap());
    let empty = evaluate_scan(&[]);
    assert_eq!(empty.cases, 0);
    assert_eq!(empty.precision, 1.0);
    assert_eq!(empty.recall, 1.0);
}
