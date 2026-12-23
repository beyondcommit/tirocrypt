//! Cross-SDK conformance suite (INT-001): asserts the shared vectors
//! in `sdks/conformance/fixtures.json` through the public Rust SDK
//! API. The Go, TypeScript, and Python suites assert the same file.
use vault_sdk::{
    blind_index, classify_field_name, mask_last, parse_token, protect_tool_calls,
    protection_events, pseudonymize, scan_json_kinds, scan_text, scan_text_kinds,
    validate_json_schema, PiiKind, PromptPolicy, SyntheticData,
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
}
