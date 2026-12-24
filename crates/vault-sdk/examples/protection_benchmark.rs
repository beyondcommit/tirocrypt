//! Adversarial protection benchmark (AI-007). Runs
//! `evaluate_protection` with the default prompt policy over the
//! shared adversarial corpus in `sdks/conformance/fixtures.json` —
//! synthetic labeled cases in hostile wrappers (malicious prompts,
//! malicious documents, compromised-agent output, and model-generated
//! text) — and prints per-case labeled vs. detected kinds plus the
//! aggregate missed / left-exposed / recall totals.
//!
//! The corpus is synthetic only: reserved example domains, NANP
//! 555-01XX numbers, public test card numbers, and the conventional
//! placeholder SSN 123-45-6789.
//! The same corpus is asserted by all four SDK conformance suites.
//! Regenerate the published results with:
//!
//! `cargo run --locked -p vault-sdk --example protection_benchmark`
use vault_sdk::{evaluate_protection, protect_text, PiiKind, PromptPolicy, ScanCase};

fn kinds(kinds: &[PiiKind]) -> String {
    if kinds.is_empty() {
        return "-".to_string();
    }
    kinds
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(",")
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

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex key"))
        .collect()
}

fn main() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdks/conformance/fixtures.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read conformance fixtures {}: {e}", path.display()));
    let fixtures: serde_json::Value =
        serde_json::from_str(&raw).expect("conformance fixtures are valid JSON");
    let key = hex_bytes(fixtures["key_hex"].as_str().unwrap());
    let adversarial = &fixtures["protection_adversarial"];
    let context = adversarial["context"].as_str().unwrap();

    let raw_cases = adversarial["cases"].as_array().unwrap();
    let mut owned: Vec<(String, String, String, Vec<PiiKind>)> = Vec::new();
    for case in raw_cases {
        owned.push((
            case["name"].as_str().unwrap().to_string(),
            case["category"].as_str().unwrap().to_string(),
            case["text"].as_str().unwrap().to_string(),
            case["kinds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| kind_from_str(k.as_str().unwrap()))
                .collect(),
        ));
    }
    let cases: Vec<ScanCase> = owned
        .iter()
        .map(|(_, _, text, expected)| ScanCase { text, expected })
        .collect();

    println!("case | category | expected | detected");
    for (index, (name, category, text, expected)) in owned.iter().enumerate() {
        let protected = protect_text(text, &PromptPolicy::default(), Some(&key), context)
            .expect("protection succeeds with the fixture key");
        let detected: Vec<PiiKind> = protected.findings.iter().map(|f| f.kind).collect();
        println!(
            "{} {} | {} | {} | {}",
            index + 1,
            name,
            category,
            kinds(expected),
            kinds(&detected)
        );
    }
    let evaluation = evaluate_protection(&cases, &PromptPolicy::default(), Some(&key), context)
        .expect("evaluation succeeds with the fixture key");
    println!(
        "cases={} expected={} missed={} left_exposed={} recall={:.3}",
        evaluation.cases,
        evaluation.expected,
        evaluation.missed,
        evaluation.left_exposed,
        evaluation.recall
    );
}
