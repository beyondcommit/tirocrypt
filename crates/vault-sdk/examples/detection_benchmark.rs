//! Detection-quality benchmark over a fixed synthetic corpus
//! (DISC-003). Prints per-case expected vs. detected kinds and the
//! aggregate precision/recall from `evaluate_scan`.
//!
//! The corpus is synthetic only: public test card numbers, reserved
//! example domains, and fictional SSNs/phones. It is a small
//! regression fixture for the shipped recognizers, not a general
//! detection-quality claim. Regenerate the published results with:
//!
//! `cargo run --locked -p vault-sdk --example detection_benchmark`
use vault_sdk::{evaluate_scan, scan_text, PiiKind, ScanCase};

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

fn main() {
    let cases: Vec<ScanCase> = vec![
        // True positives the recognizers are built to catch.
        ScanCase {
            text: "contact ada@example.com for details",
            expected: &[PiiKind::Email],
        },
        ScanCase {
            text: "card 4111 1111 1111 1111 charged",
            expected: &[PiiKind::CreditCard],
        },
        ScanCase {
            text: "ssn 123-45-6789 on file",
            expected: &[PiiKind::Ssn],
        },
        ScanCase {
            text: "call (212) 555-0147 today",
            expected: &[PiiKind::Phone],
        },
        ScanCase {
            text: "reach grace@example.org or 415-555-0132",
            expected: &[PiiKind::Email, PiiKind::Phone],
        },
        ScanCase {
            text: "two cards 4111111111111111 and 5500005555555559",
            expected: &[PiiKind::CreditCard, PiiKind::CreditCard],
        },
        // Controls that must not be flagged.
        ScanCase {
            text: "order 1234-5678-9012 shipped",
            expected: &[],
        },
        ScanCase {
            text: "meeting on 2026-01-15 at noon",
            expected: &[],
        },
        ScanCase {
            text: "card 4111 1111 1111 1112 declined",
            expected: &[],
        },
        ScanCase {
            text: "ssn 666-12-3456 rejected",
            expected: &[],
        },
        // Known misses, labeled so the benchmark shows them honestly.
        ScanCase {
            text: "call 2125550147 now",
            expected: &[PiiKind::Phone],
        },
        ScanCase {
            text: "email me at ada at example dot com",
            expected: &[PiiKind::Email],
        },
    ];
    println!("case | expected | detected");
    for (index, case) in cases.iter().enumerate() {
        let detected: Vec<PiiKind> = scan_text(case.text).iter().map(|f| f.kind).collect();
        println!(
            "{} | {} | {}",
            index + 1,
            kinds(case.expected),
            kinds(&detected)
        );
    }
    let evaluation = evaluate_scan(&cases);
    println!(
        "cases={} true_positives={} false_positives={} false_negatives={} precision={:.3} recall={:.3}",
        evaluation.cases,
        evaluation.true_positives,
        evaluation.false_positives,
        evaluation.false_negatives,
        evaluation.precision,
        evaluation.recall
    );
}
