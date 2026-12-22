# Detection-quality benchmark

This is the published detection-quality benchmark for the SDK PII
recognizers (DISC-003). It runs `evaluate_scan` from the Rust SDK over
a fixed, synthetic-only corpus and reports precision and recall.

Regenerate it with:

```sh
cargo run --locked -p vault-sdk --example detection_benchmark
```

The corpus lives in
[`crates/vault-sdk/examples/detection_benchmark.rs`](../crates/vault-sdk/examples/detection_benchmark.rs).
It uses only synthetic fixtures: public test card numbers, reserved
example domains, and fictional SSNs and phone numbers. Cases 11 and 12
are known misses, labeled on purpose so the recall number shows them.

## Results (2026-12-22)

```text
case | expected | detected
1 | email | email
2 | credit_card | credit_card
3 | ssn | ssn
4 | phone | phone
5 | email,phone | email,phone
6 | credit_card,credit_card | credit_card,credit_card
7 | - | -
8 | - | -
9 | - | -
10 | - | -
11 | phone | -
12 | email | -
cases=12 true_positives=8 false_positives=0 false_negatives=2 precision=1.000 recall=0.800
```

## How to read this

- Cases 1–6 are the shapes the recognizers are built to catch:
  formatted email, Luhn-valid cards, non-reserved SSNs, and formatted
  NANP phone numbers.
- Cases 7–10 are controls: a 12-digit order number, an ISO date, a
  Luhn-invalid card, and a reserved-range SSN. None may be flagged.
- Case 11 (unformatted 10-digit phone) and case 12 (obfuscated email)
  are documented recognizer limits, and they account for both false
  negatives.

This is a small regression fixture for the shipped recognizers, not a
general detection-quality claim. Real-world precision and recall
depend on the caller's data; measure them on your own labeled,
authorized fixtures with `evaluate_scan` (and `evaluate_protection`
for the protection pipeline) before relying on detection for a
compliance or privacy decision. Detection cannot guarantee that a
document contains no sensitive information.
