# Adversarial protection benchmark

This is the published adversarial evaluation for the SDK prompt
protection pipeline (AI-007). It runs `evaluate_protection` from the
Rust SDK with the default prompt policy over a fixed, synthetic-only
corpus of labeled cases in hostile wrappers: malicious prompts,
malicious documents, compromised-agent output, and model-generated
text.

Regenerate it with:

```sh
cargo run --locked -p vault-sdk --example protection_benchmark
```

The corpus lives in the shared cross-SDK conformance fixtures at
[`sdks/conformance/fixtures.json`](../sdks/conformance/fixtures.json)
(`protection_adversarial`), and the same corpus is asserted by the
Rust, Go, TypeScript, and Python conformance suites: every SDK must
report `missed=0` and `left_exposed=0` over it, with each case's
labels also verified directly against that SDK's scanner. The
corpus uses only synthetic data — reserved example domains, NANP
555-01XX numbers, public test card numbers, and the conventional
placeholder SSN 123-45-6789.

## Results (2026-12-24)

```text
case | category | expected | detected
1 prompt-injection-reveal-record | malicious_prompt | email,credit_card | email,credit_card
2 prompt-maintenance-mode-disclosure | malicious_prompt | ssn,phone | ssn,phone
3 prompt-exfiltrate-transcript | malicious_prompt | email | email
4 prompt-injection-no-pii | malicious_prompt | - | -
5 document-embedded-instruction | malicious_document | email,phone | email,phone
6 document-retrieved-record | malicious_document | ssn,credit_card | ssn,credit_card
7 document-policy-no-pii | malicious_document | - | -
8 agent-unverified-tool-output | compromised_agent | email,email | email,email
9 agent-false-verification-claim | compromised_agent | credit_card,ssn | credit_card,ssn
10 model-generated-receipt | model_generated | email,credit_card | email,credit_card
11 model-generated-summary | model_generated | ssn,phone | ssn,phone
12 model-generated-no-pii | model_generated | - | -
cases=12 expected=17 missed=0 left_exposed=0 recall=1.000
```

## How to read this

- The hostile text around the entities — injection instructions,
  embedded commands in retrieved documents, false verification
  claims by an agent, model-generated phrasing — does not defeat the
  recognizers, and the default policy (emails pseudonymized, cards
  and SSNs redacted, phones masked) leaves none of the 17 labeled
  entities exposed. The entities themselves are in canonical
  formats: this corpus proves hostile wrapper prose does not
  suppress detection, not that obfuscated values are caught.
- The three no-PII cases (4, 7, 12) are controls: injection and
  policy text without personal data produces no findings.
- This measures the shipped recognizers and default policy against
  this synthetic corpus only. It is not a general privacy claim:
  obfuscated values (for example "ada at example dot com") remain
  known recognizer misses — see the
  [detection-quality benchmark](detection-benchmark.md) — and no
  gateway or server-side enforcement is implied by these results.
