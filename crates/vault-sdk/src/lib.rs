#![forbid(unsafe_code)]
//! Rust SDK for TiroCrypt.
//!
//! Remote operations call the REST API; bulk data can use local envelope
//! encryption (`encrypt_local` / `decrypt_local`) backed by vault-issued
//! data keys cached for a bounded TTL. See
//! `docs/superpowers/specs/2026-12-20-sdk-transit-design.md`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const LOCAL_ENVELOPE_PREFIX: &str = "tcsdk:v1:";
pub const PSEUDONYM_PREFIX: &str = "tcpseudo:v1:";
pub const TOKEN_PREFIX: &str = "tctok:v1:";
pub const EXPIRING_TOKEN_PREFIX: &str = "tctokexp:v1:";
pub const BLIND_INDEX_PREFIX: &str = "tcidx:v1:";
const LOCAL_AAD_DOMAIN: &[u8] = b"tirocrypt-sdk:v1";
const PSEUDONYM_DOMAIN: &[u8] = b"tirocrypt-pseudonym:v1";
const BLIND_INDEX_DOMAIN: &[u8] = b"tirocrypt-blind-index:v1";

/// Fully redact a value for display or logging.
pub fn redact(_value: &str) -> &'static str {
    "***"
}

/// Length-preserving partial mask that reveals only the last `visible`
/// characters. Values no longer than `visible` are fully masked, so the
/// suffix is never revealed for short secrets.
pub fn mask_last(value: &str, visible: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= visible {
        return "*".repeat(chars.len());
    }
    let masked = chars.len() - visible;
    let mut out = "*".repeat(masked);
    out.extend(&chars[masked..]);
    out
}

/// Scoped HMAC-SHA256 pseudonymization with a dedicated key that is
/// separate from any encryption key. The same key, context and value
/// always produce the same pseudonym; changing any of them changes it.
/// This is one-way: the original value cannot be recovered from the
/// pseudonym.
pub fn pseudonymize(key: &[u8], context: &str, value: &str) -> Result<String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    if key.len() < 32 {
        return Err(SdkError::InvalidInput(
            "pseudonym key must be at least 32 bytes".into(),
        ));
    }
    if context.trim().is_empty() {
        return Err(SdkError::InvalidInput(
            "pseudonym context must not be empty".into(),
        ));
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|e| SdkError::Crypto(e.to_string()))?;
    mac.update(PSEUDONYM_DOMAIN);
    mac.update(b"\0");
    mac.update(context.as_bytes());
    mac.update(b"\0");
    mac.update(value.as_bytes());
    Ok(format!(
        "{PSEUDONYM_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    ))
}

/// Scoped HMAC-SHA256 blind index for exact-match lookup over values
/// that are stored encrypted (research support for SEARCH-001).
///
/// The same key, context and value always produce the same index, which
/// is what makes exact-match lookup possible — and what leaks it:
/// equal values have equal indexes, so equality and frequency patterns
/// are visible to anyone who can read the index column, and
/// low-entropy values can be dictionary-attacked by anyone holding the
/// index key or able to query an index oracle. Use a dedicated index
/// key separate from encryption and pseudonym keys, and scope
/// `context` by tenant, field and purpose (for example
/// `tenant-a:customer.email`): indexes are comparable only within the
/// same key and context, so cross-tenant matching requires deliberately
/// sharing both. This is not encryption and not anonymization, and it
/// must not be used for range, ordering or substring search.
pub fn blind_index(key: &[u8], context: &str, value: &str) -> Result<String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    if key.len() < 32 {
        return Err(SdkError::InvalidInput(
            "blind index key must be at least 32 bytes".into(),
        ));
    }
    if context.trim().is_empty() {
        return Err(SdkError::InvalidInput(
            "blind index context must not be empty".into(),
        ));
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|e| SdkError::Crypto(e.to_string()))?;
    mac.update(BLIND_INDEX_DOMAIN);
    mac.update(b"\0");
    mac.update(context.as_bytes());
    mac.update(b"\0");
    mac.update(value.as_bytes());
    Ok(format!(
        "{BLIND_INDEX_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    ))
}

/// Recognizer kinds for PII discovery (DISC-001). Detection is
/// dry-run only: findings report kind, byte span and confidence,
/// never the matched value, and scanning never transforms data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PiiKind {
    Email,
    CreditCard,
    Ssn,
    Phone,
}

impl PiiKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::CreditCard => "credit_card",
            Self::Ssn => "ssn",
            Self::Phone => "phone",
        }
    }
}

/// One detected span in a text value. `start`/`end` are byte offsets
/// into the scanned string.
#[derive(Debug, Clone, PartialEq)]
pub struct PiiFinding {
    pub kind: PiiKind,
    pub start: usize,
    pub end: usize,
    pub confidence: f32,
}

/// One detected span in a structured JSON document. `path` is a
/// dotted object selector with `[index]` array segments.
#[derive(Debug, Clone, PartialEq)]
pub struct PiiFieldFinding {
    pub path: String,
    pub kind: PiiKind,
    pub start: usize,
    pub end: usize,
    pub confidence: f32,
}

const ALL_PII_KINDS: [PiiKind; 4] = [
    PiiKind::Email,
    PiiKind::CreditCard,
    PiiKind::Ssn,
    PiiKind::Phone,
];

fn luhn_valid(digits: &[u8]) -> bool {
    if digits.is_empty() {
        return false;
    }
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = (*d - b'0') as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn scan_emails(chars: &[(usize, char)], out: &mut Vec<PiiFinding>) {
    let is_local = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-');
    let is_domain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
    for (at, _) in chars.iter().enumerate().filter(|(_, (_, c))| *c == '@') {
        let mut start = at;
        while start > 0 && is_local(chars[start - 1].1) {
            start -= 1;
        }
        let mut end = at + 1;
        while end < chars.len() && is_domain(chars[end].1) {
            end += 1;
        }
        while end > at + 1 && chars[end - 1].1 == '.' {
            end -= 1;
        }
        let local: String = chars[start..at].iter().map(|(_, c)| c).collect();
        let domain: String = chars[at + 1..end].iter().map(|(_, c)| c).collect();
        let labels: Vec<&str> = domain.split('.').collect();
        let valid = !local.is_empty()
            && !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && labels.len() >= 2
            && labels.iter().all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            })
            && labels[labels.len() - 1].len() >= 2
            && labels[labels.len() - 1].chars().all(|c| c.is_ascii_alphabetic());
        if valid {
            out.push(PiiFinding {
                kind: PiiKind::Email,
                start: chars[start].0,
                end: if end < chars.len() {
                    chars[end].0
                } else {
                    chars[chars.len() - 1].0 + chars[chars.len() - 1].1.len_utf8()
                },
                confidence: 0.95,
            });
        }
    }
}

fn classify_digit_run(run: &str, digits: &[u8]) -> Option<(PiiKind, f32)> {
    // SSN: strict ###-##-#### shape with reserved ranges excluded.
    if run.len() == 11 && run.as_bytes()[3] == b'-' && run.as_bytes()[6] == b'-' && digits.len() == 9 {
        let area = &digits[0..3];
        let group = &digits[3..5];
        let serial = &digits[5..9];
        let area_num = (area[0] - b'0') as u32 * 100 + (area[1] - b'0') as u32 * 10 + (area[2] - b'0') as u32;
        if area_num != 0 && area_num != 666 && area_num < 900 && group != b"00" && serial != b"0000" {
            return Some((PiiKind::Ssn, 0.85));
        }
        return None;
    }
    // Credit card: 13-19 digits, digits/spaces/dashes only, Luhn-valid.
    if (13..=19).contains(&digits.len())
        && run.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
        && luhn_valid(digits)
    {
        return Some((PiiKind::CreditCard, 0.95));
    }
    // Phone: formatted 10-digit NANP, optionally with a leading 1.
    let formatted = run.contains([' ', '-', '(', ')', '.']);
    if formatted && (digits.len() == 10 || (digits.len() == 11 && digits[0] == b'1')) {
        return Some((PiiKind::Phone, 0.6));
    }
    None
}

fn scan_digit_runs(chars: &[(usize, char)], out: &mut Vec<PiiFinding>) {
    let is_run_char = |c: char| c.is_ascii_digit() || matches!(c, ' ' | '-' | '(' | ')' | '.');
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].1.is_ascii_digit() && chars[i].1 != '(' {
            i += 1;
            continue;
        }
        let run_start = i;
        let mut last_digit = None;
        let mut j = i;
        while j < chars.len() && is_run_char(chars[j].1) {
            if chars[j].1.is_ascii_digit() {
                last_digit = Some(j);
            }
            j += 1;
        }
        if let Some(last) = last_digit {
            // Trim leading separators so the span starts at a digit.
            let mut first = run_start;
            while first <= last && !chars[first].1.is_ascii_digit() {
                first += 1;
            }
            if first <= last {
                let run_text: String = chars[first..=last].iter().map(|(_, c)| c).collect();
                let digits: Vec<u8> = run_text.bytes().filter(|b| b.is_ascii_digit()).collect();
                if digits.len() >= 7 {
                    if let Some((kind, confidence)) = classify_digit_run(&run_text, &digits) {
                        out.push(PiiFinding {
                            kind,
                            start: chars[first].0,
                            end: chars[last].0 + 1,
                            confidence,
                        });
                    }
                }
            }
        }
        i = j.max(i + 1);
    }
}

/// Scan free text with every recognizer. Dry-run only.
pub fn scan_text(text: &str) -> Vec<PiiFinding> {
    scan_text_kinds(text, &ALL_PII_KINDS)
}

/// Scan free text with a configured subset of recognizers.
pub fn scan_text_kinds(text: &str, kinds: &[PiiKind]) -> Vec<PiiFinding> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut out = Vec::new();
    if kinds.contains(&PiiKind::Email) {
        scan_emails(&chars, &mut out);
    }
    if kinds.iter().any(|k| matches!(k, PiiKind::CreditCard | PiiKind::Ssn | PiiKind::Phone)) {
        let mut digit_findings = Vec::new();
        scan_digit_runs(&chars, &mut digit_findings);
        out.extend(digit_findings.into_iter().filter(|f| kinds.contains(&f.kind)));
    }
    out.sort_by_key(|f| (f.start, f.end));
    out
}

/// Scan a structured JSON document with every recognizer. Only string
/// values are inspected; the document is never modified.
pub fn scan_json(value: &serde_json::Value) -> Vec<PiiFieldFinding> {
    scan_json_kinds(value, &ALL_PII_KINDS)
}

/// Scan a structured JSON document with a configured recognizer subset.
pub fn scan_json_kinds(value: &serde_json::Value, kinds: &[PiiKind]) -> Vec<PiiFieldFinding> {
    fn walk(
        value: &serde_json::Value,
        path: String,
        kinds: &[PiiKind],
        out: &mut Vec<PiiFieldFinding>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, sub) in map {
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    walk(sub, child, kinds, out);
                }
            }
            serde_json::Value::Array(items) => {
                for (index, sub) in items.iter().enumerate() {
                    walk(sub, format!("{path}[{index}]"), kinds, out);
                }
            }
            serde_json::Value::String(text) => {
                for finding in scan_text_kinds(text, kinds) {
                    out.push(PiiFieldFinding {
                        path: path.clone(),
                        kind: finding.kind,
                        start: finding.start,
                        end: finding.end,
                        confidence: finding.confidence,
                    });
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, String::new(), kinds, &mut out);
    out
}

/// Classify a field name by its words alone (DISC-001 schema-based
/// classification). Advisory only: a suggestive name is weaker evidence
/// than a content recognizer match, so callers should treat the result
/// as a hint for review, not proof that a field holds that PII kind.
pub fn classify_field_name(name: &str) -> Option<PiiKind> {
    let mut spaced = String::with_capacity(name.len() + 4);
    let mut prev: Option<char> = None;
    for c in name.chars() {
        if c.is_uppercase() && prev.is_some_and(|p| p.is_lowercase() || p.is_ascii_digit()) {
            spaced.push(' ');
        }
        if c.is_alphanumeric() {
            spaced.push(c.to_ascii_lowercase());
        } else {
            spaced.push(' ');
        }
        prev = Some(c);
    }
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let compact = tokens.concat();
    let has_token = |w: &str| tokens.contains(&w);
    if compact.contains("ssn") || compact.contains("socialsecurity") {
        Some(PiiKind::Ssn)
    } else if compact.contains("email") || has_token("mail") {
        Some(PiiKind::Email)
    } else if compact.contains("creditcard")
        || compact.contains("cardnumber")
        || has_token("card")
        || has_token("pan")
        || has_token("cc")
    {
        Some(PiiKind::CreditCard)
    } else if compact.contains("phone")
        || has_token("mobile")
        || has_token("telephone")
        || has_token("tel")
        || has_token("msisdn")
    {
        Some(PiiKind::Phone)
    } else {
        None
    }
}

/// What a [`SchemaClassification`] is based on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassificationBasis {
    Name,
    Format,
    FormatAndName,
    Content,
}

impl ClassificationBasis {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Format => "format",
            Self::FormatAndName => "format+name",
            Self::Content => "content",
        }
    }
}

/// One schema-classified field: `path` is a dotted selector with `[]`
/// for array items, mirroring [`PiiFieldFinding`] paths.
#[derive(Debug, Clone, PartialEq)]
pub struct SchemaClassification {
    pub path: String,
    pub kind: PiiKind,
    pub confidence: f32,
    pub basis: ClassificationBasis,
}

/// Classify fields declared by a JSON Schema, without looking at any
/// data (DISC-001 schema-based classification). A property is reported
/// when its name classifies (confidence 0.7), its `format` is `email`
/// (0.9), or both agree (0.95); when name and `format` disagree the
/// `format` wins at 0.9. Results are sorted by path. Unsupported
/// schema shapes are skipped, never errors, and `$ref` is not
/// followed. This is advisory: name-based confidence is lower than
/// the content recognizers used by `scan_json`.
pub fn classify_schema(schema: &serde_json::Value) -> Vec<SchemaClassification> {
    fn walk(schema: &serde_json::Value, path: &str, out: &mut Vec<SchemaClassification>) {
        let Some(node) = schema.as_object() else {
            return;
        };
        if let Some(properties) = node.get("properties").and_then(|p| p.as_object()) {
            for (name, sub) in properties {
                let field_path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                let format_kind = sub
                    .as_object()
                    .and_then(|o| o.get("format"))
                    .and_then(|f| f.as_str())
                    .filter(|f| *f == "email")
                    .map(|_| PiiKind::Email);
                let classified = match (format_kind, classify_field_name(name)) {
                    (Some(f), Some(n)) if f == n => {
                        Some((f, 0.95, ClassificationBasis::FormatAndName))
                    }
                    (Some(f), _) => Some((f, 0.9, ClassificationBasis::Format)),
                    (None, Some(n)) => Some((n, 0.7, ClassificationBasis::Name)),
                    (None, None) => None,
                };
                if let Some((kind, confidence, basis)) = classified {
                    out.push(SchemaClassification {
                        path: field_path.clone(),
                        kind,
                        confidence,
                        basis,
                    });
                }
                walk(sub, &field_path, out);
            }
        }
        if let Some(items) = node.get("items") {
            if items.is_object() {
                let item_path = if path.is_empty() {
                    "[]".to_string()
                } else {
                    format!("{path}[]")
                };
                walk(items, &item_path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(schema, "", &mut out);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Inventory PII-bearing fields from caller-supplied database schema
/// metadata (DISC-002), shaped like an `information_schema` export:
/// `{"tables": [{"name": "users", "columns": [{"name": "email", "type": "text"}]}]}`.
/// Each column name is classified with `classify_field_name` at 0.7
/// confidence (`basis: name`), reported as `table.column`, sorted by
/// path. This reads metadata only — no database, no values — and the
/// hints are advisory: verify with content scanning (`scan_json` /
/// `scan_text`) before acting. Malformed shapes are skipped, never
/// errors.
pub fn inventory_database_schema(document: &serde_json::Value) -> Vec<SchemaClassification> {
    let mut out = Vec::new();
    let Some(tables) = document
        .as_object()
        .and_then(|d| d.get("tables"))
        .and_then(|t| t.as_array())
    else {
        return out;
    };
    for table in tables {
        let Some(table_obj) = table.as_object() else {
            continue;
        };
        let (Some(table_name), Some(columns)) = (
            table_obj.get("name").and_then(|n| n.as_str()),
            table_obj.get("columns").and_then(|c| c.as_array()),
        ) else {
            continue;
        };
        for column in columns {
            let Some(column_name) = column
                .as_object()
                .and_then(|c| c.get("name"))
                .and_then(|n| n.as_str())
            else {
                continue;
            };
            if let Some(kind) = classify_field_name(column_name) {
                out.push(SchemaClassification {
                    path: format!("{table_name}.{column_name}"),
                    kind,
                    confidence: 0.7,
                    basis: ClassificationBasis::Name,
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// One labeled case for scanner evaluation. `expected` is the ground
/// truth kind multiset for `text` — use synthetic or authorized
/// fixtures only, never real customer data.
#[derive(Debug, Clone)]
pub struct ScanCase<'a> {
    pub text: &'a str,
    pub expected: &'a [PiiKind],
}

/// Aggregate scanner quality against labeled cases. Counts are
/// per-kind multisets summed over cases: a kind detected more often
/// than expected contributes false positives, and vice versa.
/// Precision and recall are vacuously 1.0 when their denominator is
/// zero. This measures the shipped recognizers against the caller's
/// fixtures; it is not a general detection-quality claim.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanEvaluation {
    pub cases: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
}

/// Evaluate `scan_text` against labeled cases.
pub fn evaluate_scan(cases: &[ScanCase]) -> ScanEvaluation {
    let (mut tp, mut fp, mut fn_) = (0usize, 0usize, 0usize);
    for case in cases {
        let detected = scan_text(case.text);
        for kind in ALL_PII_KINDS {
            let detected_count = detected.iter().filter(|f| f.kind == kind).count();
            let expected_count = case.expected.iter().filter(|k| **k == kind).count();
            tp += detected_count.min(expected_count);
            fp += detected_count.saturating_sub(expected_count);
            fn_ += expected_count.saturating_sub(detected_count);
        }
    }
    let precision = if tp + fp == 0 {
        1.0
    } else {
        tp as f64 / (tp + fp) as f64
    };
    let recall = if tp + fn_ == 0 {
        1.0
    } else {
        tp as f64 / (tp + fn_) as f64
    };
    ScanEvaluation {
        cases: cases.len(),
        true_positives: tp,
        false_positives: fp,
        false_negatives: fn_,
        precision,
        recall,
    }
}

/// Aggregate protection quality against labeled cases (AI-007).
/// `missed` counts expected entities the recognizers did not find
/// (per-kind, like `evaluate_scan`); `left_exposed` counts findings
/// the policy deliberately left unchanged (`PromptAction::Leave`).
/// `recall` is vacuously 1.0 when nothing was expected. This measures
/// the shipped recognizers and the given policy against the caller's
/// synthetic fixtures only — it is not a general privacy claim. A
/// shipped adversarial corpus (malicious prompts and documents,
/// compromised-agent output, and model-generated text) is asserted
/// through this helper by every SDK's conformance suite; see
/// `docs/protection-benchmark.md`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProtectionEvaluation {
    pub cases: usize,
    pub expected: usize,
    pub missed: usize,
    pub left_exposed: usize,
    pub recall: f64,
}

/// Run `protect_text` over labeled cases and aggregate missed and
/// left-exposed entities. Propagates protection errors (for example,
/// a pseudonymize action without a pseudonym key).
pub fn evaluate_protection(
    cases: &[ScanCase],
    policy: &PromptPolicy,
    pseudonym_key: Option<&[u8]>,
    context: &str,
) -> Result<ProtectionEvaluation> {
    let (mut expected, mut missed, mut left_exposed) = (0usize, 0usize, 0usize);
    for case in cases {
        let protected = protect_text(case.text, policy, pseudonym_key, context)?;
        expected += case.expected.len();
        for kind in ALL_PII_KINDS {
            let detected = protected.findings.iter().filter(|f| f.kind == kind).count();
            let wanted = case.expected.iter().filter(|k| **k == kind).count();
            missed += wanted.saturating_sub(detected);
        }
        left_exposed += protected
            .findings
            .iter()
            .filter(|f| policy.action_for(f.kind) == PromptAction::Leave)
            .count();
    }
    let recall = if expected == 0 {
        1.0
    } else {
        (expected - missed) as f64 / expected as f64
    };
    Ok(ProtectionEvaluation {
        cases: cases.len(),
        expected,
        missed,
        left_exposed,
        recall,
    })
}

/// One redacted protection event (AI-007): how many findings of one
/// kind a policy action was applied to. Counts only — an event never
/// carries a value, span, path, or text, so event summaries are safe
/// to log and export where the protected content itself is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionEvent {
    pub kind: PiiKind,
    pub action: PromptAction,
    pub count: usize,
}

/// Summarize findings as redacted protection events (AI-007 event
/// tracking): one entry per kind present in `kinds`, in canonical
/// kind order, with the policy's action for that kind and the count.
/// Callers pass the kinds of their `protect_text` or
/// `protect_json_dataset` findings; nothing about the findings
/// beyond kind is read, so no value can leak into the summary. This
/// tracks what the policy did; it does not evaluate detection
/// quality (see `evaluate_protection`).
pub fn protection_events(kinds: &[PiiKind], policy: &PromptPolicy) -> Vec<ProtectionEvent> {
    ALL_PII_KINDS
        .iter()
        .filter_map(|kind| {
            let count = kinds.iter().filter(|k| *k == kind).count();
            if count == 0 {
                None
            } else {
                Some(ProtectionEvent {
                    kind: *kind,
                    action: policy.action_for(*kind),
                    count,
                })
            }
        })
        .collect()
}

/// A human reviewer's decision on one scan finding (DISC-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewDecision {
    Confirm,
    Reject,
    Pending,
}

/// Outcome of applying human review to scan findings: the confirmed
/// findings, ready to flow into remediation, plus decision counts.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanReview {
    pub confirmed: Vec<PiiFieldFinding>,
    pub rejected: usize,
    pub pending: usize,
}

/// Apply human review decisions to scan findings (DISC-003).
/// `decisions` is parallel to `findings` — one decision per finding —
/// and a length mismatch fails closed. Only confirmed findings are
/// returned, in their original order. This records and applies human
/// decisions; it makes none, and it never transforms data.
pub fn review_scan_findings(
    findings: &[PiiFieldFinding],
    decisions: &[ReviewDecision],
) -> Result<ScanReview> {
    if findings.len() != decisions.len() {
        return Err(SdkError::InvalidInput(format!(
            "review decisions ({}) must match findings ({}) one-to-one",
            decisions.len(),
            findings.len()
        )));
    }
    let mut review = ScanReview {
        confirmed: Vec::new(),
        rejected: 0,
        pending: 0,
    };
    for (finding, decision) in findings.iter().zip(decisions) {
        match decision {
            ReviewDecision::Confirm => review.confirmed.push(finding.clone()),
            ReviewDecision::Reject => review.rejected += 1,
            ReviewDecision::Pending => review.pending += 1,
        }
    }
    Ok(review)
}

/// Prefixes that mark a string field as already protected. The
/// remote ciphertext prefix is matched literally because this crate
/// treats `tc:v1:` envelopes as opaque.
const PROTECTED_PREFIXES: [&str; 6] = [
    "tc:v1:",
    LOCAL_ENVELOPE_PREFIX,
    TOKEN_PREFIX,
    EXPIRING_TOKEN_PREFIX,
    PSEUDONYM_PREFIX,
    BLIND_INDEX_PREFIX,
];

fn is_protected_value(text: &str) -> bool {
    PROTECTED_PREFIXES.iter().any(|prefix| text.starts_with(prefix))
}

/// Data-posture report over a caller-supplied JSON document
/// (POST-001, data side). Counts string fields, counts fields already
/// carrying a protected form, and lists plaintext PII findings with
/// paths and kinds only — never values. Server-side key/policy
/// posture (stale keys, deprecated algorithms) is out of scope here.
#[derive(Debug, Clone, PartialEq)]
pub struct PostureReport {
    pub string_fields: usize,
    pub protected_fields: usize,
    pub unprotected_pii: Vec<PiiFieldFinding>,
}

impl PostureReport {
    /// Fraction of string fields already protected; 1.0 when the
    /// document has no string fields.
    pub fn protected_ratio(&self) -> f64 {
        if self.string_fields == 0 {
            1.0
        } else {
            self.protected_fields as f64 / self.string_fields as f64
        }
    }
}

/// Build a posture report for a JSON document. Protected-form fields
/// are not scanned, so ciphertext is never mistaken for plaintext PII.
pub fn posture_json(value: &serde_json::Value) -> PostureReport {
    fn walk(value: &serde_json::Value, path: String, report: &mut PostureReport) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, sub) in map {
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    walk(sub, child, report);
                }
            }
            serde_json::Value::Array(items) => {
                for (index, sub) in items.iter().enumerate() {
                    walk(sub, format!("{path}[{index}]"), report);
                }
            }
            serde_json::Value::String(text) => {
                report.string_fields += 1;
                if is_protected_value(text) {
                    report.protected_fields += 1;
                } else {
                    for finding in scan_text(text) {
                        report.unprotected_pii.push(PiiFieldFinding {
                            path: path.clone(),
                            kind: finding.kind,
                            start: finding.start,
                            end: finding.end,
                            confidence: finding.confidence,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    let mut report = PostureReport {
        string_fields: 0,
        protected_fields: 0,
        unprotected_pii: Vec::new(),
    };
    walk(value, String::new(), &mut report);
    report
}

/// One recommended remediation for an unprotected PII field
/// (POST-002). Carries path, kind, and the recommended transform
/// name only — never the field value.
#[derive(Debug, Clone, PartialEq)]
pub struct RemediationAction {
    pub path: String,
    pub kind: PiiKind,
    pub action: &'static str,
    pub reversible: bool,
}

/// Recommended default transform per kind: cards are tokenized,
/// SSNs encrypted, emails pseudonymized, phones masked. Callers own
/// the final policy decision; this is a plan, never an applied change.
fn recommended_action(kind: PiiKind) -> (&'static str, bool) {
    match kind {
        PiiKind::CreditCard => ("tokenize", true),
        PiiKind::Ssn => ("encrypt", true),
        PiiKind::Email => ("pseudonymize", false),
        PiiKind::Phone => ("mask", false),
    }
}

/// Build an auditable remediation plan from a document's posture.
pub fn remediation_plan(value: &serde_json::Value) -> Vec<RemediationAction> {
    posture_json(value)
        .unprotected_pii
        .iter()
        .map(|finding| {
            let (action, reversible) = recommended_action(finding.kind);
            RemediationAction {
                path: finding.path.clone(),
                kind: finding.kind,
                action,
                reversible,
            }
        })
        .collect()
}

/// One data-lineage entry (POST-002): a PII-bearing field path, its
/// kind, the evidence basis, and the recommended transform. Carries
/// paths, kinds and action names only — never values.
#[derive(Debug, Clone, PartialEq)]
pub struct LineageEntry {
    pub path: String,
    pub kind: PiiKind,
    pub basis: ClassificationBasis,
    pub action: &'static str,
    pub reversible: bool,
}

/// Build a data-lineage / field-policy map for a document (POST-002)
/// from non-sensitive metadata. Content findings from `scan_json`
/// outrank field-name hints: a path with content kinds gets no name
/// entry, and already-protected string fields are omitted entirely.
/// Fields with neither content nor name evidence are omitted. Entries
/// are sorted by path, then kind. Server-side field-policy mapping is
/// out of scope for this SDK helper.
pub fn data_lineage(document: &serde_json::Value) -> Vec<LineageEntry> {
    let mut content: std::collections::BTreeMap<String, Vec<PiiKind>> =
        std::collections::BTreeMap::new();
    for finding in posture_json(document).unprotected_pii {
        let kinds = content.entry(finding.path).or_default();
        if !kinds.contains(&finding.kind) {
            kinds.push(finding.kind);
        }
    }
    fn leaf_name(path: &str) -> &str {
        let tail = path.rsplit('.').next().unwrap_or(path);
        tail.split('[').next().unwrap_or(tail)
    }
    fn walk(
        value: &serde_json::Value,
        path: String,
        content: &std::collections::BTreeMap<String, Vec<PiiKind>>,
        out: &mut Vec<LineageEntry>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                for (name, sub) in map {
                    let child = if path.is_empty() {
                        name.clone()
                    } else {
                        format!("{path}.{name}")
                    };
                    walk(sub, child, content, out);
                }
            }
            serde_json::Value::Array(items) => {
                for (index, sub) in items.iter().enumerate() {
                    walk(sub, format!("{path}[{index}]"), content, out);
                }
            }
            serde_json::Value::String(text) => {
                if is_protected_value(text) || content.contains_key(&path) {
                    return;
                }
                if let Some(kind) = classify_field_name(leaf_name(&path)) {
                    let (action, reversible) = recommended_action(kind);
                    out.push(LineageEntry {
                        path: path.clone(),
                        kind,
                        basis: ClassificationBasis::Name,
                        action,
                        reversible,
                    });
                }
            }
            _ => {
                // Non-string leaves can still carry a name hint; they
                // cannot have content findings.
                if !path.is_empty() {
                    if let Some(kind) = classify_field_name(leaf_name(&path)) {
                        let (action, reversible) = recommended_action(kind);
                        out.push(LineageEntry {
                            path: path.clone(),
                            kind,
                            basis: ClassificationBasis::Name,
                            action,
                            reversible,
                        });
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (path, kinds) in &content {
        for kind in kinds {
            let (action, reversible) = recommended_action(*kind);
            out.push(LineageEntry {
                path: path.clone(),
                kind: *kind,
                basis: ClassificationBasis::Content,
                action,
                reversible,
            });
        }
    }
    walk(document, String::new(), &content, &mut out);
    out.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
    });
    out
}

/// Policy action for one PII kind in prompt text (AI-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptAction {
    /// Report the finding but leave the value unchanged.
    Leave,
    /// Replace the value with `***`.
    Redact,
    /// Replace all but the last 4 characters with `*`.
    Mask,
    /// Replace with a scoped `tcpseudo:v1:` pseudonym. Requires a
    /// pseudonym key at protect time.
    Pseudonymize,
}

impl PromptAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            PromptAction::Leave => "leave",
            PromptAction::Redact => "redact",
            PromptAction::Mask => "mask",
            PromptAction::Pseudonymize => "pseudonymize",
        }
    }
}

/// Per-kind prompt protection policy. The default pseudonymizes
/// emails (so a conversation stays linkable without exposing the
/// address), redacts cards and SSNs, and masks phones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptPolicy {
    pub email: PromptAction,
    pub credit_card: PromptAction,
    pub ssn: PromptAction,
    pub phone: PromptAction,
}

impl PromptPolicy {
    pub fn action_for(&self, kind: PiiKind) -> PromptAction {
        match kind {
            PiiKind::Email => self.email,
            PiiKind::CreditCard => self.credit_card,
            PiiKind::Ssn => self.ssn,
            PiiKind::Phone => self.phone,
        }
    }
}

impl Default for PromptPolicy {
    fn default() -> Self {
        Self {
            email: PromptAction::Pseudonymize,
            credit_card: PromptAction::Redact,
            ssn: PromptAction::Redact,
            phone: PromptAction::Mask,
        }
    }
}

/// Result of `protect_text`: the transformed text plus the findings
/// (spans refer to the original text).
#[derive(Debug, Clone, PartialEq)]
pub struct ProtectedText {
    pub text: String,
    pub findings: Vec<PiiFinding>,
}

/// Inspect prompt text and apply the policy's transformations
/// (AI-001). Pseudonyms are scoped as `{context}:{kind}`, so passing
/// a conversation ID as `context` yields conversation-scoped
/// pseudonyms (AI-002): the same value in the same conversation maps
/// to the same pseudonym, and other conversations differ.
///
/// This reduces exposure; it cannot guarantee that a prompt contains
/// no sensitive information, because recognizers miss values —
/// unformatted phone numbers are a known miss, and free-form secrets
/// (names, free-text identifiers) are not recognized at all.
pub fn protect_text(
    text: &str,
    policy: &PromptPolicy,
    pseudonym_key: Option<&[u8]>,
    context: &str,
) -> Result<ProtectedText> {
    let findings = scan_text(text);
    let mut output = text.to_string();
    // Apply from the end so earlier spans stay valid; skip findings
    // that overlap an already-applied later span.
    let mut applied_from = usize::MAX;
    for finding in findings.iter().rev() {
        if finding.end > applied_from {
            continue;
        }
        let span = &text[finding.start..finding.end];
        let replacement = match policy.action_for(finding.kind) {
            PromptAction::Leave => continue,
            PromptAction::Redact => redact(span).to_string(),
            PromptAction::Mask => mask_last(span, 4),
            PromptAction::Pseudonymize => {
                let key = pseudonym_key.ok_or_else(|| {
                    SdkError::InvalidInput(
                        "pseudonymize prompt action requires a dedicated pseudonym key".into(),
                    )
                })?;
                pseudonymize(key, &format!("{context}:{}", finding.kind.as_str()), span)?
            }
        };
        output.replace_range(finding.start..finding.end, &replacement);
        applied_from = finding.start;
    }
    Ok(ProtectedText {
        text: output,
        findings,
    })
}

/// Controlled re-identification of protected text, e.g. model output
/// that quotes pseudonyms from a protected prompt (AI-002/AI-004).
/// Replaces every occurrence of each mapped pseudonym with its
/// original. This is pure text substitution: pseudonyms are one-way
/// HMAC outputs, so only pairs the caller explicitly supplies are
/// restored, and pseudonyms absent from `mapping` stay pseudonymous.
/// Pairs are applied longest-pseudonym-first so a pseudonym that is a
/// prefix of another cannot partially replace it, and pairs with an
/// empty pseudonym are ignored. Hold the mapping only where
/// re-identification is authorized; this helper cannot check that.
pub fn reidentify_text(text: &str, mapping: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(&str, &str)> = mapping
        .iter()
        .copied()
        .filter(|(pseudonym, _)| !pseudonym.is_empty())
        .collect();
    pairs.sort_by_key(|(pseudonym, _)| std::cmp::Reverse(pseudonym.len()));
    let mut output = text.to_string();
    for (pseudonym, original) in pairs {
        output = output.replace(pseudonym, original);
    }
    output
}

/// Result of `protect_json_dataset`: the transformed document plus
/// every finding (paths and spans mirror `scan_json`).
#[derive(Debug, Clone, PartialEq)]
pub struct ProtectedDataset {
    pub document: serde_json::Value,
    pub findings: Vec<PiiFieldFinding>,
}

/// Protect a structured dataset (e.g. training records) by applying
/// `protect_text` to every string value (AI-006). The input is never
/// mutated. One `context` covers the whole dataset, so the same value
/// pseudonymizes consistently across records. This transforms data;
/// it does not approve any export, and detection cannot guarantee
/// complete privacy: recognizers miss values (unformatted phone
/// numbers, free-form secrets), so review findings before use.
pub fn protect_json_dataset(
    document: &serde_json::Value,
    policy: &PromptPolicy,
    pseudonym_key: Option<&[u8]>,
    context: &str,
) -> Result<ProtectedDataset> {
    fn walk(
        value: &serde_json::Value,
        path: String,
        policy: &PromptPolicy,
        key: Option<&[u8]>,
        context: &str,
        findings: &mut Vec<PiiFieldFinding>,
    ) -> Result<serde_json::Value> {
        match value {
            serde_json::Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (name, sub) in map {
                    let child = if path.is_empty() {
                        name.clone()
                    } else {
                        format!("{path}.{name}")
                    };
                    out.insert(name.clone(), walk(sub, child, policy, key, context, findings)?);
                }
                Ok(serde_json::Value::Object(out))
            }
            serde_json::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (index, sub) in items.iter().enumerate() {
                    out.push(walk(
                        sub,
                        format!("{path}[{index}]"),
                        policy,
                        key,
                        context,
                        findings,
                    )?);
                }
                Ok(serde_json::Value::Array(out))
            }
            serde_json::Value::String(text) => {
                let protected = protect_text(text, policy, key, context)?;
                for finding in &protected.findings {
                    findings.push(PiiFieldFinding {
                        path: path.clone(),
                        kind: finding.kind,
                        start: finding.start,
                        end: finding.end,
                        confidence: finding.confidence,
                    });
                }
                Ok(serde_json::Value::String(protected.text))
            }
            other => Ok(other.clone()),
        }
    }
    let mut findings = Vec::new();
    let document = walk(
        document,
        String::new(),
        policy,
        pseudonym_key,
        context,
        &mut findings,
    )?;
    Ok(ProtectedDataset { document, findings })
}

/// Protect tool-call inputs and outputs (AI-004): applies the
/// `protect_json_dataset` policy pipeline to a tool-call payload,
/// whose inputs and outputs mix structured JSON (for example
/// Anthropic-style `input`) with JSON-encoded argument strings (for
/// example OpenAI-style `arguments`) and plain-text results.
/// Stringified arguments are protected as text: every replacement
/// the policy produces (pseudonym tokens, masks, redactions) is
/// free of characters that would need JSON escaping, so the string
/// stays valid JSON and every byte outside the replaced spans —
/// including numeric literals — is preserved exactly. Findings for
/// a stringified field are reported at the field's path with spans
/// in the raw string. The input is never mutated. This transforms
/// data in the client; it does not enforce anything at a gateway,
/// and recognizers miss values (unformatted phone numbers,
/// free-form secrets), so review findings before use.
pub fn protect_tool_calls(
    document: &serde_json::Value,
    policy: &PromptPolicy,
    pseudonym_key: Option<&[u8]>,
    context: &str,
) -> Result<ProtectedDataset> {
    protect_json_dataset(document, policy, pseudonym_key, context)
}

#[derive(Debug)]
pub enum SdkError {
    Http(String),
    Api { status: u16, message: String },
    InvalidInput(String),
    Crypto(String),
}

impl std::fmt::Display for SdkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(m) => write!(f, "http error: {m}"),
            Self::Api { status, message } => write!(f, "api error {status}: {message}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Crypto(m) => write!(f, "crypto error: {m}"),
        }
    }
}
impl std::error::Error for SdkError {}

pub type Result<T> = std::result::Result<T, SdkError>;

/// Deterministic synthetic data generator for non-production tests.
/// Values use reserved/example ranges only; never feed real customer
/// data into it or treat its output as production data.
pub struct SyntheticData {
    state: u64,
}

const SYNTHETIC_FIRST: [&str; 8] = [
    "Ada", "Alan", "Grace", "Edsger", "Radia", "Donald", "Barbara", "Linus",
];
const SYNTHETIC_LAST: [&str; 8] = [
    "Lovelace", "Turing", "Hopper", "Dijkstra", "Perlman", "Knuth", "Liskov", "Torvalds",
];

/// Environment name tokens treated as production for synthetic data.
/// Matching is token-based: the name is lowercased and split on
/// non-alphanumeric characters, so `prod-eu-1` and `Production` match
/// while `nonprod` does not.
const PRODUCTION_ENV_TOKENS: [&str; 4] = ["live", "prd", "prod", "production"];

impl SyntheticData {
    pub fn new(seed: u64) -> Self {
        Self { state: seed ^ 0x9e37_79b9_7f4a_7c15 }
    }

    /// Create a generator only for a declared non-production
    /// environment. Empty names and recognized production labels
    /// (`prod`, `production`, `live`, `prd` tokens) are rejected, so
    /// synthetic fixtures cannot be wired into production by name.
    pub fn for_environment(seed: u64, environment: &str) -> Result<Self> {
        if environment.trim().is_empty() {
            return Err(SdkError::InvalidInput(
                "environment must be declared for synthetic data".into(),
            ));
        }
        let is_production = environment
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|token| PRODUCTION_ENV_TOKENS.contains(&token));
        if is_production {
            return Err(SdkError::InvalidInput(
                "synthetic data is not allowed in production environments".into(),
            ));
        }
        Ok(Self::new(seed))
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64: small deterministic PRNG for fixtures, not security.
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn email(&mut self) -> String {
        format!("user{}@example.invalid", self.next_u64() % 1_000_000)
    }

    pub fn person_name(&mut self) -> String {
        let first = SYNTHETIC_FIRST[(self.next_u64() % 8) as usize];
        let last = SYNTHETIC_LAST[(self.next_u64() % 8) as usize];
        format!("{first} {last}")
    }

    /// Luhn-valid test payment card using the reserved 4111 test prefix.
    pub fn test_card(&mut self) -> String {
        let mut digits: Vec<u8> = b"411111".to_vec();
        for _ in 0..9 {
            digits.push(b'0' + (self.next_u64() % 10) as u8);
        }
        let mut sum = 0u32;
        for (i, d) in digits.iter().rev().enumerate() {
            let mut v = (d - b'0') as u32;
            if i % 2 == 0 {
                v *= 2;
                if v > 9 {
                    v -= 9;
                }
            }
            sum += v;
        }
        let check = (10 - (sum % 10)) % 10;
        digits.push(b'0' + check as u8);
        String::from_utf8(digits).unwrap()
    }

    /// Opaque synthetic token (hex), suitable for fixture identifiers.
    pub fn token(&mut self) -> String {
        format!("{:016x}{:016x}", self.next_u64(), self.next_u64())
    }

    pub fn record(&mut self) -> serde_json::Value {
        serde_json::json!({
            "name": self.person_name(),
            "email": self.email(),
            "card": self.test_card(),
            "token": self.token(),
        })
    }
}

/// Transform method for the unified SDK transform interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransformMethod {
    /// Remote reversible encryption under a vault key.
    Encrypt,
    /// Local irreversible full redaction.
    Redact,
    /// Local irreversible partial masking revealing a trailing suffix.
    MaskLast(usize),
    /// Local irreversible scoped HMAC pseudonymization. A dedicated
    /// pseudonym key must be supplied separately to `Client::transform`.
    Pseudonymize { context: String },
    /// Reversible tokenization backed by local envelope encryption.
    /// The token carries its authenticated encrypted mapping; it is not
    /// anonymization and detokenization must be access-controlled by
    /// the caller's vault policies.
    Tokenize,
}

impl TransformMethod {
    pub fn reversible(&self) -> bool {
        matches!(self, Self::Encrypt | Self::Tokenize)
    }
}

/// Method-specific output from `Client::transform`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransformOutput {
    Ciphertext { value: String, key_version: u32 },
    Masked(String),
    Pseudonym(String),
    Token(String),
}

impl TransformOutput {
    pub fn reversible(&self) -> bool {
        matches!(self, Self::Ciphertext { .. } | Self::Token(_))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Ciphertext { value, .. } => value,
            Self::Masked(value) | Self::Pseudonym(value) | Self::Token(value) => value,
        }
    }
}

fn envelope_to_token(envelope: &str) -> Result<String> {
    envelope
        .strip_prefix(LOCAL_ENVELOPE_PREFIX)
        .map(|rest| format!("{TOKEN_PREFIX}{rest}"))
        .ok_or_else(|| SdkError::InvalidInput("not a tcsdk:v1 envelope".into()))
}

fn envelope_to_expiring_token(envelope: &str) -> Result<String> {
    envelope
        .strip_prefix(LOCAL_ENVELOPE_PREFIX)
        .map(|rest| format!("{EXPIRING_TOKEN_PREFIX}{rest}"))
        .ok_or_else(|| SdkError::InvalidInput("not a tcsdk:v1 envelope".into()))
}

fn token_to_envelope(token: &str) -> Result<String> {
    token
        .strip_prefix(TOKEN_PREFIX)
        .or_else(|| token.strip_prefix(EXPIRING_TOKEN_PREFIX))
        .map(|rest| format!("{LOCAL_ENVELOPE_PREFIX}{rest}"))
        .ok_or_else(|| SdkError::InvalidInput("not a tctok:v1 token".into()))
}

/// Metadata parsed from a token without decrypting it. The expiry
/// instant itself is inside the authenticated payload, so it is only
/// known after detokenization; `parse_token` reports whether the
/// token carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenInfo {
    pub key_version: u32,
    pub expiring: bool,
}

/// Parse and validate a `tctok:v1:` or `tctokexp:v1:` token's
/// structure, returning its key version. Rejects foreign prefixes,
/// wrong segment counts, non-numeric versions, and non-base64url
/// wrapped or sealed segments.
pub fn parse_token(token: &str) -> Result<TokenInfo> {
    let (rest, expiring) = if let Some(rest) = token.strip_prefix(EXPIRING_TOKEN_PREFIX) {
        (rest, true)
    } else if let Some(rest) = token.strip_prefix(TOKEN_PREFIX) {
        (rest, false)
    } else {
        return Err(SdkError::InvalidInput("not a tctok:v1 token".into()));
    };
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 3 {
        return Err(SdkError::InvalidInput("malformed tctok:v1 token".into()));
    }
    let key_version: u32 = parts[0]
        .parse()
        .map_err(|_| SdkError::InvalidInput("bad key_version in token".into()))?;
    for segment in [&parts[1], &parts[2]] {
        if segment.is_empty() || URL_SAFE_NO_PAD.decode(segment.as_bytes()).is_err() {
            return Err(SdkError::InvalidInput(
                "malformed segment in token".into(),
            ));
        }
    }
    Ok(TokenInfo {
        key_version,
        expiring,
    })
}

fn expiry_payload(expires_at_unix: u64, value: &str) -> String {
    format!("exp:{expires_at_unix}\n{value}")
}

fn expiry_instant(payload: &str) -> Result<u64> {
    let (header, _) = payload
        .split_once('\n')
        .ok_or_else(|| SdkError::InvalidInput("malformed expiring token".into()))?;
    header
        .strip_prefix("exp:")
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| SdkError::InvalidInput("malformed expiring token".into()))
}

fn check_expiry_payload(payload: &str, now_unix: u64) -> Result<&str> {
    let expires_at_unix = expiry_instant(payload)?;
    if now_unix > expires_at_unix {
        return Err(SdkError::InvalidInput("token has expired".into()));
    }
    Ok(payload.split_once('\n').unwrap().1)
}

/// Expiry-aware view of a token (TOK-002). Never carries the token's
/// value. `expires_at_unix` is `None` for non-expiring tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenInspection {
    pub key_version: u32,
    pub expiring: bool,
    pub expires_at_unix: Option<u64>,
    pub expired: bool,
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Request for `Client::transform_json`.
#[derive(Debug, Clone)]
pub struct TransformJsonRequest<'a> {
    pub namespace: &'a str,
    pub key: &'a str,
    pub path: &'a str,
    pub aad: &'a [u8],
    pub method: &'a TransformMethod,
    pub pseudonym_key: Option<&'a [u8]>,
}

#[derive(Clone)]
pub struct ClientConfig {
    pub base_url: String,
    pub token: Option<Zeroizing<String>>,
    pub dek_cache_ttl: Duration,
    pub dek_cache_max_entries: usize,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            base_url: "https://127.0.0.1:8200".into(),
            token: None,
            dek_cache_ttl: Duration::from_secs(300),
            dek_cache_max_entries: 128,
        }
    }
}

struct CachedDek {
    plaintext: Zeroizing<[u8; 32]>,
    wrapped: String,
    key_version: u32,
    expires_at: Instant,
}

struct DekCache {
    entries: HashMap<String, CachedDek>,
    max_entries: usize,
}

impl DekCache {
    fn get(&mut self, id: &str) -> Option<(Zeroizing<[u8; 32]>, String, u32)> {
        let now = Instant::now();
        if let Some(e) = self.entries.get(id) {
            if e.expires_at > now {
                return Some((Zeroizing::new(*e.plaintext), e.wrapped.clone(), e.key_version));
            }
        }
        self.entries.remove(id);
        None
    }

    fn put(&mut self, id: String, dek: CachedDek) {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&id) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.expires_at)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(id, dek);
    }
}

fn cache_id(namespace: &str, key: &str, aad: &[u8]) -> String {
    format!("{namespace}\u{0}{key}\u{0}{}", STANDARD.encode(aad))
}

fn local_aad(namespace: &str, key: &str, aad: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(LOCAL_AAD_DOMAIN.len() + namespace.len() + key.len() + aad.len() + 3);
    v.extend_from_slice(LOCAL_AAD_DOMAIN);
    v.push(0);
    v.extend_from_slice(namespace.as_bytes());
    v.push(0);
    v.extend_from_slice(key.as_bytes());
    v.push(0);
    v.extend_from_slice(aad);
    v
}

pub struct Client {
    http: reqwest::Client,
    base_url: String,
    token: Option<Zeroizing<String>>,
    ttl: Duration,
    cache: Mutex<DekCache>,
}

#[derive(Deserialize)]
struct EncryptResp {
    ciphertext: String,
    key_version: u32,
}

#[derive(Deserialize)]
struct DecryptResp {
    plaintext: String,
    #[allow(dead_code)]
    key_version: Option<u32>,
}

#[derive(Deserialize)]
struct DataKeyResp {
    plaintext_key: Option<String>,
    wrapped_key: String,
    key_version: u32,
}

#[derive(Deserialize)]
struct UnwrapResp {
    plaintext_key: String,
    #[allow(dead_code)]
    key_version: u32,
}

impl Client {
    pub fn new(cfg: ClientConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .build()
            .map_err(|e| SdkError::Http(e.to_string()))?;
        Ok(Self {
            http,
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            token: cfg.token,
            ttl: cfg.dek_cache_ttl,
            cache: Mutex::new(DekCache {
                entries: HashMap::new(),
                max_entries: cfg.dek_cache_max_entries.max(1),
            }),
        })
    }

    async fn post<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<R> {
        let mut req = self
            .http
            .post(format!("{}{path}", self.base_url))
            .json(body);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t.as_str());
        }
        let resp = req.send().await.map_err(|e| SdkError::Http(e.to_string()))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| SdkError::Http(e.to_string()))?;
        if !status.is_success() {
            return Err(SdkError::Api {
                status: status.as_u16(),
                message: text.chars().take(300).collect(),
            });
        }
        serde_json::from_str(&text).map_err(|e| SdkError::Http(e.to_string()))
    }

    fn ns_key_path(&self, namespace: &str, key: &str, suffix: &str) -> String {
        format!("/v1/namespaces/{namespace}/keys/{key}{suffix}")
    }

    /// Remote encrypt. Returns the opaque `tc:v1:` ciphertext and key version.
    pub async fn encrypt(
        &self,
        namespace: &str,
        key: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(String, u32)> {
        let body = serde_json::json!({
            "plaintext": STANDARD.encode(plaintext),
            "aad": if aad.is_empty() { None } else { Some(STANDARD.encode(aad)) },
        });
        let r: EncryptResp = self
            .post(&self.ns_key_path(namespace, key, "/encrypt"), &body)
            .await?;
        Ok((r.ciphertext, r.key_version))
    }

    /// Remote decrypt of a `tc:v1:` ciphertext.
    pub async fn decrypt(
        &self,
        namespace: &str,
        key: &str,
        ciphertext: &str,
        aad: &[u8],
        key_version: Option<u32>,
    ) -> Result<Vec<u8>> {
        let body = serde_json::json!({
            "ciphertext": ciphertext,
            "aad": if aad.is_empty() { None } else { Some(STANDARD.encode(aad)) },
            "key_version": key_version,
        });
        let r: DecryptResp = self
            .post(&self.ns_key_path(namespace, key, "/decrypt"), &body)
            .await?;
        STANDARD
            .decode(r.plaintext.as_bytes())
            .map_err(|e| SdkError::InvalidInput(e.to_string()))
    }

    /// Apply one transform method through the unified interface.
    /// Encryption is remote and reversible; masking, redaction and
    /// pseudonymization are local and irreversible.
    pub async fn transform(
        &self,
        namespace: &str,
        key: &str,
        plaintext: &[u8],
        aad: &[u8],
        method: &TransformMethod,
        pseudonym_key: Option<&[u8]>,
    ) -> Result<TransformOutput> {
        match method {
            TransformMethod::Encrypt => {
                let (value, key_version) = self.encrypt(namespace, key, plaintext, aad).await?;
                Ok(TransformOutput::Ciphertext { value, key_version })
            }
            TransformMethod::Redact => {
                let text = std::str::from_utf8(plaintext).map_err(|_| {
                    SdkError::InvalidInput("masking transforms require UTF-8 plaintext".into())
                })?;
                Ok(TransformOutput::Masked(redact(text).to_string()))
            }
            TransformMethod::MaskLast(visible) => {
                let text = std::str::from_utf8(plaintext).map_err(|_| {
                    SdkError::InvalidInput("masking transforms require UTF-8 plaintext".into())
                })?;
                Ok(TransformOutput::Masked(mask_last(text, *visible)))
            }
            TransformMethod::Tokenize => {
                let text = std::str::from_utf8(plaintext).map_err(|_| {
                    SdkError::InvalidInput("tokenize transform requires UTF-8 plaintext".into())
                })?;
                Ok(TransformOutput::Token(
                    self.tokenize(namespace, key, text, aad).await?,
                ))
            }
            TransformMethod::Pseudonymize { context } => {
                let key = pseudonym_key.ok_or_else(|| {
                    SdkError::InvalidInput(
                        "pseudonymize transform requires a dedicated pseudonym key".into(),
                    )
                })?;
                let text = std::str::from_utf8(plaintext).map_err(|_| {
                    SdkError::InvalidInput("masking transforms require UTF-8 plaintext".into())
                })?;
                Ok(TransformOutput::Pseudonym(pseudonymize(
                    key, context, text,
                )?))
            }
        }
    }

    /// Protect one selected string field in a structured JSON document.
    /// `path` is a dotted object-key selector (for example
    /// `customer.contact.email`). Wildcards, indexes, empty segments and
    /// non-object traversal are rejected as ambiguous or unsafe.
    pub async fn transform_json(
        &self,
        document: &mut serde_json::Value,
        request: TransformJsonRequest<'_>,
    ) -> Result<TransformOutput> {
        let segments: Vec<&str> = request.path.split('.').collect();
        if segments.is_empty() || segments.len() > 16 {
            return Err(SdkError::InvalidInput(
                "JSON selector must contain 1 to 16 segments".into(),
            ));
        }
        for segment in &segments {
            if segment.is_empty()
                || segment.contains(['*', '[', ']', '$'])
                || segment.chars().any(char::is_control)
            {
                return Err(SdkError::InvalidInput(format!(
                    "unsafe JSON selector segment '{segment}'"
                )));
            }
        }
        let mut current = document;
        for segment in &segments[..segments.len() - 1] {
            current = current
                .as_object_mut()
                .and_then(|object| object.get_mut(*segment))
                .ok_or_else(|| {
                    SdkError::InvalidInput(format!(
                        "JSON selector segment '{segment}' does not select an object field"
                    ))
                })?;
        }
        let leaf = segments[segments.len() - 1];
        let field = current
            .as_object_mut()
            .and_then(|object| object.get_mut(leaf))
            .ok_or_else(|| {
                SdkError::InvalidInput(format!("JSON selector field '{leaf}' not found"))
            })?;
        let plaintext = field.as_str().ok_or_else(|| {
            SdkError::InvalidInput(format!("JSON selector field '{leaf}' is not a string"))
        })?;
        let output = self
            .transform(
                request.namespace,
                request.key,
                plaintext.as_bytes(),
                request.aad,
                request.method,
                request.pseudonym_key,
            )
            .await?;
        *field = serde_json::Value::String(output.as_str().to_string());
        Ok(output)
    }

    /// Validate `document` against a JSON Schema subset, then protect the
    /// selected field. Supported keywords: `type` (`object`, `string`,
    /// `number`, `integer`, `boolean`, `array`, `null`), `required`,
    /// nested `properties`, `additionalProperties`, `minProperties`,
    /// `maxProperties`, `enum`, `const`, `minLength`, `maxLength`,
    /// `pattern`, `minimum`, `maximum`, numeric
    /// `exclusiveMinimum`/`exclusiveMaximum`, `minItems`, `maxItems`,
    /// `items`, `allOf`, `anyOf`, `oneOf`, `not`, and `$ref` (local
    /// refs only). Unsupported types and malformed keyword values
    /// fail closed.
    pub async fn transform_json_with_schema(
        &self,
        document: &mut serde_json::Value,
        schema: &serde_json::Value,
        request: TransformJsonRequest<'_>,
    ) -> Result<TransformOutput> {
        validate_json_schema(document, schema, "$")?;
        self.transform_json(document, request).await
    }

    /// Tokenize a string into a `tctok:v1:` token backed by local
    /// envelope encryption. Random nonces make repeated tokenization
    /// of the same value produce distinct tokens.
    pub async fn tokenize(
        &self,
        namespace: &str,
        key: &str,
        value: &str,
        aad: &[u8],
    ) -> Result<String> {
        envelope_to_token(&self.encrypt_local(namespace, key, value.as_bytes(), aad).await?)
    }

    /// Tokenize with an authenticated expiry. The expiry instant
    /// (Unix seconds) lives inside the encrypted payload, so it
    /// cannot be extended by tampering with the token text.
    /// `detokenize` rejects the token after that instant.
    pub async fn tokenize_with_expiry(
        &self,
        namespace: &str,
        key: &str,
        value: &str,
        aad: &[u8],
        expires_at_unix: u64,
    ) -> Result<String> {
        let payload = expiry_payload(expires_at_unix, value);
        envelope_to_expiring_token(
            &self
                .encrypt_local(namespace, key, payload.as_bytes(), aad)
                .await?,
        )
    }

    /// Reverse `tokenize` or `tokenize_with_expiry`. Expiring
    /// (`tctokexp:v1:`) tokens are rejected after their authenticated
    /// expiry. Callers must gate this with the same vault policy
    /// discipline as decrypt; tokens are not anonymous.
    pub async fn detokenize(
        &self,
        namespace: &str,
        key: &str,
        token: &str,
        aad: &[u8],
    ) -> Result<String> {
        let info = parse_token(token)?;
        let envelope = token_to_envelope(token)?;
        let plaintext = self.decrypt_local(namespace, key, &envelope, aad).await?;
        let text = String::from_utf8(plaintext).map_err(|_| {
            SdkError::InvalidInput("detokenized value is not valid UTF-8".into())
        })?;
        if info.expiring {
            Ok(check_expiry_payload(&text, now_unix_secs())?.to_string())
        } else {
            Ok(text)
        }
    }

    /// Inspect a token's version and expiry without returning its
    /// value (TOK-002 expiry-aware listing). Expired tokens are
    /// reported with `expired: true`, not rejected; only expiring
    /// tokens are decrypted, to read the authenticated expiry header.
    pub async fn inspect_token(
        &self,
        namespace: &str,
        key: &str,
        token: &str,
        aad: &[u8],
    ) -> Result<TokenInspection> {
        let info = parse_token(token)?;
        if !info.expiring {
            return Ok(TokenInspection {
                key_version: info.key_version,
                expiring: false,
                expires_at_unix: None,
                expired: false,
            });
        }
        let envelope = token_to_envelope(token)?;
        let plaintext = self.decrypt_local(namespace, key, &envelope, aad).await?;
        let text = String::from_utf8(plaintext).map_err(|_| {
            SdkError::InvalidInput("detokenized value is not valid UTF-8".into())
        })?;
        let expires_at_unix = expiry_instant(&text)?;
        Ok(TokenInspection {
            key_version: info.key_version,
            expiring: true,
            expires_at_unix: Some(expires_at_unix),
            expired: now_unix_secs() > expires_at_unix,
        })
    }

    /// Inspect a list of tokens in order (TOK-002 expiry-aware token
    /// listing). The first inspection error aborts the listing.
    pub async fn inspect_tokens(
        &self,
        namespace: &str,
        key: &str,
        tokens: &[&str],
        aad: &[u8],
    ) -> Result<Vec<TokenInspection>> {
        let mut out = Vec::with_capacity(tokens.len());
        for token in tokens {
            out.push(self.inspect_token(namespace, key, token, aad).await?);
        }
        Ok(out)
    }

    /// Fetch (or reuse) a data key for local envelope encryption.
    async fn data_key(
        &self,
        namespace: &str,
        key: &str,
        aad: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, String, u32)> {
        let id = cache_id(namespace, key, aad);
        if let Some(hit) = self.cache.lock().unwrap().get(&id) {
            return Ok(hit);
        }
        let body = serde_json::json!({
            "key_bits": 256,
            "aad": if aad.is_empty() { None } else { Some(STANDARD.encode(aad)) },
            "return_plaintext": true,
        });
        let r: DataKeyResp = self
            .post(&self.ns_key_path(namespace, key, "/datakey"), &body)
            .await?;
        let raw = r
            .plaintext_key
            .ok_or_else(|| SdkError::Crypto("vault withheld plaintext data key".into()))?;
        let bytes = STANDARD
            .decode(raw.as_bytes())
            .map_err(|e| SdkError::InvalidInput(e.to_string()))?;
        let dek: [u8; 32] = bytes
            .try_into()
            .map_err(|_| SdkError::Crypto("data key is not 32 bytes".into()))?;
        let out = (Zeroizing::new(dek), r.wrapped_key.clone(), r.key_version);
        self.cache.lock().unwrap().put(
            id,
            CachedDek {
                plaintext: Zeroizing::new(dek),
                wrapped: r.wrapped_key,
                key_version: r.key_version,
                expires_at: Instant::now() + self.ttl,
            },
        );
        Ok(out)
    }

    async fn unwrap_data_key(
        &self,
        namespace: &str,
        key: &str,
        wrapped: &str,
        aad: &[u8],
        key_version: u32,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let body = serde_json::json!({
            "wrapped_key": wrapped,
            "aad": if aad.is_empty() { None } else { Some(STANDARD.encode(aad)) },
            "key_version": key_version,
        });
        let r: UnwrapResp = self
            .post(&self.ns_key_path(namespace, key, "/datakey/decrypt"), &body)
            .await?;
        let bytes = STANDARD
            .decode(r.plaintext_key.as_bytes())
            .map_err(|e| SdkError::InvalidInput(e.to_string()))?;
        bytes
            .try_into()
            .map(Zeroizing::new)
            .map_err(|_| SdkError::Crypto("unwrapped key is not 32 bytes".into()))
    }

    /// Local envelope encryption; only the first call per `(ns, key, aad)`
    /// within the cache TTL contacts the vault.
    pub async fn encrypt_local(
        &self,
        namespace: &str,
        key: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<String> {
        let (dek, wrapped, kv) = self.data_key(namespace, key, aad).await?;
        seal_local(&dek, namespace, key, plaintext, aad, &wrapped, kv)
    }

    /// Decrypt a `tcsdk:v1:` envelope, unwrapping its DEK when uncached.
    pub async fn decrypt_local(
        &self,
        namespace: &str,
        key: &str,
        envelope: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let rest = envelope
            .strip_prefix(LOCAL_ENVELOPE_PREFIX)
            .ok_or_else(|| SdkError::InvalidInput("not a tcsdk:v1 envelope".into()))?;
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 3 {
            return Err(SdkError::InvalidInput("malformed tcsdk:v1 envelope".into()));
        }
        let key_version: u32 = parts[0]
            .parse()
            .map_err(|_| SdkError::InvalidInput("bad key_version in envelope".into()))?;
        let wrapped = String::from_utf8(
            URL_SAFE_NO_PAD
                .decode(parts[1].as_bytes())
                .map_err(|e| SdkError::InvalidInput(e.to_string()))?,
        )
        .map_err(|e| SdkError::InvalidInput(e.to_string()))?;
        let sealed = URL_SAFE_NO_PAD
            .decode(parts[2].as_bytes())
            .map_err(|e| SdkError::InvalidInput(e.to_string()))?;
        let id = cache_id(namespace, key, aad);
        let hit = {
            let mut guard = self.cache.lock().unwrap();
            match guard.get(&id) {
                Some((d, w, _)) if w == wrapped => Some(d),
                _ => None,
            }
        };
        let dek = match hit {
            Some(d) => d,
            None => {
                let d = self
                    .unwrap_data_key(namespace, key, &wrapped, aad, key_version)
                    .await?;
                self.cache.lock().unwrap().put(
                    id,
                    CachedDek {
                        plaintext: Zeroizing::new(*d),
                        wrapped: wrapped.clone(),
                        key_version,
                        expires_at: Instant::now() + self.ttl,
                    },
                );
                d
            }
        };
        open_local(&dek, namespace, key, &sealed, aad)
    }
}

fn schema_non_negative_int(
    schema_obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &str,
) -> Result<Option<u64>> {
    match schema_obj.get(key) {
        None => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            SdkError::InvalidInput(format!(
                "schema {key} at {path} must be a non-negative integer"
            ))
        }),
    }
}

fn schema_number(
    schema_obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &str,
) -> Result<Option<f64>> {
    match schema_obj.get(key) {
        None => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or_else(|| {
            SdkError::InvalidInput(format!("schema {key} at {path} must be a number"))
        }),
    }
}

/// Validate a value against the supported JSON Schema subset (see
/// `Client::transform_json_with_schema`). Supported keywords: `type`,
/// `required`, `properties`, `additionalProperties`, `minProperties`,
/// `maxProperties`, `enum`, `const`, `minLength`, `maxLength`, `pattern`
/// (unanchored search; RE2-style engine, so backreferences and
/// look-around are schema errors — and even portable-looking
/// constructs diverge across engines: `\d` and `\w` are
/// Unicode-aware here but ASCII-only in JavaScript, and `\s`, `$`
/// anchor, and `.` newline handling also differ; portable schemas
/// should use explicit ASCII classes such as `[0-9]` and `[a-z]`),
/// `minimum`, `maximum`,
/// `exclusiveMinimum`, `exclusiveMaximum` (numeric form), `minItems`,
/// `maxItems`, `items`, `allOf`, `anyOf`, `oneOf`, `not`, and `$ref`
/// (local refs only: `#` or `#/...` into the root schema). Fails
/// closed on unsupported schema types, malformed keyword values,
/// unsupported or unresolvable refs, and any mismatch.
pub fn validate_json_schema(
    value: &serde_json::Value,
    schema: &serde_json::Value,
    path: &str,
) -> Result<()> {
    validate_json_schema_inner(value, schema, path, schema, &[])
}

fn schema_combinator<'a>(
    schema_obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &str,
) -> Result<Option<Vec<&'a serde_json::Value>>> {
    let Some(raw) = schema_obj.get(key) else {
        return Ok(None);
    };
    let branches = raw.as_array().filter(|a| !a.is_empty()).ok_or_else(|| {
        SdkError::InvalidInput(format!(
            "schema {key} at {path} must be a non-empty array of schema objects"
        ))
    })?;
    if branches.iter().any(|b| !b.is_object()) {
        return Err(SdkError::InvalidInput(format!(
            "schema {key} at {path} must be a non-empty array of schema objects"
        )));
    }
    Ok(Some(branches.iter().collect()))
}

fn resolve_local_ref<'a>(
    root: &'a serde_json::Value,
    reference: &str,
    path: &str,
) -> Result<&'a serde_json::Value> {
    if reference == "#" {
        return Ok(root);
    }
    let pointer = reference.strip_prefix("#/").ok_or_else(|| {
        SdkError::InvalidInput(format!(
            "unsupported $ref '{reference}' at {path}: only local refs are supported"
        ))
    })?;
    let mut current = root;
    for raw_part in pointer.split('/') {
        let part = raw_part.replace("~1", "/").replace("~0", "~");
        current = match current {
            serde_json::Value::Object(map) => map.get(&part),
            serde_json::Value::Array(items) => part
                .parse::<usize>()
                .ok()
                .and_then(|index| items.get(index)),
            _ => None,
        }
        .ok_or_else(|| {
            SdkError::InvalidInput(format!(
                "schema $ref '{reference}' at {path} does not resolve"
            ))
        })?;
    }
    if !current.is_object() {
        return Err(SdkError::InvalidInput(format!(
            "schema $ref '{reference}' at {path} does not resolve to a schema object"
        )));
    }
    Ok(current)
}

fn validate_json_schema_inner<'a>(
    value: &serde_json::Value,
    schema: &'a serde_json::Value,
    path: &str,
    root: &'a serde_json::Value,
    expanding: &[String],
) -> Result<()> {
    let schema_obj = schema.as_object().ok_or_else(|| {
        SdkError::InvalidInput(format!("schema at {path} must be an object"))
    })?;
    // Combinator and ref forms fail closed even when they would not
    // apply to this value's type.
    let all_of = schema_combinator(schema_obj, "allOf", path)?;
    let any_of = schema_combinator(schema_obj, "anyOf", path)?;
    let one_of = schema_combinator(schema_obj, "oneOf", path)?;
    if let Some(not) = schema_obj.get("not") {
        if !not.is_object() {
            return Err(SdkError::InvalidInput(format!(
                "schema not at {path} must be an object"
            )));
        }
    }
    let reference = match schema_obj.get("$ref") {
        Some(raw) => {
            let raw = raw.as_str().ok_or_else(|| {
                SdkError::InvalidInput(format!("schema $ref at {path} must be a string"))
            })?;
            if raw != "#" && !raw.starts_with("#/") {
                return Err(SdkError::InvalidInput(format!(
                    "unsupported $ref '{raw}' at {path}: only local refs are supported"
                )));
            }
            Some(raw.to_string())
        }
        None => None,
    };
    if let Some(raw) = &reference {
        if expanding.iter().any(|r| r == raw) {
            return Err(SdkError::InvalidInput(format!(
                "schema $ref '{raw}' at {path} recurses without descending into a sub-value"
            )));
        }
        let resolved = resolve_local_ref(root, raw, path)?;
        let mut next = expanding.to_vec();
        next.push(raw.clone());
        validate_json_schema_inner(value, resolved, path, root, &next)?;
    }
    if let Some(branches) = &all_of {
        for branch in branches {
            validate_json_schema_inner(value, branch, path, root, expanding)?;
        }
    }
    if let Some(branches) = &any_of {
        if !branches
            .iter()
            .any(|b| validate_json_schema_inner(value, b, path, root, expanding).is_ok())
        {
            return Err(SdkError::InvalidInput(format!(
                "value at {path} does not match any schema in anyOf"
            )));
        }
    }
    if let Some(branches) = &one_of {
        let matches = branches
            .iter()
            .filter(|b| validate_json_schema_inner(value, b, path, root, expanding).is_ok())
            .count();
        if matches != 1 {
            return Err(SdkError::InvalidInput(format!(
                "value at {path} matches {matches} schemas in oneOf, expected exactly one"
            )));
        }
    }
    if let Some(not) = schema_obj.get("not") {
        if validate_json_schema_inner(value, not, path, root, expanding).is_ok() {
            return Err(SdkError::InvalidInput(format!(
                "value at {path} matches schema in not"
            )));
        }
    }
    if let Some(kind) = schema_obj.get("type") {
        let kind = kind.as_str().ok_or_else(|| {
            SdkError::InvalidInput(format!("schema type at {path} must be a string"))
        })?;
        let matches = match kind {
            "object" => value.is_object(),
            "string" => value.is_string(),
            "number" => value.is_number(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "boolean" => value.is_boolean(),
            "array" => value.is_array(),
            "null" => value.is_null(),
            other => {
                return Err(SdkError::InvalidInput(format!(
                    "unsupported JSON Schema type '{other}' at {path}"
                )))
            }
        };
        if !matches {
            return Err(SdkError::InvalidInput(format!(
                "value at {path} does not match schema type '{kind}'"
            )));
        }
    }
    // Keyword forms are checked fail-closed even when the keyword does
    // not apply to this value's type, so malformed schemas never pass.
    for key in [
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
    ] {
        schema_non_negative_int(schema_obj, key, path)?;
    }
    for key in [
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
    ] {
        schema_number(schema_obj, key, path)?;
    }
    // `pattern` form is validated fail-closed (string, compilable)
    // even when the value is not a string. The engine is the Rust
    // `regex` crate (RE2-style: no backreferences or look-around);
    // patterns using unsupported constructs are schema errors here.
    let pattern = match schema_obj.get("pattern") {
        Some(raw) => {
            let raw = raw.as_str().ok_or_else(|| {
                SdkError::InvalidInput(format!("schema pattern at {path} must be a string"))
            })?;
            Some(regex::Regex::new(raw).map_err(|e| {
                SdkError::InvalidInput(format!("schema pattern at {path} is invalid: {e}"))
            })?)
        }
        None => None,
    };
    if let Some(items) = schema_obj.get("items") {
        if !items.is_object() {
            return Err(SdkError::InvalidInput(format!(
                "schema items at {path} must be an object"
            )));
        }
    }
    if let Some(additional) = schema_obj.get("additionalProperties") {
        if !additional.is_boolean() && !additional.is_object() {
            return Err(SdkError::InvalidInput(format!(
                "schema additionalProperties at {path} must be a boolean or object"
            )));
        }
    }
    if let Some(allowed) = schema_obj.get("enum") {
        let allowed = allowed.as_array().filter(|a| !a.is_empty()).ok_or_else(|| {
            SdkError::InvalidInput(format!(
                "schema enum at {path} must be a non-empty array"
            ))
        })?;
        if !allowed.iter().any(|candidate| candidate == value) {
            return Err(SdkError::InvalidInput(format!(
                "value at {path} is not one of the schema enum values"
            )));
        }
    }
    if let Some(expected) = schema_obj.get("const") {
        if expected != value {
            return Err(SdkError::InvalidInput(format!(
                "value at {path} does not match schema const"
            )));
        }
    }
    if let Some(text) = value.as_str() {
        let len = text.chars().count() as u64;
        if let Some(min) = schema_non_negative_int(schema_obj, "minLength", path)? {
            if len < min {
                return Err(SdkError::InvalidInput(format!(
                    "value at {path} is shorter than schema minLength {min}"
                )));
            }
        }
        if let Some(max) = schema_non_negative_int(schema_obj, "maxLength", path)? {
            if len > max {
                return Err(SdkError::InvalidInput(format!(
                    "value at {path} is longer than schema maxLength {max}"
                )));
            }
        }
        if let Some(pattern) = &pattern {
            // JSON Schema `pattern` is an unanchored search.
            if !pattern.is_match(text) {
                return Err(SdkError::InvalidInput(format!(
                    "value at {path} does not match schema pattern"
                )));
            }
        }
    }
    if let Some(number) = value.as_f64() {
        if value.is_number() {
            if let Some(min) = schema_number(schema_obj, "minimum", path)? {
                if number < min {
                    return Err(SdkError::InvalidInput(format!(
                        "value at {path} is below schema minimum {min}"
                    )));
                }
            }
            if let Some(max) = schema_number(schema_obj, "maximum", path)? {
                if number > max {
                    return Err(SdkError::InvalidInput(format!(
                        "value at {path} is above schema maximum {max}"
                    )));
                }
            }
            if let Some(min) = schema_number(schema_obj, "exclusiveMinimum", path)? {
                if number <= min {
                    return Err(SdkError::InvalidInput(format!(
                        "value at {path} is not above schema exclusiveMinimum {min}"
                    )));
                }
            }
            if let Some(max) = schema_number(schema_obj, "exclusiveMaximum", path)? {
                if number >= max {
                    return Err(SdkError::InvalidInput(format!(
                        "value at {path} is not below schema exclusiveMaximum {max}"
                    )));
                }
            }
        }
    }
    if let Some(array) = value.as_array() {
        let len = array.len() as u64;
        if let Some(min) = schema_non_negative_int(schema_obj, "minItems", path)? {
            if len < min {
                return Err(SdkError::InvalidInput(format!(
                    "value at {path} has fewer than schema minItems {min}"
                )));
            }
        }
        if let Some(max) = schema_non_negative_int(schema_obj, "maxItems", path)? {
            if len > max {
                return Err(SdkError::InvalidInput(format!(
                    "value at {path} has more than schema maxItems {max}"
                )));
            }
        }
        if let Some(items) = schema_obj.get("items") {
            if !items.is_object() {
                return Err(SdkError::InvalidInput(format!(
                    "schema items at {path} must be an object"
                )));
            }
            for (index, item) in array.iter().enumerate() {
                validate_json_schema_inner(item, items, &format!("{path}[{index}]"), root, &[])?;
            }
        }
    }
    if let Some(object) = value.as_object() {
        let property_count = object.len() as u64;
        if let Some(min) = schema_non_negative_int(schema_obj, "minProperties", path)? {
            if property_count < min {
                return Err(SdkError::InvalidInput(format!(
                    "value at {path} has fewer than schema minProperties {min}"
                )));
            }
        }
        if let Some(max) = schema_non_negative_int(schema_obj, "maxProperties", path)? {
            if property_count > max {
                return Err(SdkError::InvalidInput(format!(
                    "value at {path} has more than schema maxProperties {max}"
                )));
            }
        }
        if let Some(required) = schema_obj.get("required") {
            let required = required.as_array().ok_or_else(|| {
                SdkError::InvalidInput(format!("schema required at {path} must be an array"))
            })?;
            for name in required {
                let name = name.as_str().ok_or_else(|| {
                    SdkError::InvalidInput(format!(
                        "schema required entry at {path} must be a string"
                    ))
                })?;
                if value.get(name).is_none() {
                    return Err(SdkError::InvalidInput(format!(
                        "value at {path} is missing required property '{name}'"
                    )));
                }
            }
        }
        let mut declared: Option<&serde_json::Map<String, serde_json::Value>> = None;
        if let Some(properties) = schema_obj.get("properties") {
            let properties = properties.as_object().ok_or_else(|| {
                SdkError::InvalidInput(format!(
                    "schema properties at {path} must be an object"
                ))
            })?;
            for (name, sub_schema) in properties {
                if let Some(sub_value) = value.get(name) {
                    validate_json_schema_inner(
                        sub_value,
                        sub_schema,
                        &format!("{path}.{name}"),
                        root,
                        &[],
                    )?;
                }
            }
            declared = Some(properties);
        }
        if let Some(additional) = schema_obj.get("additionalProperties") {
            match additional {
                serde_json::Value::Bool(true) => {}
                serde_json::Value::Bool(false) => {
                    for name in object.keys() {
                        if declared.is_none_or(|props| !props.contains_key(name)) {
                            return Err(SdkError::InvalidInput(format!(
                                "value at {path} has additional property '{name}' not allowed by schema"
                            )));
                        }
                    }
                }
                serde_json::Value::Object(_) => {
                    for (name, sub_value) in object {
                        if declared.is_none_or(|props| !props.contains_key(name)) {
                            validate_json_schema_inner(
                                sub_value,
                                additional,
                                &format!("{path}.{name}"),
                                root,
                                &[],
                            )?;
                        }
                    }
                }
                _ => {
                    return Err(SdkError::InvalidInput(format!(
                        "schema additionalProperties at {path} must be a boolean or object"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn seal_local(
    dek: &[u8; 32],
    namespace: &str,
    key: &str,
    plaintext: &[u8],
    aad: &[u8],
    wrapped: &str,
    key_version: u32,
) -> Result<String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek));
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &local_aad(namespace, key, aad),
            },
        )
        .map_err(|e| SdkError::Crypto(e.to_string()))?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&ct);
    Ok(format!(
        "{LOCAL_ENVELOPE_PREFIX}{key_version}:{}:{}",
        URL_SAFE_NO_PAD.encode(wrapped.as_bytes()),
        URL_SAFE_NO_PAD.encode(sealed)
    ))
}

fn open_local(
    dek: &[u8; 32],
    namespace: &str,
    key: &str,
    sealed: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if sealed.len() < 12 + 16 {
        return Err(SdkError::InvalidInput("sealed payload too short".into()));
    }
    let (nonce, ct) = sealed.split_at(12);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &local_aad(namespace, key, aad),
            },
        )
        .map_err(|e| SdkError::Crypto(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip_and_aad_binding() {
        let dek = [7u8; 32];
        let env = seal_local(&dek, "ns", "k", b"hello", b"ctx", "tc:v1:fake", 3).unwrap();
        assert!(env.starts_with("tcsdk:v1:3:"));
        let rest = env.strip_prefix(LOCAL_ENVELOPE_PREFIX).unwrap();
        let parts: Vec<&str> = rest.split(':').collect();
        assert_eq!(parts.len(), 3);
        let sealed = URL_SAFE_NO_PAD.decode(parts[2].as_bytes()).unwrap();
        assert_eq!(open_local(&dek, "ns", "k", &sealed, b"ctx").unwrap(), b"hello");
        // Transplanting across key or aad must fail.
        assert!(open_local(&dek, "ns", "other", &sealed, b"ctx").is_err());
        assert!(open_local(&dek, "ns", "k", &sealed, b"wrong").is_err());
        assert!(open_local(&[9u8; 32], "ns", "k", &sealed, b"ctx").is_err());
    }

    #[test]
    fn masking_and_pseudonymization_are_scoped() {
        assert_eq!(redact("secret"), "***");
        assert_eq!(mask_last("4111111111111111", 4), "************1111");
        assert_eq!(mask_last("abc", 4), "***");
        assert_eq!(mask_last("ab", 0), "**");
        assert_eq!(mask_last("", 4), "");

        let key = [3u8; 32];
        let first = pseudonymize(&key, "customer.email", "a@example.com").unwrap();
        assert_eq!(
            first, "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU",
            "shared cross-SDK pseudonym vector"
        );
        assert!(first.starts_with(PSEUDONYM_PREFIX));
        assert_eq!(
            first,
            pseudonymize(&key, "customer.email", "a@example.com").unwrap(),
            "pseudonyms must be deterministic within a scope"
        );
        assert_ne!(
            first,
            pseudonymize(&key, "customer.phone", "a@example.com").unwrap(),
            "context must separate pseudonyms"
        );
        assert_ne!(
            first,
            pseudonymize(&[4u8; 32], "customer.email", "a@example.com").unwrap(),
            "key must separate pseudonyms"
        );
        assert!(pseudonymize(&[0u8; 31], "ctx", "value").is_err());
        assert!(pseudonymize(&key, " ", "value").is_err());
    }

    #[test]
    fn token_prefix_conversion_round_trips() {
        let envelope = "tcsdk:v1:1:dGVzdA:c2VhbGVk";
        let token = envelope_to_token(envelope).unwrap();
        assert_eq!(token, "tctok:v1:1:dGVzdA:c2VhbGVk");
        assert_eq!(token_to_envelope(&token).unwrap(), envelope);
        assert!(envelope_to_token("tctok:v1:x").is_err());
        assert!(token_to_envelope("tcsdk:v1:x").is_err());
        assert!(TransformMethod::Tokenize.reversible());
        assert!(TransformOutput::Token(token).reversible());
    }

    #[test]
    fn token_parse_and_expiry_payload() {
        let info = parse_token("tctok:v1:1:dGVzdA:c2VhbGVk").unwrap();
        assert_eq!(info, TokenInfo { key_version: 1, expiring: false });
        let info = parse_token("tctokexp:v1:7:dGVzdA:c2VhbGVk").unwrap();
        assert_eq!(info, TokenInfo { key_version: 7, expiring: true });
        for bad in [
            "tcsdk:v1:1:dGVzdA:c2VhbGVk",
            "tctok:v1:only-one",
            "tctok:v1:x:dGVzdA:c2VhbGVk",
            "tctok:v1:1::c2VhbGVk",
            "tctok:v1:1:dGVzdA:not base64!!",
        ] {
            assert!(parse_token(bad).is_err(), "must reject: {bad}");
        }

        let payload = expiry_payload(2_000_000_000, "line1\nline2");
        assert_eq!(check_expiry_payload(&payload, 1_999_999_999).unwrap(), "line1\nline2");
        let err = check_expiry_payload(&payload, 2_000_000_001).unwrap_err();
        assert!(err.to_string().contains("expired"), "got: {err}");
        assert!(check_expiry_payload("no-header", 0).is_err());
        assert!(check_expiry_payload("exp:abc\nvalue", 0).is_err());
    }

    #[tokio::test]
    async fn expiring_token_round_trip_via_cached_dek() {
        let client = Client::new(ClientConfig {
            base_url: "http://127.0.0.1:1".into(),
            ..ClientConfig::default()
        })
        .unwrap();
        client.cache.lock().unwrap().put(
            cache_id("ns", "k", b"ctx"),
            CachedDek {
                plaintext: Zeroizing::new([7u8; 32]),
                wrapped: "tc:v1:fake".into(),
                key_version: 3,
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        let token = client
            .tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx", 4_102_444_800)
            .await
            .unwrap();
        assert!(token.starts_with(EXPIRING_TOKEN_PREFIX));
        assert_eq!(parse_token(&token).unwrap().key_version, 3);
        assert_eq!(
            client.detokenize("ns", "k", &token, b"ctx").await.unwrap(),
            "4111111111111111"
        );
        let expired = client
            .tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx", 1)
            .await
            .unwrap();
        let err = client.detokenize("ns", "k", &expired, b"ctx").await.unwrap_err();
        assert!(err.to_string().contains("expired"), "got: {err}");
    }

    #[tokio::test]
    async fn inspect_token_reports_expiry_without_value() {
        let client = Client::new(ClientConfig {
            base_url: "http://127.0.0.1:1".into(),
            ..ClientConfig::default()
        })
        .unwrap();
        client.cache.lock().unwrap().put(
            cache_id("ns", "k", b"ctx"),
            CachedDek {
                plaintext: Zeroizing::new([7u8; 32]),
                wrapped: "tc:v1:fake".into(),
                key_version: 3,
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        let future = client
            .tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx", 4_102_444_800)
            .await
            .unwrap();
        let past = client
            .tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx", 1)
            .await
            .unwrap();
        let plain = client.tokenize("ns", "k", "4111111111111111", b"ctx").await.unwrap();

        let got = client.inspect_token("ns", "k", &future, b"ctx").await.unwrap();
        assert_eq!(
            got,
            TokenInspection {
                key_version: 3,
                expiring: true,
                expires_at_unix: Some(4_102_444_800),
                expired: false
            }
        );
        // Expired tokens are reported, not rejected (detokenize rejects).
        let got = client.inspect_token("ns", "k", &past, b"ctx").await.unwrap();
        assert_eq!(got.expires_at_unix, Some(1));
        assert!(got.expired);
        assert!(client.detokenize("ns", "k", &past, b"ctx").await.is_err());

        let got = client.inspect_token("ns", "k", &plain, b"ctx").await.unwrap();
        assert_eq!(
            got,
            TokenInspection {
                key_version: 3,
                expiring: false,
                expires_at_unix: None,
                expired: false
            }
        );
        let listed = client
            .inspect_tokens("ns", "k", &[&future, &past, &plain], b"ctx")
            .await
            .unwrap();
        assert_eq!(listed.len(), 3);
        assert!(listed[1].expired && !listed[0].expired);
        assert!(client
            .inspect_tokens("ns", "k", &[&future, "not-a-token"], b"ctx")
            .await
            .is_err());
    }

    #[test]
    fn data_lineage_combines_content_and_name_evidence() {
        let doc = serde_json::json!({"user": {
            "email_address": "a@example.com",
            "contact_email": "not-an-email",
            "backup_email": "tctok:v1:x",
            "id": 7
        }});
        let lineage = data_lineage(&doc);
        let got: Vec<(&str, PiiKind, &str, &str)> = lineage
            .iter()
            .map(|e| (e.path.as_str(), e.kind, e.basis.as_str(), e.action))
            .collect();
        assert_eq!(
            got,
            vec![
                ("user.contact_email", PiiKind::Email, "name", "pseudonymize"),
                ("user.email_address", PiiKind::Email, "content", "pseudonymize"),
            ]
        );
        assert!(data_lineage(&serde_json::json!({})).is_empty());
        assert!(data_lineage(&serde_json::json!({"a": 1})).is_empty());
    }

    #[test]
    fn opens_conformance_envelope_generated_by_python_sdk() {
        // The envelope in sdks/conformance/fixtures.json (local_envelope),
        // generated by the Python SDK; every SDK must open it.
        use base64::Engine as _;
        let dek = [7u8; 32];
        let env = "tcsdk:v1:3:dGM6djE6ZmFrZQ:E-B-4Xnx83bqsAdOS1upha1fqMb_mkdv46lCQ8O_ykQMoo0Lu-oXc_g5S5S1";
        let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(env.rsplit(':').next().unwrap())
            .unwrap();
        assert_eq!(
            open_local(&dek, "ns", "k", &sealed, b"ctx").unwrap(),
            b"hello conformance"
        );
    }

    #[test]
    fn review_scan_findings_applies_parallel_decisions() {
        let finding = |path: &str| PiiFieldFinding {
            path: path.into(),
            kind: PiiKind::Email,
            start: 0,
            end: 5,
            confidence: 0.95,
        };
        let findings = vec![finding("a"), finding("b"), finding("c")];
        let review = review_scan_findings(
            &findings,
            &[
                ReviewDecision::Confirm,
                ReviewDecision::Reject,
                ReviewDecision::Pending,
            ],
        )
        .unwrap();
        assert_eq!(review.confirmed.len(), 1);
        assert_eq!(review.confirmed[0].path, "a");
        assert_eq!(review.rejected, 1);
        assert_eq!(review.pending, 1);
        assert_eq!(findings.len(), 3, "inputs are not consumed or mutated");
        assert!(review_scan_findings(&findings, &[ReviewDecision::Confirm]).is_err());
        let empty = review_scan_findings(&[], &[]).unwrap();
        assert_eq!(
            empty,
            ScanReview {
                confirmed: vec![],
                rejected: 0,
                pending: 0
            }
        );
    }

    #[test]
    fn inventory_database_schema_classifies_columns() {
        let doc = serde_json::json!({"tables": [
            {"name": "users", "columns": [
                {"name": "email_address", "type": "varchar"},
                {"name": "id", "type": "bigint"},
                {"name": "card_number", "type": "varchar"}
            ]},
            {"name": "orders", "columns": [
                {"name": "phone", "type": "text"},
                {"name": "total", "type": "numeric"}
            ]},
            {"name": "broken"},
            "junk"
        ]});
        let inventory = inventory_database_schema(&doc);
        let got: Vec<(&str, PiiKind)> = inventory
            .iter()
            .map(|c| (c.path.as_str(), c.kind))
            .collect();
        assert_eq!(
            got,
            vec![
                ("orders.phone", PiiKind::Phone),
                ("users.card_number", PiiKind::CreditCard),
                ("users.email_address", PiiKind::Email),
            ]
        );
        assert!(inventory_database_schema(&serde_json::json!({"tables": {}})).is_empty());
        assert!(inventory_database_schema(&serde_json::json!(null)).is_empty());
    }

    #[test]
    fn evaluate_protection_counts_missed_and_left_exposed() {
        let key = [3u8; 32];
        let cases = [
            ScanCase {
                text: "mail a@example.com",
                expected: &[PiiKind::Email],
            },
            // Unformatted phone numbers are a known recognizer miss.
            ScanCase {
                text: "call 2125550147 now",
                expected: &[PiiKind::Phone],
            },
            ScanCase {
                text: "mail b@example.com",
                expected: &[PiiKind::Email],
            },
        ];
        let got = evaluate_protection(&cases, &PromptPolicy::default(), Some(&key), "eval")
            .unwrap();
        assert_eq!(got.cases, 3);
        assert_eq!(got.expected, 3);
        assert_eq!(got.missed, 1);
        assert_eq!(got.left_exposed, 0);
        assert!((got.recall - 2.0 / 3.0).abs() < 1e-9);

        let leave_all = PromptPolicy {
            email: PromptAction::Leave,
            credit_card: PromptAction::Leave,
            ssn: PromptAction::Leave,
            phone: PromptAction::Leave,
        };
        let got = evaluate_protection(&cases[..1], &leave_all, None, "eval").unwrap();
        assert_eq!(got.left_exposed, 1);
        assert_eq!(got.missed, 0);

        // Pseudonymize without a key propagates the protection error.
        assert!(evaluate_protection(&cases[..1], &PromptPolicy::default(), None, "eval").is_err());
        let empty = evaluate_protection(&[], &PromptPolicy::default(), Some(&key), "eval").unwrap();
        assert_eq!(empty.recall, 1.0);
    }

    #[test]
    fn protect_json_dataset_transforms_strings_and_reports_paths() {
        let key = [3u8; 32];
        let input = serde_json::json!([
            {"email": "a@example.com", "note": "call 212-555-0147"},
            {"email": "a@example.com"}
        ]);
        let original = input.clone();
        let out = protect_json_dataset(&input, &PromptPolicy::default(), Some(&key), "training")
            .unwrap();
        assert_eq!(input, original, "input must not be mutated");
        let first = out.document[0]["email"].as_str().unwrap();
        let second = out.document[1]["email"].as_str().unwrap();
        assert_eq!(first, second, "same value must pseudonymize consistently");
        assert!(first.starts_with("tcpseudo:v1:"), "got: {first}");
        assert_eq!(out.document[0]["note"], "call ********0147");
        let paths: Vec<(&str, PiiKind)> = out
            .findings
            .iter()
            .map(|f| (f.path.as_str(), f.kind))
            .collect();
        assert!(paths.contains(&("[0].email", PiiKind::Email)));
        assert!(paths.contains(&("[0].note", PiiKind::Phone)));
        assert!(paths.contains(&("[1].email", PiiKind::Email)));
        // Pseudonymize without a key fails closed.
        assert!(protect_json_dataset(&input, &PromptPolicy::default(), None, "training").is_err());
    }

    #[test]
    fn reidentify_text_restores_only_mapped_pseudonyms() {
        let known = "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU";
        let text = format!("reply to {known} or tcpseudo:v1:unknown; cc {known}");
        assert_eq!(
            reidentify_text(&text, &[(known, "a@example.com")]),
            "reply to a@example.com or tcpseudo:v1:unknown; cc a@example.com"
        );
        assert_eq!(reidentify_text("unchanged", &[]), "unchanged");
        assert_eq!(reidentify_text("unchanged", &[("", "x")]), "unchanged");
        // Longest pseudonym wins over a prefix pair.
        assert_eq!(
            reidentify_text(
                "tcpseudo:v1:abc",
                &[("tcpseudo:v1:ab", "X"), ("tcpseudo:v1:abc", "Y")]
            ),
            "Y"
        );
    }

    #[test]
    fn field_name_and_schema_classification() {
        for (name, expected) in [
            ("email_address", Some(PiiKind::Email)),
            ("customerEmail", Some(PiiKind::Email)),
            ("card_number", Some(PiiKind::CreditCard)),
            ("creditCard", Some(PiiKind::CreditCard)),
            ("ssn", Some(PiiKind::Ssn)),
            ("social_security_number", Some(PiiKind::Ssn)),
            ("phone_number", Some(PiiKind::Phone)),
            ("mobilePhone", Some(PiiKind::Phone)),
            ("mailing_address", None),
            ("cardholder_name", None),
            ("address", None),
        ] {
            assert_eq!(classify_field_name(name), expected, "name: {name}");
        }
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "contact": {"type": "object", "properties": {
                    "email_address": {"type": "string"}
                }},
                "card_number": {"type": "string", "format": "email"},
                "tags": {"type": "array", "items": {"type": "object", "properties": {
                    "phone": {"type": "string"}
                }}}
            }
        });
        let classified = classify_schema(&schema);
        let got: Vec<(&str, PiiKind, f32, &str)> = classified
            .iter()
            .map(|c| (c.path.as_str(), c.kind, c.confidence, c.basis.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("card_number", PiiKind::Email, 0.9, "format"),
                ("contact.email_address", PiiKind::Email, 0.7, "name"),
                ("tags[].phone", PiiKind::Phone, 0.7, "name"),
            ]
        );
        let agree = serde_json::json!({"properties": {
            "email_address": {"type": "string", "format": "email"}
        }});
        let got = classify_schema(&agree);
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].kind, got[0].confidence, got[0].basis),
            (PiiKind::Email, 0.95, ClassificationBasis::FormatAndName)
        );
        assert!(classify_schema(&serde_json::json!("not a schema")).is_empty());
        assert!(classify_schema(&serde_json::json!({"properties": {}})).is_empty());
    }

    #[test]
    fn json_schema_combinators_and_local_refs() {
        let ok = |v: serde_json::Value, s: serde_json::Value| {
            validate_json_schema(&v, &s, "$").is_ok()
        };
        // allOf / anyOf / oneOf / not
        assert!(ok(
            serde_json::json!(5),
            serde_json::json!({"allOf": [{"type": "integer"}, {"minimum": 1}]})
        ));
        assert!(!ok(
            serde_json::json!(0),
            serde_json::json!({"allOf": [{"type": "integer"}, {"minimum": 1}]})
        ));
        assert!(ok(
            serde_json::json!("x"),
            serde_json::json!({"anyOf": [{"type": "integer"}, {"type": "string"}]})
        ));
        assert!(!ok(
            serde_json::json!(true),
            serde_json::json!({"anyOf": [{"type": "integer"}, {"type": "string"}]})
        ));
        let one = serde_json::json!({"oneOf": [{"type": "integer"}, {"type": "number", "minimum": 1}]});
        assert!(ok(serde_json::json!(0), one.clone())); // integer only
        assert!(!ok(serde_json::json!(5), one.clone())); // both match
        assert!(!ok(serde_json::json!("s"), one)); // neither matches
        assert!(ok(
            serde_json::json!("x"),
            serde_json::json!({"not": {"type": "integer"}})
        ));
        assert!(!ok(
            serde_json::json!(3),
            serde_json::json!({"not": {"type": "integer"}})
        ));
        // $ref into definitions, plus sibling keywords still apply.
        let schema = serde_json::json!({
            "definitions": {"positive": {"type": "integer", "minimum": 1}},
            "type": "object",
            "properties": {"count": {"$ref": "#/definitions/positive"}}
        });
        assert!(ok(serde_json::json!({"count": 2}), schema.clone()));
        assert!(!ok(serde_json::json!({"count": 0}), schema));
        // Recursive $ref "#" descends through properties.
        let tree = serde_json::json!({
            "type": "object",
            "properties": {"child": {"$ref": "#"}}
        });
        assert!(ok(
            serde_json::json!({"child": {"child": {}}}),
            tree.clone()
        ));
        assert!(!ok(serde_json::json!({"child": 1}), tree));
        // Fail closed: external/missing/cyclic refs and malformed forms.
        for bad in [
            serde_json::json!({"$ref": "https://example.com/s.json"}),
            serde_json::json!({"$ref": "other.json#/x"}),
            serde_json::json!({"$ref": "#/definitions/missing"}),
            serde_json::json!({"$ref": "#"}),
            serde_json::json!({"$ref": 3}),
            serde_json::json!({"allOf": []}),
            serde_json::json!({"anyOf": {"type": "string"}}),
            serde_json::json!({"oneOf": [{"type": "string"}, 3]}),
            serde_json::json!({"not": "integer"}),
        ] {
            assert!(
                validate_json_schema(&serde_json::json!("x"), &bad, "$").is_err(),
                "must reject: {bad}"
            );
        }
    }

    #[test]
    fn validate_json_schema_pattern_engine_divergence() {
        // The shared conformance fixtures stay within the common
        // RE2 subset; engine-divergent constructs (backreferences,
        // look-around) are pinned per SDK instead. The Rust engine
        // rejects them as schema errors, fail-closed.
        for divergent in [r"^(a)\1$", r"^(?=a)a$"] {
            let schema = serde_json::json!({ "pattern": divergent });
            assert!(
                validate_json_schema(&serde_json::json!("aa"), &schema, "$").is_err(),
                "engine-divergent pattern must be a schema error: {divergent}"
            );
        }
        // Portable subset behaves as JSON Schema requires.
        let schema = serde_json::json!({ "pattern": "[a-z]+-[0-9]+" });
        assert!(validate_json_schema(&serde_json::json!("x abc-123 y"), &schema, "$").is_ok());
        assert!(validate_json_schema(&serde_json::json!(42), &schema, "$").is_ok());
    }

    #[test]
    fn synthetic_data_is_deterministic_and_reserved() {
        fn luhn_valid(value: &str) -> bool {
            let mut sum = 0u32;
            for (i, ch) in value.chars().rev().enumerate() {
                let mut v = ch.to_digit(10).unwrap();
                if i % 2 == 1 {
                    v *= 2;
                    if v > 9 {
                        v -= 9;
                    }
                }
                sum += v;
            }
            sum.is_multiple_of(10)
        }

        let mut a = SyntheticData::new(42);
        let mut b = SyntheticData::new(42);
        let first = a.record();
        assert_eq!(
            first,
            serde_json::json!({
                "name": "Edsger Hopper",
                "email": "user255764@example.invalid",
                "card": "4111110258547681",
                "token": "851f977347ed6db7aa47e31c02e78edc"
            }),
            "shared cross-SDK synthetic record"
        );
        assert_eq!(first, b.record(), "same seed must be deterministic");
        assert!(first["email"].as_str().unwrap().ends_with("@example.invalid"));
        let card = first["card"].as_str().unwrap();
        assert!(card.starts_with("411111") && card.len() == 16, "card: {card}");
        assert!(luhn_valid(card));
        assert_eq!(first["token"].as_str().unwrap().len(), 32);
        let mut c = SyntheticData::new(43);
        assert_ne!(first, c.record());
    }

    #[test]
    fn dek_cache_expires_and_evicts_oldest() {
        let mut cache = DekCache {
            entries: HashMap::new(),
            max_entries: 1,
        };
        let mk = |b: u8, wrapped: &str, ttl: Duration| CachedDek {
            plaintext: Zeroizing::new([b; 32]),
            wrapped: wrapped.into(),
            key_version: 1,
            expires_at: Instant::now() + ttl,
        };
        cache.put("a".into(), mk(1, "w-a", Duration::from_secs(60)));
        assert!(cache.get("a").is_some());
        cache.put("b".into(), mk(2, "w-b", Duration::from_secs(60)));
        assert!(cache.get("a").is_none(), "oldest must be evicted at capacity");
        assert!(cache.get("b").is_some());
        cache.put("c".into(), mk(3, "w-c", Duration::ZERO));
        assert!(cache.get("c").is_none(), "expired entry must miss");
    }
}
