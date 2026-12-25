"""TiroCrypt Python SDK.

Remote crypto over REST plus local envelope encryption with a TTL-bounded
DEK cache. Byte-compatible with the Rust SDK's ``tcsdk:v1:`` envelopes.
"""
from __future__ import annotations

import base64
import copy
import json
import os
import re
import time
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LOCAL_ENVELOPE_PREFIX = "tcsdk:v1:"
PSEUDONYM_PREFIX = "tcpseudo:v1:"
TOKEN_PREFIX = "tctok:v1:"
EXPIRING_TOKEN_PREFIX = "tctokexp:v1:"
BLIND_INDEX_PREFIX = "tcidx:v1:"
_DOMAIN = b"tirocrypt-sdk:v1"
_PSEUDONYM_DOMAIN = b"tirocrypt-pseudonym:v1"
_BLIND_INDEX_DOMAIN = b"tirocrypt-blind-index:v1"


def redact(_value: str) -> str:
    return "***"


def mask_last(value: str, visible: int) -> str:
    count = max(0, int(visible))
    if len(value) <= count:
        return "*" * len(value)
    return "*" * (len(value) - count) + value[len(value) - count:] if count else "*" * len(value)


def pseudonymize(key: bytes, context: str, value: str) -> str:
    """Scoped deterministic HMAC-SHA256 pseudonym with a dedicated key."""
    import hashlib
    import hmac

    if len(key) < 32:
        raise ValueError("pseudonym key must be at least 32 bytes")
    if not context.strip():
        raise ValueError("pseudonym context must not be empty")
    msg = _PSEUDONYM_DOMAIN + b"\x00" + context.encode() + b"\x00" + value.encode()
    mac = hmac.new(key, msg, hashlib.sha256).digest()
    return PSEUDONYM_PREFIX + _b64url(mac)


def blind_index(key: bytes, context: str, value: str) -> str:
    """Scoped HMAC-SHA256 blind index for exact-match lookup over
    encrypted values. Determinism leaks equality and frequency, and
    low-entropy values can be dictionary-attacked by key holders or
    oracle callers. Use a dedicated index key separate from encryption
    and pseudonym keys, and scope context by tenant, field, and
    purpose: indexes compare only within the same key and context.
    Not encryption or anonymization; exact match only."""
    import hashlib
    import hmac

    if len(key) < 32:
        raise ValueError("blind index key must be at least 32 bytes")
    if not context.strip():
        raise ValueError("blind index context must not be empty")
    msg = _BLIND_INDEX_DOMAIN + b"\x00" + context.encode() + b"\x00" + value.encode()
    return BLIND_INDEX_PREFIX + _b64url(hmac.new(key, msg, hashlib.sha256).digest())


def reidentify_text(text: str, mapping: Iterable[tuple[str, str]]) -> str:
    """Restore caller-supplied pseudonyms in model output to their
    originals. This is pure text substitution: it does not decrypt or
    derive anything, since pseudonyms are one-way HMAC outputs. The
    caller holds the mapping only where re-identification is
    authorized; pseudonyms absent from the mapping are left unchanged,
    so unknown pseudonyms stay pseudonymous."""
    pairs = [(pseudonym, original) for pseudonym, original in mapping if pseudonym]
    pairs.sort(key=lambda pair: len(pair[0]), reverse=True)
    result = text
    for pseudonym, original in pairs:
        result = result.replace(pseudonym, original)
    return result


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _local_aad(namespace: str, key: str, aad: bytes) -> bytes:
    return _DOMAIN + b"\x00" + namespace.encode() + b"\x00" + key.encode() + b"\x00" + aad


def seal_local(dek: bytes, namespace: str, key: str, plaintext: bytes, aad: bytes,
               wrapped: str, key_version: int) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, plaintext, _local_aad(namespace, key, aad))
    sealed = nonce + ct
    return f"{LOCAL_ENVELOPE_PREFIX}{key_version}:{_b64url(wrapped.encode())}:{_b64url(sealed)}"


def envelope_to_token(envelope: str) -> str:
    if not envelope.startswith(LOCAL_ENVELOPE_PREFIX):
        raise ValueError("not a tcsdk:v1 envelope")
    return TOKEN_PREFIX + envelope[len(LOCAL_ENVELOPE_PREFIX):]


def envelope_to_expiring_token(envelope: str) -> str:
    if not envelope.startswith(LOCAL_ENVELOPE_PREFIX):
        raise ValueError("not a tcsdk:v1 envelope")
    return EXPIRING_TOKEN_PREFIX + envelope[len(LOCAL_ENVELOPE_PREFIX):]


def token_to_envelope(token: str) -> str:
    if token.startswith(TOKEN_PREFIX):
        return LOCAL_ENVELOPE_PREFIX + token[len(TOKEN_PREFIX):]
    if token.startswith(EXPIRING_TOKEN_PREFIX):
        return LOCAL_ENVELOPE_PREFIX + token[len(EXPIRING_TOKEN_PREFIX):]
    raise ValueError("not a tctok:v1 token")


@dataclass(frozen=True)
class TokenInfo:
    key_version: int
    expiring: bool


@dataclass(frozen=True)
class TokenInspection:
    key_version: int
    expiring: bool
    expires_at_unix: int | None
    expired: bool


def parse_token(token: str) -> TokenInfo:
    """Parse and validate a tctok:v1: or tctokexp:v1: token. The
    expiry instant is inside the authenticated payload, so this only
    reports whether the token carries one."""
    if token.startswith(EXPIRING_TOKEN_PREFIX):
        rest, expiring = token[len(EXPIRING_TOKEN_PREFIX):], True
    elif token.startswith(TOKEN_PREFIX):
        rest, expiring = token[len(TOKEN_PREFIX):], False
    else:
        raise ValueError("not a tctok:v1 token")
    parts = rest.split(":")
    if len(parts) != 3:
        raise ValueError("malformed tctok:v1 token")
    if not parts[0].isdigit():
        raise ValueError("bad key_version in token")
    key_version = int(parts[0])
    for segment in parts[1:]:
        if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+", segment) \
                or not _unb64url(segment):
            raise ValueError("malformed segment in token")
    return TokenInfo(key_version, expiring)


def expiry_payload(expires_at_unix: int, value: str) -> str:
    return f"exp:{int(expires_at_unix)}\n{value}"


def check_expiry_payload(payload: str, now_unix: int) -> str:
    header, sep, value = payload.partition("\n")
    digits = header[4:] if header.startswith("exp:") else ""
    if not sep or not digits.isdigit():
        raise ValueError("malformed expiring token")
    if now_unix > int(digits):
        raise ValueError("token has expired")
    return value


def open_local(dek: bytes, namespace: str, key: str, sealed: bytes, aad: bytes) -> bytes:
    if len(sealed) < 12 + 16:
        raise ValueError("sealed payload too short")
    return AESGCM(dek).decrypt(sealed[:12], sealed[12:], _local_aad(namespace, key, aad))


_SYNTHETIC_FIRST = ["Ada", "Alan", "Grace", "Edsger", "Radia", "Donald", "Barbara", "Linus"]
_SYNTHETIC_LAST = ["Lovelace", "Turing", "Hopper", "Dijkstra", "Perlman", "Knuth", "Liskov", "Torvalds"]
_MASK64 = (1 << 64) - 1


_PRODUCTION_ENV_TOKENS = {"live", "prd", "prod", "production"}


class SyntheticData:
    """Deterministic synthetic fixture generator for non-production tests."""

    def __init__(self, seed: int):
        self._state = (seed ^ 0x9E3779B97F4A7C15) & _MASK64

    @classmethod
    def for_environment(cls, seed: int, environment: str) -> "SyntheticData":
        """Create a generator only for a declared non-production
        environment. The name is lowercased and split on
        non-alphanumeric characters; any prod/production/live/prd token
        is rejected, so ``prod-eu-1`` fails while ``nonprod`` passes."""
        if not environment.strip():
            raise ValueError("environment must be declared for synthetic data")
        tokens = re.split(r"[^a-z0-9]+", environment.lower())
        if any(token in _PRODUCTION_ENV_TOKENS for token in tokens):
            raise ValueError("synthetic data is not allowed in production environments")
        return cls(seed)

    def _next(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & _MASK64
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
        return (z ^ (z >> 31)) & _MASK64

    def email(self) -> str:
        return f"user{self._next() % 1_000_000}@example.invalid"

    def person_name(self) -> str:
        return f"{_SYNTHETIC_FIRST[self._next() % 8]} {_SYNTHETIC_LAST[self._next() % 8]}"

    def test_card(self) -> str:
        digits = [int(ch) for ch in "411111"] + [self._next() % 10 for _ in range(9)]
        total = 0
        for i, d in enumerate(reversed(digits)):
            v = d * 2 if i % 2 == 0 else d
            total += v - 9 if v > 9 else v
        digits.append((10 - total % 10) % 10)
        return "".join(str(d) for d in digits)

    def token(self) -> str:
        return f"{self._next():016x}{self._next():016x}"

    def record(self) -> dict:
        return {"name": self.person_name(), "email": self.email(),
                "card": self.test_card(), "token": self.token()}


def _schema_non_neg_int(schema: dict, key: str, path: str):
    if key not in schema:
        return None
    raw = schema[key]
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise ValueError(f"schema {key} at {path} must be a non-negative integer")
    return raw


def _schema_number(schema: dict, key: str, path: str):
    if key not in schema:
        return None
    raw = schema[key]
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"schema {key} at {path} must be a number")
    return raw


def _json_equal(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def _resolve_json_pointer(ref: str, root_schema, path: str):
    if ref == "#":
        return root_schema
    # ref starts with "#/" (form already validated by caller).
    current = root_schema
    for raw_token in ref.split("/")[1:]:
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            if token not in current:
                raise ValueError(f"schema $ref {ref!r} at {path} cannot be resolved")
            current = current[token]
        elif isinstance(current, list):
            if not token.isdigit():
                raise ValueError(f"schema $ref {ref!r} at {path} cannot be resolved")
            try:
                index = int(token, 10)
            except ValueError:
                raise ValueError(f"schema $ref {ref!r} at {path} cannot be resolved") from None
            if index < 0 or index >= len(current):
                raise ValueError(f"schema $ref {ref!r} at {path} cannot be resolved")
            current = current[index]
        else:
            raise ValueError(f"schema $ref {ref!r} at {path} cannot be resolved")
    return current


def _validate_json_schema(value, schema, path: str, root_schema, expanding_refs) -> None:
    if not isinstance(schema, dict):
        raise ValueError(f"schema at {path} must be an object")
    # Form checks for combinator / ref keywords fail closed regardless
    # of the value type.
    for _key in ("allOf", "anyOf", "oneOf"):
        if _key in schema:
            _branches = schema[_key]
            if not isinstance(_branches, list) or not _branches \
                    or not all(isinstance(_b, dict) for _b in _branches):
                raise ValueError(
                    f"schema {_key} at {path} must be a non-empty array of objects")
    if "not" in schema and not isinstance(schema["not"], dict):
        raise ValueError(f"schema not at {path} must be an object")
    if "$ref" in schema:
        _ref = schema["$ref"]
        if not isinstance(_ref, str) or not (_ref == "#" or _ref.startswith("#/")):
            raise ValueError(f"schema $ref at {path} must be a local reference")
    # $ref: resolved schema must validate; siblings are evaluated below.
    if "$ref" in schema:
        _ref = schema["$ref"]
        if _ref in expanding_refs:
            raise ValueError(f"schema $ref cycle at {path} for {_ref!r}")
        _resolved = _resolve_json_pointer(_ref, root_schema, path)
        if not isinstance(_resolved, dict):
            raise ValueError(f"schema $ref {_ref!r} at {path} must resolve to an object")
        _validate_json_schema(value, _resolved, path, root_schema,
                              expanding_refs | {_ref})
    # Combinators (same value, so expanding_refs is passed along).
    if "allOf" in schema:
        for _branch in schema["allOf"]:
            _validate_json_schema(value, _branch, path, root_schema, expanding_refs)
    if "anyOf" in schema:
        _any_passed = False
        for _branch in schema["anyOf"]:
            try:
                _validate_json_schema(value, _branch, path, root_schema, expanding_refs)
                _any_passed = True
                break
            except ValueError:
                continue
        if not _any_passed:
            raise ValueError(f"value at {path} does not match any schema in anyOf")
    if "oneOf" in schema:
        _one_passes = 0
        for _branch in schema["oneOf"]:
            try:
                _validate_json_schema(value, _branch, path, root_schema, expanding_refs)
                _one_passes += 1
            except ValueError:
                continue
        if _one_passes != 1:
            raise ValueError(
                f"value at {path} must match exactly one schema in oneOf, matched {_one_passes}")
    if "not" in schema:
        try:
            _validate_json_schema(value, schema["not"], path, root_schema, expanding_refs)
        except ValueError:
            pass
        else:
            raise ValueError(f"value at {path} must not match schema in not")
    if "type" in schema:
        kind = schema["type"]
        if not isinstance(kind, str):
            raise ValueError(f"schema type at {path} must be a string")
        matches = {
            "object": isinstance(value, dict),
            "string": isinstance(value, str),
            "number": isinstance(value, (int, float)) and not isinstance(value, bool),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "boolean": isinstance(value, bool),
            "array": isinstance(value, list),
            "null": value is None,
        }
        if kind not in matches:
            raise ValueError(f"unsupported JSON Schema type {kind!r} at {path}")
        if not matches[kind]:
            raise ValueError(f"value at {path} does not match schema type {kind!r}")
    # Keyword forms fail closed even when not applicable to this type.
    for _key in ("minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"):
        _schema_non_neg_int(schema, _key, path)
    for _key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        _schema_number(schema, _key, path)
    # `pattern` form is validated fail-closed (string, compilable)
    # even when the value is not a string.
    _pattern = None
    if "pattern" in schema:
        if not isinstance(schema["pattern"], str):
            raise ValueError(f"schema pattern at {path} must be a string")
        try:
            _pattern = re.compile(schema["pattern"])
        except re.error as _err:
            raise ValueError(f"schema pattern at {path} is invalid: {_err}") from _err
    if "items" in schema and not isinstance(schema["items"], dict):
        raise ValueError(f"schema items at {path} must be an object")
    if "additionalProperties" in schema and not isinstance(schema["additionalProperties"], (bool, dict)):
        raise ValueError(f"schema additionalProperties at {path} must be a boolean or object")
    if "enum" in schema:
        allowed = schema["enum"]
        if not isinstance(allowed, list) or not allowed:
            raise ValueError(f"schema enum at {path} must be a non-empty array")
        if not any(_json_equal(candidate, value) for candidate in allowed):
            raise ValueError(f"value at {path} is not one of the schema enum values")
    if "const" in schema and not _json_equal(schema["const"], value):
        raise ValueError(f"value at {path} does not match schema const")
    if isinstance(value, str):
        length = len(value)
        minimum_len = _schema_non_neg_int(schema, "minLength", path)
        if minimum_len is not None and length < minimum_len:
            raise ValueError(f"value at {path} is shorter than schema minLength {minimum_len}")
        maximum_len = _schema_non_neg_int(schema, "maxLength", path)
        if maximum_len is not None and length > maximum_len:
            raise ValueError(f"value at {path} is longer than schema maxLength {maximum_len}")
        # JSON Schema `pattern` is an unanchored search.
        if _pattern is not None and _pattern.search(value) is None:
            raise ValueError(f"value at {path} does not match schema pattern")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = _schema_number(schema, "minimum", path)
        if minimum is not None and value < minimum:
            raise ValueError(f"value at {path} is below schema minimum {minimum}")
        maximum = _schema_number(schema, "maximum", path)
        if maximum is not None and value > maximum:
            raise ValueError(f"value at {path} is above schema maximum {maximum}")
        exclusive_minimum = _schema_number(schema, "exclusiveMinimum", path)
        if exclusive_minimum is not None and value <= exclusive_minimum:
            raise ValueError(f"value at {path} is not above schema exclusiveMinimum {exclusive_minimum}")
        exclusive_maximum = _schema_number(schema, "exclusiveMaximum", path)
        if exclusive_maximum is not None and value >= exclusive_maximum:
            raise ValueError(f"value at {path} is not below schema exclusiveMaximum {exclusive_maximum}")
    if isinstance(value, list):
        min_items = _schema_non_neg_int(schema, "minItems", path)
        if min_items is not None and len(value) < min_items:
            raise ValueError(f"value at {path} has fewer than schema minItems {min_items}")
        max_items = _schema_non_neg_int(schema, "maxItems", path)
        if max_items is not None and len(value) > max_items:
            raise ValueError(f"value at {path} has more than schema maxItems {max_items}")
        if "items" in schema:
            for index, item in enumerate(value):
                _validate_json_schema(item, schema["items"], f"{path}[{index}]",
                                      root_schema, frozenset())
    if isinstance(value, dict):
        min_properties = _schema_non_neg_int(schema, "minProperties", path)
        if min_properties is not None and len(value) < min_properties:
            raise ValueError(f"value at {path} has fewer than schema minProperties {min_properties}")
        max_properties = _schema_non_neg_int(schema, "maxProperties", path)
        if max_properties is not None and len(value) > max_properties:
            raise ValueError(f"value at {path} has more than schema maxProperties {max_properties}")
        required = schema.get("required")
        if required is not None:
            if not isinstance(required, list):
                raise ValueError(f"schema required at {path} must be an array")
            for name in required:
                if not isinstance(name, str):
                    raise ValueError(f"schema required entry at {path} must be a string")
                if name not in value:
                    raise ValueError(f"value at {path} is missing required property {name!r}")
        properties = schema.get("properties")
        declared = properties if isinstance(properties, dict) else None
        if properties is not None:
            if not isinstance(properties, dict):
                raise ValueError(f"schema properties at {path} must be an object")
            for name, sub_schema in properties.items():
                if name in value:
                    _validate_json_schema(value[name], sub_schema, f"{path}.{name}",
                                          root_schema, frozenset())
        additional = schema.get("additionalProperties")
        if additional is False:
            for name in value:
                if declared is None or name not in declared:
                    raise ValueError(
                        f"value at {path} has additional property {name!r} not allowed by schema")
        elif isinstance(additional, dict):
            for name, sub_value in value.items():
                if declared is None or name not in declared:
                    _validate_json_schema(sub_value, additional, f"{path}.{name}",
                                          root_schema, frozenset())


def validate_json_schema(value, schema, path: str = "$") -> None:
    """Validate the supported JSON Schema subset: type, required,
    properties, additionalProperties, min/maxProperties, enum, const,
    min/maxLength, pattern (unanchored; Python re accepts
    backreferences and look-around that the Rust/Go RE2 engines
    reject, and \\d/\\w/\\s, $ anchor, and . newline handling diverge
    across engines — portable schemas should use explicit ASCII
    classes such as [0-9] and [a-z]), minimum, maximum, numeric
    exclusiveMinimum/
    exclusiveMaximum, min/maxItems, items, allOf, anyOf, oneOf, not,
    and $ref (local refs only). Unsupported types and malformed
    keyword values fail closed."""
    _validate_json_schema(value, schema, path, schema, frozenset())


class PiiKind:
    EMAIL = "email"
    CREDIT_CARD = "credit_card"
    SSN = "ssn"
    PHONE = "phone"


_ALL_PII_KINDS = (PiiKind.EMAIL, PiiKind.CREDIT_CARD, PiiKind.SSN, PiiKind.PHONE)


@dataclass(frozen=True)
class PiiFinding:
    kind: str
    start: int
    end: int
    confidence: float


@dataclass(frozen=True)
class PiiFieldFinding:
    path: str
    kind: str
    start: int
    end: int
    confidence: float


@dataclass(frozen=True)
class SchemaClassification:
    path: str
    kind: PiiKind
    confidence: float
    basis: str


def classify_field_name(name: str) -> PiiKind | None:
    spaced = []
    for i, ch in enumerate(name):
        if i > 0 and ch.isupper() and (name[i - 1].islower() or name[i - 1].isdigit()):
            spaced.append(" ")
        spaced.append(ch)
    normalized = "".join(spaced)
    normalized = "".join(ch if ch.isalnum() else " " for ch in normalized)
    tokens = normalized.lower().split()
    compact = "".join(tokens)
    if "ssn" in compact or "socialsecurity" in compact:
        return PiiKind.SSN
    if "email" in compact or "mail" in tokens:
        return PiiKind.EMAIL
    if "creditcard" in compact or "cardnumber" in compact or any(
            token in ("card", "pan", "cc") for token in tokens):
        return PiiKind.CREDIT_CARD
    if "phone" in compact or any(
            token in ("phone", "mobile", "telephone", "tel", "msisdn") for token in tokens):
        return PiiKind.PHONE
    return None


def classify_schema(schema) -> list[SchemaClassification]:
    """DISC-001 schema-based classification (advisory, dry-run).

    Classifies fields from schema structure only and never inspects
    data. Name-only confidence (0.7) is lower than content recognizers,
    because a field name is weaker evidence than its value; a schema
    ``format: email`` signal scores 0.9, and format plus agreeing name
    scores 0.95. Unsupported shapes are skipped, not errors.
    """
    if not isinstance(schema, dict):
        return []
    out: list[SchemaClassification] = []

    def walk(node, path: str) -> None:
        if not isinstance(node, dict):
            return
        properties = node.get("properties")
        if isinstance(properties, dict):
            for name, subschema in properties.items():
                field_path = name if not path else f"{path}.{name}"
                format_kind = PiiKind.EMAIL if isinstance(subschema, dict) \
                    and subschema.get("format") == "email" else None
                name_kind = classify_field_name(name)
                if format_kind is not None and name_kind is not None:
                    if format_kind == name_kind:
                        out.append(SchemaClassification(
                            field_path, format_kind, 0.95, "format+name"))
                    else:
                        out.append(SchemaClassification(
                            field_path, format_kind, 0.9, "format"))
                elif format_kind is not None:
                    out.append(SchemaClassification(
                        field_path, format_kind, 0.9, "format"))
                elif name_kind is not None:
                    out.append(SchemaClassification(
                        field_path, name_kind, 0.7, "name"))
                walk(subschema, field_path)
        items = node.get("items")
        if isinstance(items, dict):
            walk(items, f"{path}[]" if path else "[]")

    walk(schema, "")
    return sorted(out, key=lambda c: c.path)


def inventory_database_schema(document) -> list[SchemaClassification]:
    """DISC-002 database field inventory (advisory, metadata only).

    Classifies column names from caller-supplied database schema
    metadata such as ``{"tables": [{"name": "users", "columns":
    [{"name": "email_address", "type": "varchar"}]}]}`` and never
    inspects any data. Name-only confidence is advisory 0.7, because a
    column name is weaker evidence than its value; verify with content
    scanning before acting on a classification. Malformed shapes are
    skipped, never raised.
    """
    if not isinstance(document, dict):
        return []
    tables = document.get("tables")
    if not isinstance(tables, list):
        return []
    out: list[SchemaClassification] = []
    for table in tables:
        if not isinstance(table, dict):
            continue
        table_name = table.get("name")
        if not isinstance(table_name, str):
            continue
        columns = table.get("columns")
        if not isinstance(columns, list):
            continue
        for column in columns:
            if not isinstance(column, dict):
                continue
            column_name = column.get("name")
            if not isinstance(column_name, str):
                continue
            kind = classify_field_name(column_name)
            if kind is not None:
                out.append(SchemaClassification(
                    f"{table_name}.{column_name}", kind, 0.7, "name"))
    return sorted(out, key=lambda c: c.path)


def _luhn_valid(digits: list[int]) -> bool:
    if not digits:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        v = d * 2 if i % 2 == 1 else d
        total += v - 9 if v > 9 else v
    return total % 10 == 0


def _scan_chars(text: str) -> list[tuple[str, int]]:
    chars = []
    byte = 0
    for ch in text:
        chars.append((ch, byte))
        byte += len(ch.encode())
    return chars


def _is_digit(c: str) -> bool:
    return "0" <= c <= "9"


def _is_alpha(c: str) -> bool:
    return "a" <= c <= "z" or "A" <= c <= "Z"


def _is_alnum(c: str) -> bool:
    return _is_digit(c) or _is_alpha(c)


def _scan_emails(chars: list[tuple[str, int]]) -> list[PiiFinding]:
    out = []
    for at, (ch, _) in enumerate(chars):
        if ch != "@":
            continue
        start = at
        while start > 0 and (_is_alnum(chars[start - 1][0]) or chars[start - 1][0] in ".%_+-"):
            start -= 1
        end = at + 1
        while end < len(chars) and (_is_alnum(chars[end][0]) or chars[end][0] in ".-"):
            end += 1
        while end > at + 1 and chars[end - 1][0] == ".":
            end -= 1
        local = "".join(c for c, _ in chars[start:at])
        domain = "".join(c for c, _ in chars[at + 1:end])
        labels = domain.split(".")
        valid = (
            bool(local) and not local.startswith(".") and not local.endswith(".")
            and ".." not in local and len(labels) >= 2
            and all(label and not label.startswith("-") and not label.endswith("-")
                    and all(_is_alnum(c) or c == "-" for c in label) for label in labels)
            and len(labels[-1]) >= 2 and all(_is_alpha(c) for c in labels[-1])
        )
        if valid:
            end_byte = chars[end][1] if end < len(chars) else chars[-1][1] + len(chars[-1][0].encode())
            out.append(PiiFinding(PiiKind.EMAIL, chars[start][1], end_byte, 0.95))
    return out


def _classify_digit_run(run: str, digits: list[int]):
    if len(run) == 11 and run[3] == "-" and run[6] == "-" and len(digits) == 9:
        area = digits[0] * 100 + digits[1] * 10 + digits[2]
        group = "".join(str(d) for d in digits[3:5])
        serial = "".join(str(d) for d in digits[5:9])
        if area != 0 and area != 666 and area < 900 and group != "00" and serial != "0000":
            return PiiKind.SSN, 0.85
        return None
    if 13 <= len(digits) <= 19 and all(_is_digit(c) or c in " -" for c in run) \
            and _luhn_valid(digits):
        return PiiKind.CREDIT_CARD, 0.95
    formatted = any(c in " -()." for c in run)
    if formatted and (len(digits) == 10 or (len(digits) == 11 and digits[0] == 1)):
        return PiiKind.PHONE, 0.6
    return None


def _scan_digit_runs(chars: list[tuple[str, int]]) -> list[PiiFinding]:
    out = []
    i = 0
    while i < len(chars):
        if not _is_digit(chars[i][0]) and chars[i][0] != "(":
            i += 1
            continue
        j = i
        last_digit = -1
        while j < len(chars) and (_is_digit(chars[j][0]) or chars[j][0] in " -()."):
            if _is_digit(chars[j][0]):
                last_digit = j
            j += 1
        if last_digit >= 0:
            first = i
            while first <= last_digit and not _is_digit(chars[first][0]):
                first += 1
            if first <= last_digit:
                run = "".join(c for c, _ in chars[first:last_digit + 1])
                digits = [int(c) for c in run if _is_digit(c)]
                if len(digits) >= 7:
                    hit = _classify_digit_run(run, digits)
                    if hit is not None:
                        kind, confidence = hit
                        out.append(PiiFinding(kind, chars[first][1], chars[last_digit][1] + 1,
                                              confidence))
        i = max(j, i + 1)
    return out


def scan_text_kinds(text: str, kinds) -> list[PiiFinding]:
    """Scan free text with a configured subset of recognizers.
    Dry-run only: findings never include matched values and nothing
    is transformed. An empty ``kinds`` returns no findings."""
    selected = tuple(kinds)
    chars = _scan_chars(text)
    out = []
    if PiiKind.EMAIL in selected:
        out.extend(_scan_emails(chars))
    if any(k in selected for k in (PiiKind.CREDIT_CARD, PiiKind.SSN, PiiKind.PHONE)):
        out.extend(f for f in _scan_digit_runs(chars) if f.kind in selected)
    return sorted(out, key=lambda f: (f.start, f.end))


def scan_text(text: str, kinds=None) -> list[PiiFinding]:
    """Scan free text. Dry-run only: findings never include matched
    values and nothing is transformed. Defaults to every recognizer."""
    return scan_text_kinds(text, _ALL_PII_KINDS if kinds is None else kinds)


def scan_json_kinds(value, kinds) -> list[PiiFieldFinding]:
    """Inventory PII-bearing string fields in a JSON document with a
    configured recognizer subset. The document is never modified.
    An empty ``kinds`` returns no findings."""
    selected = tuple(kinds)
    out = []

    def walk(node, path):
        if isinstance(node, dict):
            for key, sub in node.items():
                walk(sub, f"{path}.{key}" if path else key)
        elif isinstance(node, list):
            for index, sub in enumerate(node):
                walk(sub, f"{path}[{index}]")
        elif isinstance(node, str):
            for f in scan_text_kinds(node, selected):
                out.append(PiiFieldFinding(path, f.kind, f.start, f.end, f.confidence))

    walk(value, "")
    return out


def scan_json(value, kinds=None) -> list[PiiFieldFinding]:
    """Inventory PII-bearing string fields in a JSON document. The
    document is never modified. Defaults to every recognizer."""
    return scan_json_kinds(value, _ALL_PII_KINDS if kinds is None else kinds)


class ReviewDecision(Enum):
    CONFIRM = "confirm"
    REJECT = "reject"
    PENDING = "pending"


@dataclass(frozen=True)
class ScanReview:
    confirmed: list
    rejected: int
    pending: int


def review_scan_findings(findings, decisions) -> ScanReview:
    """DISC-003 human review; only confirmed findings flow to
    remediation. This records/applies the caller's decisions, makes
    none, and transforms nothing: confirmed findings are returned
    unchanged and in their original order."""
    findings = list(findings)
    decisions = list(decisions)
    if len(findings) != len(decisions):
        raise ValueError("findings and decisions must have the same length")
    confirmed = []
    rejected = 0
    pending = 0
    for finding, decision in zip(findings, decisions):
        if not isinstance(decision, ReviewDecision):
            raise ValueError(f"invalid review decision {decision!r}")
        if decision is ReviewDecision.CONFIRM:
            confirmed.append(finding)
        elif decision is ReviewDecision.REJECT:
            rejected += 1
        else:
            pending += 1
    return ScanReview(confirmed, rejected, pending)


@dataclass(frozen=True)
class ScanCase:
    """One labeled evaluation case; text must be synthetic or
    authorized fixture data, never real customer data."""

    text: str
    expected: tuple = ()


@dataclass(frozen=True)
class ScanEvaluation:
    cases: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float


def evaluate_scan(cases) -> ScanEvaluation:
    """Measure scan_text against labeled cases. Counts are per-kind
    multisets; precision and recall are vacuously 1.0 when their
    denominator is 0. This measures the shipped recognizers on the
    caller's fixtures, not general detection quality."""
    tp = fp = fn = 0
    cases = list(cases)
    for case in cases:
        detected = scan_text(case.text)
        for kind in _ALL_PII_KINDS:
            detected_count = sum(1 for f in detected if f.kind == kind)
            expected_count = sum(1 for k in case.expected if k == kind)
            tp += min(detected_count, expected_count)
            fp += max(0, detected_count - expected_count)
            fn += max(0, expected_count - detected_count)
    return ScanEvaluation(
        cases=len(cases), true_positives=tp, false_positives=fp,
        false_negatives=fn,
        precision=tp / (tp + fp) if tp + fp else 1.0,
        recall=tp / (tp + fn) if tp + fn else 1.0,
    )


@dataclass(frozen=True)
class ProtectionEvaluation:
    cases: int
    expected: int
    missed: int
    left_exposed: int
    recall: float


@dataclass(frozen=True)
class ProtectionEvent:
    kind: str
    action: str
    count: int


def evaluate_protection(cases, policy=None, pseudonym_key=None,
                        context="") -> ProtectionEvaluation:
    """AI-007 missed-entity evaluation on caller-labeled synthetic
    fixtures. Runs ``protect_text`` over each case: ``missed`` counts
    expected entities the recognizers did not find (per kind, like
    ``evaluate_scan``) and ``left_exposed`` counts findings the policy
    deliberately left unchanged (``PromptAction.LEAVE``). ``recall``
    is vacuously 1.0 when nothing was expected. This measures the
    shipped recognizers and the given policy only; it is not a
    general privacy claim. A shipped adversarial corpus (malicious
    prompts and documents, compromised-agent output, and
    model-generated text) is asserted through this helper by every
    SDK's conformance suite; see ``docs/protection-benchmark.md``.
    Propagates ``protect_text`` errors (for example, a pseudonymize
    action without a pseudonym key)."""
    policy = policy or PromptPolicy()
    cases = list(cases)
    expected = missed = left_exposed = 0
    for case in cases:
        protected = protect_text(case.text, policy, pseudonym_key, context)
        expected += len(case.expected)
        for kind in _ALL_PII_KINDS:
            detected_count = sum(1 for f in protected.findings if f.kind == kind)
            expected_count = sum(1 for k in case.expected if k == kind)
            missed += max(0, expected_count - detected_count)
        left_exposed += sum(
            1 for f in protected.findings
            if policy.action_for(f.kind) == PromptAction.LEAVE)
    return ProtectionEvaluation(
        cases=len(cases), expected=expected, missed=missed,
        left_exposed=left_exposed,
        recall=1.0 if expected == 0 else (expected - missed) / expected,
    )


def protection_events(kinds, policy=None) -> list[ProtectionEvent]:
    """AI-007 redacted event summary: one entry per kind present in
    ``kinds``, in canonical kind order, with the policy's action for
    that kind and the count. Counts only — an event never carries a
    value, span, path, or text, so summaries are safe to log and
    export where the protected content itself is not. Callers pass
    the kinds of their ``protect_text`` or ``protect_json_dataset``
    findings; nothing about the findings beyond kind is read, so no
    value can leak into the summary. This tracks what the policy
    did; it does not evaluate detection quality (see
    ``evaluate_protection``)."""
    policy = policy or PromptPolicy()
    kinds = list(kinds)
    events: list[ProtectionEvent] = []
    for kind in _ALL_PII_KINDS:
        count = sum(1 for k in kinds if k == kind)
        if count:
            events.append(ProtectionEvent(kind, policy.action_for(kind), count))
    return events


_PROTECTED_PREFIXES = (
    "tc:v1:", LOCAL_ENVELOPE_PREFIX, TOKEN_PREFIX, EXPIRING_TOKEN_PREFIX,
    PSEUDONYM_PREFIX, BLIND_INDEX_PREFIX,
)


def _is_protected_value(text: str) -> bool:
    return any(text.startswith(prefix) for prefix in _PROTECTED_PREFIXES)


@dataclass
class PostureReport:
    """Data posture over a caller-supplied JSON document: string
    field count, already-protected count, and plaintext PII findings
    (paths and kinds only, never values). Server-side key/policy
    posture is out of scope here."""

    string_fields: int = 0
    protected_fields: int = 0
    unprotected_pii: list = field(default_factory=list)

    @property
    def protected_ratio(self) -> float:
        if self.string_fields == 0:
            return 1.0
        return self.protected_fields / self.string_fields


def posture_json(value) -> PostureReport:
    """Build a PostureReport. Protected-form fields are not scanned,
    so ciphertext is never mistaken for plaintext PII."""
    report = PostureReport()

    def walk(node, path):
        if isinstance(node, dict):
            for key, sub in node.items():
                walk(sub, f"{path}.{key}" if path else key)
        elif isinstance(node, list):
            for index, sub in enumerate(node):
                walk(sub, f"{path}[{index}]")
        elif isinstance(node, str):
            report.string_fields += 1
            if _is_protected_value(node):
                report.protected_fields += 1
            else:
                for f in scan_text(node):
                    report.unprotected_pii.append(
                        PiiFieldFinding(path, f.kind, f.start, f.end, f.confidence))

    walk(value, "")
    return report


@dataclass(frozen=True)
class RemediationAction:
    path: str
    kind: str
    action: str
    reversible: bool


_RECOMMENDED_ACTIONS = {
    PiiKind.CREDIT_CARD: ("tokenize", True),
    PiiKind.SSN: ("encrypt", True),
    PiiKind.EMAIL: ("pseudonymize", False),
    PiiKind.PHONE: ("mask", False),
}


def remediation_plan(value) -> list:
    """Auditable remediation plan from a document's posture.
    Recommended defaults: cards tokenized, SSNs encrypted, emails
    pseudonymized, phones masked. Callers own the final policy
    decision; this is a plan, never an applied change."""
    return [
        RemediationAction(f.path, f.kind, *_RECOMMENDED_ACTIONS[f.kind])
        for f in posture_json(value).unprotected_pii
    ]


@dataclass(frozen=True)
class LineageEntry:
    path: str
    kind: PiiKind
    basis: str
    action: str
    reversible: bool


def data_lineage(document) -> list[LineageEntry]:
    """POST-002 data lineage: a field-policy mapping from document
    metadata. Each entry carries only a path, a kind, its basis, and
    the recommended action and reversibility from
    ``remediation_plan``'s mapping; it never includes field values.
    Content findings (basis ``"content"``) outrank field-name
    classification (basis ``"name"``), so a leaf field with any
    content kind gets no name entry. Protected-form strings are
    omitted entirely. Server-side mapping is out of scope."""
    leaves: list = []

    def walk(node, path):
        if isinstance(node, dict):
            for key, sub in node.items():
                walk(sub, f"{path}.{key}" if path else key)
        elif isinstance(node, list):
            for index, sub in enumerate(node):
                walk(sub, f"{path}[{index}]")
        else:
            leaves.append((path, node))

    walk(document, "")
    protected_paths = {
        path for path, node in leaves
        if isinstance(node, str) and _is_protected_value(node)
    }
    content_kinds: dict = {}
    for finding in scan_json(document):
        if finding.path in protected_paths:
            continue
        content_kinds.setdefault(finding.path, set()).add(finding.kind)
    entries: list[LineageEntry] = []
    for path, kinds in content_kinds.items():
        for kind in kinds:
            action, reversible = _RECOMMENDED_ACTIONS[kind]
            entries.append(LineageEntry(path, kind, "content", action, reversible))
    for path, node in leaves:
        if path in content_kinds or path in protected_paths:
            continue
        leaf_name = re.sub(r"(\[\d+\])+$", "", path.rsplit(".", 1)[-1])
        kind = classify_field_name(leaf_name)
        if kind is not None:
            action, reversible = _RECOMMENDED_ACTIONS[kind]
            entries.append(LineageEntry(path, kind, "name", action, reversible))
    return sorted(entries, key=lambda entry: (entry.path, entry.kind))


class PromptAction:
    LEAVE = "leave"
    REDACT = "redact"
    MASK = "mask"
    PSEUDONYMIZE = "pseudonymize"


@dataclass(frozen=True)
class PromptPolicy:
    email: str = PromptAction.PSEUDONYMIZE
    credit_card: str = PromptAction.REDACT
    ssn: str = PromptAction.REDACT
    phone: str = PromptAction.MASK

    def action_for(self, kind: str) -> str:
        return {
            PiiKind.EMAIL: self.email,
            PiiKind.CREDIT_CARD: self.credit_card,
            PiiKind.SSN: self.ssn,
            PiiKind.PHONE: self.phone,
        }[kind]


@dataclass(frozen=True)
class ProtectedText:
    text: str
    findings: list


def protect_text(text: str, policy: PromptPolicy | None = None,
                 pseudonym_key: bytes | None = None, context: str = "") -> ProtectedText:
    """Inspect prompt text and apply policy transformations.
    Pseudonyms are scoped ``{context}:{kind}``, so a conversation ID
    as context yields conversation-scoped pseudonyms. This reduces
    exposure but cannot guarantee a prompt is free of sensitive data:
    recognizers miss unformatted values and free-form secrets."""
    policy = policy or PromptPolicy()
    findings = scan_text(text)
    raw = text.encode()
    output = text
    applied_from = float("inf")
    for finding in reversed(findings):
        if finding.end > applied_from:
            continue
        span = raw[finding.start:finding.end].decode()
        action = policy.action_for(finding.kind)
        if action == PromptAction.LEAVE:
            continue
        if action == PromptAction.REDACT:
            replacement = redact(span)
        elif action == PromptAction.MASK:
            replacement = mask_last(span, 4)
        elif action == PromptAction.PSEUDONYMIZE:
            if pseudonym_key is None:
                raise ValueError(
                    "pseudonymize prompt action requires a dedicated pseudonym key")
            replacement = pseudonymize(
                pseudonym_key, f"{context}:{finding.kind}", span)
        else:
            raise ValueError(f"unknown prompt action {action!r}")
        # finding spans are byte offsets; splice on the encoded form.
        encoded = output.encode()
        output = (encoded[:finding.start] + replacement.encode()
                  + encoded[finding.end:]).decode()
        applied_from = finding.start
    return ProtectedText(output, findings)


@dataclass(frozen=True)
class ProtectedDataset:
    document: object
    findings: list


def protect_json_dataset(document, policy: PromptPolicy | None = None,
                         pseudonym_key: bytes | None = None,
                         context: str = "") -> ProtectedDataset:
    """AI-006 training-dataset masking/pseudonymization.

    Deep-copies ``document`` and applies ``protect_text`` to every
    string in the copy, so the caller's document is never mutated.
    Pseudonyms are scoped by ``context`` (see ``protect_text``), so
    the same context yields consistent pseudonyms for the same value
    across records, which preserves joinability within a dataset
    without restoring the raw value. Detection cannot guarantee
    complete privacy: recognizers miss unformatted values and
    free-form secrets, so findings are not proof that the output is
    free of sensitive data. This transforms data; it does not approve
    export or any other use of the protected dataset.
    """
    protected = copy.deepcopy(document)
    findings: list = []

    def walk(node, path: str):
        if isinstance(node, dict):
            for key, sub in node.items():
                node[key] = walk(sub, f"{path}.{key}" if path else key)
            return node
        if isinstance(node, list):
            for index, sub in enumerate(node):
                node[index] = walk(sub, f"{path}[{index}]")
            return node
        if isinstance(node, str):
            result = protect_text(node, policy, pseudonym_key, context)
            for f in result.findings:
                findings.append(
                    PiiFieldFinding(path, f.kind, f.start, f.end, f.confidence))
            return result.text
        return node

    return ProtectedDataset(walk(protected, ""), findings)


def protect_tool_calls(document, policy: PromptPolicy | None = None,
                       pseudonym_key: bytes | None = None,
                       context: str = "") -> ProtectedDataset:
    """AI-004 tool-call input/output protection.

    Delegates to ``protect_json_dataset``: tool-call payloads mix
    structured JSON (for example Anthropic-style ``input``) with
    JSON-encoded argument strings (for example OpenAI-style
    ``arguments``) and plain-text results, and every string is
    protected as text. Stringified arguments are therefore protected
    as text rather than parsed and re-serialized: every replacement
    the policy produces (pseudonym tokens, masks, redactions) is
    free of characters that would need JSON escaping, so the string
    stays valid JSON and every byte outside the replaced spans —
    including numeric literals — is preserved exactly. Findings for
    a stringified field are reported at the field's path with spans
    in the raw string. The input is never mutated. This transforms
    data in the client; it does not enforce anything at a gateway,
    and recognizers miss values (unformatted phone numbers,
    free-form secrets), so review findings before use.
    """
    return protect_json_dataset(document, policy, pseudonym_key, context)


class TransformKind:
    ENCRYPT = "encrypt"
    REDACT = "redact"
    MASK_LAST = "mask_last"
    PSEUDONYMIZE = "pseudonymize"
    TOKENIZE = "tokenize"


@dataclass(frozen=True)
class TransformMethod:
    kind: str
    visible: int = 0
    context: str = ""

    @property
    def reversible(self) -> bool:
        return self.kind in (TransformKind.ENCRYPT, TransformKind.TOKENIZE)


@dataclass(frozen=True)
class TransformOutput:
    kind: str
    value: str
    key_version: int | None = None

    @property
    def reversible(self) -> bool:
        return self.kind in (TransformKind.ENCRYPT, TransformKind.TOKENIZE)


@dataclass
class _CachedDek:
    plaintext: bytearray
    wrapped: str
    key_version: int
    expires_at: float


@dataclass
class Client:
    base_url: str
    token: str | None = None
    dek_cache_ttl: float = 300.0
    dek_cache_max_entries: int = 128
    _cache: dict[str, _CachedDek] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")

    def _post(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     **({"Authorization": f"Bearer {self.token}"} if self.token else {})},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"api error {e.code}: {e.read()[:300]!r}") from e

    @staticmethod
    def _ns_key(ns: str, key: str, suffix: str) -> str:
        return f"/v1/namespaces/{ns}/keys/{key}{suffix}"

    @staticmethod
    def _cache_id(ns: str, key: str, aad: bytes) -> str:
        return f"{ns}\x00{key}\x00{_b64(aad)}"

    def encrypt(self, ns: str, key: str, plaintext: bytes, aad: bytes = b"") -> tuple[str, int]:
        r = self._post(self._ns_key(ns, key, "/encrypt"),
                       {"plaintext": _b64(plaintext), "aad": _b64(aad) if aad else None})
        return r["ciphertext"], r["key_version"]

    def decrypt(self, ns: str, key: str, ciphertext: str, aad: bytes = b"",
                key_version: int | None = None) -> bytes:
        r = self._post(self._ns_key(ns, key, "/decrypt"),
                       {"ciphertext": ciphertext, "aad": _b64(aad) if aad else None,
                        "key_version": key_version})
        return base64.b64decode(r["plaintext"])

    def transform(self, ns: str, key: str, plaintext: bytes, aad: bytes = b"",
                  method: TransformMethod | None = None,
                  pseudonym_key: bytes | None = None) -> TransformOutput:
        method = method or TransformMethod(TransformKind.ENCRYPT)
        if method.kind == TransformKind.ENCRYPT:
            value, version = self.encrypt(ns, key, plaintext, aad)
            return TransformOutput(method.kind, value, version)
        text = plaintext.decode("utf-8")
        if method.kind == TransformKind.REDACT:
            return TransformOutput(method.kind, redact(text))
        if method.kind == TransformKind.MASK_LAST:
            return TransformOutput(method.kind, mask_last(text, method.visible))
        if method.kind == TransformKind.PSEUDONYMIZE:
            if pseudonym_key is None:
                raise ValueError("pseudonymize transform requires a dedicated pseudonym key")
            return TransformOutput(method.kind, pseudonymize(pseudonym_key, method.context, text))
        if method.kind == TransformKind.TOKENIZE:
            return TransformOutput(method.kind, self.tokenize(ns, key, text, aad))
        raise ValueError(f"unknown transform kind {method.kind!r}")

    def transform_json(self, document: dict, path: str, ns: str, key: str, aad: bytes = b"",
                       method: TransformMethod | None = None,
                       pseudonym_key: bytes | None = None) -> TransformOutput:
        segments = path.split(".")
        if not 1 <= len(segments) <= 16:
            raise ValueError("JSON selector must contain 1 to 16 segments")
        for segment in segments:
            if (not segment or any(ch in segment for ch in "*[]$")
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in segment)):
                raise ValueError(f"unsafe JSON selector segment {segment!r}")
        current = document
        for segment in segments[:-1]:
            if not isinstance(current, dict) or segment not in current:
                raise ValueError(f"JSON selector segment {segment!r} does not select an object field")
            current = current[segment]
        if not isinstance(current, dict):
            raise ValueError("JSON selector does not select an object field")
        leaf = segments[-1]
        if leaf not in current:
            raise ValueError(f"JSON selector field {leaf!r} not found")
        plaintext = current[leaf]
        if not isinstance(plaintext, str):
            raise ValueError(f"JSON selector field {leaf!r} is not a string")
        output = self.transform(ns, key, plaintext.encode(), aad, method, pseudonym_key)
        current[leaf] = output.value
        return output

    def transform_json_with_schema(self, document: dict, schema: dict, path: str, ns: str,
                                   key: str, aad: bytes = b"",
                                   method: TransformMethod | None = None,
                                   pseudonym_key: bytes | None = None) -> TransformOutput:
        validate_json_schema(document, schema)
        return self.transform_json(document, path, ns, key, aad, method, pseudonym_key)

    def _cache_get(self, cid: str) -> _CachedDek | None:
        e = self._cache.get(cid)
        if e is None:
            return None
        if time.time() > e.expires_at:
            for i in range(len(e.plaintext)):
                e.plaintext[i] = 0
            del self._cache[cid]
            return None
        return e

    def _cache_put(self, cid: str, e: _CachedDek) -> None:
        if len(self._cache) >= self.dek_cache_max_entries and cid not in self._cache:
            oldest = min(self._cache, key=lambda k: self._cache[k].expires_at)
            old = self._cache.pop(oldest)
            for i in range(len(old.plaintext)):
                old.plaintext[i] = 0
        self._cache[cid] = e

    def _data_key(self, ns: str, key: str, aad: bytes) -> _CachedDek:
        cid = self._cache_id(ns, key, aad)
        hit = self._cache_get(cid)
        if hit is not None:
            return hit
        r = self._post(self._ns_key(ns, key, "/datakey"),
                       {"key_bits": 256, "aad": _b64(aad) if aad else None,
                        "return_plaintext": True})
        if not r.get("plaintext_key"):
            raise RuntimeError("vault withheld plaintext data key")
        dek = base64.b64decode(r["plaintext_key"])
        if len(dek) != 32:
            raise RuntimeError("data key is not 32 bytes")
        e = _CachedDek(bytearray(dek), r["wrapped_key"], r["key_version"],
                       time.time() + self.dek_cache_ttl)
        self._cache_put(cid, e)
        return e

    def _unwrap(self, ns: str, key: str, wrapped: str, aad: bytes, key_version: int) -> bytes:
        r = self._post(self._ns_key(ns, key, "/datakey/decrypt"),
                       {"wrapped_key": wrapped, "aad": _b64(aad) if aad else None,
                        "key_version": key_version})
        return base64.b64decode(r["plaintext_key"])

    def tokenize(self, ns: str, key: str, value: str, aad: bytes = b"") -> str:
        """Tokenize into a tctok:v1: token backed by local envelope encryption."""
        return envelope_to_token(self.encrypt_local(ns, key, value.encode(), aad))

    def tokenize_with_expiry(self, ns: str, key: str, value: str, aad: bytes = b"",
                             expires_at_unix: int = 0) -> str:
        """Tokenize with an authenticated expiry (Unix seconds) inside
        the encrypted payload; it cannot be extended by tampering."""
        payload = expiry_payload(expires_at_unix, value)
        return envelope_to_expiring_token(
            self.encrypt_local(ns, key, payload.encode(), aad))

    def detokenize(self, ns: str, key: str, token: str, aad: bytes = b"") -> str:
        """Reverse tokenize/tokenize_with_expiry. Gate it like decrypt;
        tokens are not anonymous."""
        info = parse_token(token)
        plaintext = self.decrypt_local(ns, key, token_to_envelope(token), aad)
        try:
            text = plaintext.decode("utf-8")
        except UnicodeDecodeError as e:
            raise ValueError("detokenized value is not valid UTF-8") from e
        if info.expiring:
            return check_expiry_payload(text, int(time.time()))
        return text

    def inspect_token(self, ns: str, key: str, token: str, aad: bytes = b"") -> TokenInspection:
        """TOK-002 expiry-aware listing/inspection.

        Never returns the token value. Expired tokens are reported
        via ``expired``, not rejected. ``key_version`` and
        ``expiring`` come from ``parse_token`` without decryption;
        non-expiring tokens are not decrypted and report
        ``expires_at_unix=None`` and ``expired=False``. Expiring
        tokens are decrypted like ``detokenize``, but expiry does
        not raise: a malformed ``exp:<unix>`` header raises instead.
        """
        info = parse_token(token)
        if not info.expiring:
            return TokenInspection(info.key_version, False, None, False)
        plaintext = self.decrypt_local(ns, key, token_to_envelope(token), aad)
        try:
            text = plaintext.decode("utf-8")
        except UnicodeDecodeError as e:
            raise ValueError("detokenized value is not valid UTF-8") from e
        header, sep, _value = text.partition("\n")
        digits = header[4:] if header.startswith("exp:") else ""
        if not sep or not digits.isdigit():
            raise ValueError("malformed expiring token")
        expires_at_unix = int(digits)
        return TokenInspection(info.key_version, True, expires_at_unix,
                               time.time() > expires_at_unix)

    def inspect_tokens(self, ns: str, key: str, tokens, aad: bytes = b"") -> list[TokenInspection]:
        """Inspect tokens in order; the first error aborts the batch.

        See ``inspect_token`` (TOK-002): this never returns token
        values, and expired tokens are reported, not rejected.
        """
        return [self.inspect_token(ns, key, token, aad) for token in tokens]

    def encrypt_local(self, ns: str, key: str, plaintext: bytes, aad: bytes = b"") -> str:
        dek = self._data_key(ns, key, aad)
        return seal_local(bytes(dek.plaintext), ns, key, plaintext, aad, dek.wrapped, dek.key_version)

    def decrypt_local(self, ns: str, key: str, envelope: str, aad: bytes = b"") -> bytes:
        if not envelope.startswith(LOCAL_ENVELOPE_PREFIX):
            raise ValueError("not a tcsdk:v1 envelope")
        parts = envelope[len(LOCAL_ENVELOPE_PREFIX):].split(":")
        if len(parts) != 3:
            raise ValueError("malformed tcsdk:v1 envelope")
        key_version = int(parts[0])
        wrapped = _unb64url(parts[1]).decode()
        sealed = _unb64url(parts[2])
        cid = self._cache_id(ns, key, aad)
        hit = self._cache_get(cid)
        if hit is not None and hit.wrapped == wrapped:
            return open_local(bytes(hit.plaintext), ns, key, sealed, aad)
        dek = self._unwrap(ns, key, wrapped, aad, key_version)
        if len(dek) != 32:
            raise RuntimeError("unwrapped key is not 32 bytes")
        self._cache_put(cid, _CachedDek(bytearray(dek), wrapped, key_version,
                                        time.time() + self.dek_cache_ttl))
        return open_local(dek, ns, key, sealed, aad)
