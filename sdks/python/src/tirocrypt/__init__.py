"""TiroCrypt Python SDK.

Remote crypto over REST plus local envelope encryption with a TTL-bounded
DEK cache. Byte-compatible with the Rust SDK's ``tcsdk:v1:`` envelopes.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.request
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LOCAL_ENVELOPE_PREFIX = "tcsdk:v1:"
PSEUDONYM_PREFIX = "tcpseudo:v1:"
TOKEN_PREFIX = "tctok:v1:"
_DOMAIN = b"tirocrypt-sdk:v1"
_PSEUDONYM_DOMAIN = b"tirocrypt-pseudonym:v1"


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


def token_to_envelope(token: str) -> str:
    if not token.startswith(TOKEN_PREFIX):
        raise ValueError("not a tctok:v1 token")
    return LOCAL_ENVELOPE_PREFIX + token[len(TOKEN_PREFIX):]


def open_local(dek: bytes, namespace: str, key: str, sealed: bytes, aad: bytes) -> bytes:
    if len(sealed) < 12 + 16:
        raise ValueError("sealed payload too short")
    return AESGCM(dek).decrypt(sealed[:12], sealed[12:], _local_aad(namespace, key, aad))


_SYNTHETIC_FIRST = ["Ada", "Alan", "Grace", "Edsger", "Radia", "Donald", "Barbara", "Linus"]
_SYNTHETIC_LAST = ["Lovelace", "Turing", "Hopper", "Dijkstra", "Perlman", "Knuth", "Liskov", "Torvalds"]
_MASK64 = (1 << 64) - 1


class SyntheticData:
    """Deterministic synthetic fixture generator for non-production tests."""

    def __init__(self, seed: int):
        self._state = (seed ^ 0x9E3779B97F4A7C15) & _MASK64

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


def validate_json_schema(value, schema, path: str = "$") -> None:
    """Validate the supported JSON Schema subset; unsupported types fail closed."""
    if not isinstance(schema, dict):
        raise ValueError(f"schema at {path} must be an object")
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
    if isinstance(value, dict):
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
        if properties is not None:
            if not isinstance(properties, dict):
                raise ValueError(f"schema properties at {path} must be an object")
            for name, sub_schema in properties.items():
                if name in value:
                    validate_json_schema(value[name], sub_schema, f"{path}.{name}")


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

    def detokenize(self, ns: str, key: str, token: str, aad: bytes = b"") -> str:
        """Reverse tokenize. Gate it like decrypt; tokens are not anonymous."""
        plaintext = self.decrypt_local(ns, key, token_to_envelope(token), aad)
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError as e:
            raise ValueError("detokenized value is not valid UTF-8") from e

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
