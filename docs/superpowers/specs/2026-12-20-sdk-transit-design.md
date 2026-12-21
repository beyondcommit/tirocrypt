# SDKs and Vault/OpenBao Transit Compatibility — Design

Status: approved direction (2026-12-20 resume). First slice: this spec plus
the Rust reference SDK (`crates/vault-sdk`). Go, TypeScript, and Python SDKs
follow the same contract; the server-side Transit shim is a separate slice.

## Contract shared by every SDK

Transport is the existing REST API only (`docs/openapi.yaml`). SDKs never
call gRPC and never reimplement vault-side cryptography for remote
operations.

| Operation | REST endpoint | SDK method |
| --- | --- | --- |
| Remote encrypt | `POST /v1/namespaces/{ns}/keys/{key}/encrypt` | `encrypt` |
| Remote decrypt | `POST /v1/namespaces/{ns}/keys/{key}/decrypt` | `decrypt` |
| Rewrap | `POST /v1/namespaces/{ns}/keys/{key}/rewrap` | `rewrap` |
| New data key | `POST /v1/namespaces/{ns}/keys/{key}/datakey` | `generate_data_key` |
| Unwrap data key | `POST /v1/namespaces/{ns}/keys/{key}/datakey/decrypt` | `decrypt_data_key` |

Wire rules inherited from REST: `plaintext` and `aad` are standard base64;
remote `ciphertext` and `wrapped_key` keep the `tc:v1:` envelope verbatim
(SDKs treat them as opaque strings); `key_version` is returned on encrypt
and required for FF1 recovery, so SDKs surface it and accept it on decrypt.
Auth is a bearer token held in memory only. Tokens, plaintext, and DEKs are
never logged.

## Local envelope encryption with DEK caching

`encrypt_local` / `decrypt_local` keep bulk data off the network:

1. The SDK asks the vault for a data key (`generate_data_key`,
   `return_plaintext = true`) and caches the plaintext DEK under
   `(namespace, key, aad)` with a TTL (default 5 minutes) and a bounded
   entry count (default 128, oldest evicted). The wrapped DEK is retained
   alongside so envelopes stay recoverable after cache eviction.
2. Local encryption is AES-256-GCM with a random 96-bit nonce. The local
   AAD binds `tirocrypt-sdk:v1 || namespace || key || aad`, so a local
   ciphertext cannot be transplanted across keys or contexts.
3. The envelope is self-describing text:
   `tcsdk:v1:<key_version>:<base64url wrapped-DEK-utf8>:<base64url nonce||ciphertext>`.
   The wrapped DEK is itself `tc:v1:` text, so it is base64url-encoded as
   UTF-8 bytes to keep `:` unambiguous. `decrypt_local` parses it, unwraps
   the DEK via the cache or `decrypt_data_key`, then opens the AEAD.
4. Cached DEKs are zeroized on eviction, expiry, and drop. A cache entry
   never outlives its TTL, and `decrypt_data_key` results enter the same
   cache under the wrapped DEK's identity.

This is envelope encryption, not key derivation: compromise of a cached
DEK exposes only data encrypted under that DEK during its TTL window,
which is the documented trade-off for avoiding a vault round-trip per
record. Callers needing per-record isolation use remote `encrypt`.

## Vault/OpenBao Transit shim (later slice, server-side)

A compatibility router translating Transit calls to native service calls,
mounted only when enabled:

| Transit call | Native mapping |
| --- | --- |
| `POST /v1/transit/encrypt/{name}` | `encrypt` in a configured namespace |
| `POST /v1/transit/decrypt/{name}` | `decrypt` (`vault:v1:` prefix <-> `tc:v1:`) |
| `POST /v1/transit/datakey/plaintext/{name}` | `generate_data_key` |
| `POST /v1/transit/keys/{name}` (create/rotate/read) | key spec create / rotate / get |
| `POST /v1/transit/rewrap/{name}` | `rewrap` |

Non-goals for the shim: Transit's HMAC/sign/verify and database/SSH
engines, and Vault auth methods. The shim reuses native bearer auth;
Vault tokens are not accepted. Divergences (ciphertext prefix,
`key_version` exposure) are documented per-endpoint rather than hidden.

## SDK rollout order

1. Rust (`crates/vault-sdk`) — reference implementation, this slice.
2. TypeScript and Python — thin REST clients plus local AES-GCM envelope
   (WebCrypto / `cryptography`), mirroring the envelope format byte-for-byte.
3. Go — same contract with `crypto/aes` + `cipher.NewGCM`.

Each SDK ships with cache TTL/eviction tests and an envelope round-trip
test against a fixed test DEK, plus a live smoke test against `--dev`.
