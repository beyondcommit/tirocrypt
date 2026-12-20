# TiroCrypt Admin Portal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the standalone, non-root Nginx + React 19 Admin Portal container (`portal/`) for TiroCrypt with full v1 REST API coverage, strictly in-memory auth (scoped token + native Web Crypto OIDC PKCE `S256`), in-browser Ed25519 offline JSONL audit verification matching `vault-crypto`/`vault-audit` byte-for-byte, and an env-gated Crypto Playground.

**Architecture:** Isolated static SPA under `portal/` (React 19 + TypeScript + Vite + Tailwind CSS + TanStack Query + `react-router-dom` v7 + `lucide-react`), built in a multi-stage `Dockerfile` (`node:22-alpine` → `nginxinc/nginx-unprivileged:1.27-alpine` on port `8080`). Runtime configuration is rendered at container startup into `/usr/share/nginx/html/config.js` (`window.__PORTAL_CONFIG__ = Object.freeze({...})`) via pure-POSIX `awk` JSON escaping. Nginx serves the SPA with strict CSP and proxies `/api/*` → `${VAULT_UPSTREAM_URL}/` on the same origin. Zero changes to the Rust Cargo workspace (`Cargo.toml`, `Cargo.lock`, `crates/`, `proto/`).

**Tech Stack:** React 19, TypeScript, Vite, Tailwind CSS v4 (or v3), `@tanstack/react-query`, `react-router-dom` v7, `lucide-react`, Vitest, `@testing-library/react`, `@testing-library/jest-dom`, `jsdom`, native Web Crypto (`crypto.subtle`), Nginx unprivileged Alpine 1.27.

**Design Spec:** [docs/superpowers/specs/2026-12-20-admin-portal-design.md](../specs/2026-12-20-admin-portal-design.md)

---

## Global Constraints

1. **Zero Rust engine changes:** `git diff main -- Cargo.toml Cargo.lock crates/ proto/` must stay completely empty throughout the branch.
2. **Lean frontend stack:** No heavy UI kits (MUI/AntD/Radix) and **no third-party JS cryptography libraries** (`@noble/*`, `jose`, `crypto-js`, etc.). Use native `crypto.subtle` for OIDC PKCE `S256` and Ed25519 audit verification.
3. **Strict in-memory auth:** Never store vault tokens, Shamir shares, rekey nonces, data keys, or plaintexts in `localStorage`, `sessionStorage`, IndexedDB, cookies, URL query strings, or `console.log`. The **only** permitted `sessionStorage` entry is the transient OIDC PKCE `{ code_verifier, state, return_namespace }` during the IdP redirect round-trip, deleted immediately on callback exchange.
4. **Easy rebranding & runtime config:** Centralized defaults in `portal/src/config/brand.ts` overridden by `window.__PORTAL_CONFIG__` from `/config.js`, plus CSS theme tokens in `portal/src/index.css`. Do not scatter hardcoded brand names across page components.
5. **Safe defaults:** `PORTAL_ENABLE_PLAYGROUND="false"` in `portal/Dockerfile`; `"true"` in local `docker-compose.yml`. When `enablePlayground === false`, Playground is hidden from navigation AND blocked at the route guard.
6. **Exact backend wire parity:** Verify every REST path, HTTP method, query param, and JSON DTO field name against `crates/vault-api/src/rest.rs`, `crates/vault-core/src/types.rs`, `crates/vault-crypto/src/audit_signer.rs`, and `crates/vault-audit/src/verify.rs`.
7. **Destructive action guardrails:** Explicit confirmation required for `Seal` (typed `"SEAL"`), `ScheduleDeletion` (typed key name), `PurgeOldVersions`, `DeletePolicy`, and `RevokeToken`. Copy-once secrets (`init` shares + bootstrap token, `rekey` new shares, newly minted token) require explicit save acknowledgment before clearing state (and are cleared from component state on dismiss/close).

## Review Focus

- **Canonical audit parity:** `CanonicalAuditEvent` puts `details` **before** `chain_status` and `prev_hash`, omits `details` when `null`/`undefined`, and recursively sorts nested object keys in `details` lexicographically by code unit (matching Rust `BTreeMap`, NOT JS `JSON.stringify` order for integer-like keys such as `"2"` vs `"10"`).
- **Cross-boot audit chain continuity:** Maintain `nodeLastSigned` per `node_id` alongside per-`(node_id, boot_id)` state. `UnsealedPending` must have `signature == null` and does not advance either map. A new `(node_id, boot_id)` whose first `Signed` event has `prev_hash !== GENESIS_HASH` must match `nodeLastSigned.hash` and `seq === nodeLastSigned.seq + 1`.
- **Non-admin login probe:** Accept any non-`401` response (including `403`) from `GET /api/v1/namespaces/{ns}/keys?limit=1` so `PolicyAdmin`, `TokenAdmin`, `AuditRead`, and Playground-only tokens can sign in.
- **Nginx `/config.js` XSS safety:** Pure-POSIX `awk` JSON-string escaper handles `\`, `"`, control characters, newlines, and escapes `</script>` → `<\/script>`.
- **No secret leakage:** `AuthContext.signOut()` clears React state AND calls `queryClient.clear()`; `401` interceptor clears both; secret modals wipe secrets from state on close/unmount.
- **Environment note:** Host has `node v26.15.1`, `npm 11.21.3` (no `pnpm`). Run `npm install` with `BypassSandbox: true`; run `npm test` and `npm run build` sandboxed.

## File Structure

- `portal/` — Standalone frontend & container package
  - `package.json`, `package-lock.json`, `tsconfig.json`, `vite.config.ts`, `index.html`, `.dockerignore`, `Dockerfile`
  - `nginx/default.conf.template`, `nginx/99-portal-config.sh`
  - `src/index.css`, `src/main.tsx`, `src/App.tsx`, `src/test/setup.ts`
  - `src/config/brand.ts`
  - `src/api/types.ts`, `src/api/client.ts`, `src/api/metrics.ts`
  - `src/auth/oidc.ts`, `src/auth/AuthContext.tsx`
  - `src/audit/verifyChain.ts`
  - `src/components/ui/{Button,Card,Badge,Modal,ConfirmModal,SecretReveal,Pagination,Alert,Spinner,EmptyState,index}.tsx`
  - `src/components/Layout.tsx`
  - `src/pages/{LoginPage,ClusterPage,NamespacesPage,KeysPage,PoliciesPage,TokensPage,AuditPage,PlaygroundPage}.tsx`
  - `src/__tests__/fixtures/audit-sample.jsonl` (+ `audit-pubkey.txt`) generated by real `tirocryptd` / `vault-crypto`
  - `src/__tests__/{brand.test.ts,auth.test.tsx,oidc.test.ts,metrics.test.ts,verifyChain.test.ts,LoginPage.test.tsx,ClusterPage.test.tsx,KeysPage.test.tsx,PoliciesPage.test.tsx,TokensPage.test.tsx,AuditPage.test.tsx,PlaygroundPage.test.tsx}`
- `docker-compose.yml` — Add `portal` service on `8080:8080`
- `.github/workflows/ci.yml` — Add `portal` job (`npm ci`, `npm test`, `npm run build`, `docker build`)
- `README.md` — Document Admin Portal usage, env vars, and Nginx proxy caveat

---

## Tasks

### Task 1: Scaffold `portal/`, `brand.ts`, API Client, Metrics Parser, In-Memory Auth + OIDC PKCE, & Native Web Crypto Ed25519 Verifier

**Files:**
- Create: `portal/package.json`, `portal/tsconfig.json`, `portal/vite.config.ts`, `portal/index.html`, `portal/src/index.css`, `portal/src/test/setup.ts`
- Create: `portal/src/config/brand.ts`
- Create: `portal/src/api/types.ts`, `portal/src/api/client.ts`, `portal/src/api/metrics.ts`
- Create: `portal/src/auth/oidc.ts`, `portal/src/auth/AuthContext.tsx`
- Create: `portal/src/audit/verifyChain.ts`
- Create: `portal/src/__tests__/fixtures/audit-sample.jsonl`, `portal/src/__tests__/fixtures/audit-pubkey.txt` (generated from real Rust `tirocryptd` / `vault-crypto` output — include `UnsealedPending` event, legacy signed event without `details`, and signed event with nested `details` containing keys like `"2"` and `"10"` if possible, or verify nested key sorting with a real signed fixture generated via a tiny scratch script/test or `tirocryptd` run)
- Create: `portal/src/__tests__/brand.test.ts`, `portal/src/__tests__/auth.test.tsx`, `portal/src/__tests__/oidc.test.ts`, `portal/src/__tests__/metrics.test.ts`, `portal/src/__tests__/verifyChain.test.ts`

**Steps:**
- [ ] Scaffold Vite + React 19 + TypeScript + Tailwind CSS + TanStack Query + `react-router-dom` v7 + `lucide-react` + Vitest (`@testing-library/react`, `@testing-library/jest-dom`, `jsdom`). Zero UI kits, zero JS crypto libraries.
- [ ] Read exact REST DTOs from `crates/vault-api/src/rest.rs`, `crates/vault-core/src/types.rs`, `crates/vault-crypto/src/audit_signer.rs`, and `crates/vault-audit/src/verify.rs` before authoring `types.ts` and `verifyChain.ts`.
- [ ] Implement `brand.ts` (loads `window.__PORTAL_CONFIG__` with TiroCrypt defaults, including `oidcAudience`, `oidcTokenField`, `oidcConnectOrigins`, `enablePlayground`, `apiBase`, `brandName`, `brandTagline`, `ciphertextPrefix`, `tokenPrefix`).
- [ ] Implement `api/types.ts` mirroring every v1 REST request/response DTO accurately, `api/client.ts` (typed fetch wrapper with `Authorization: Bearer`, `401` session-wipe callback, `503` seal-status refresh callback, `429` `Retry-After` parsing, structured `ApiError`), and `api/metrics.ts` (Prometheus text 0.0.4 parser for `tirocrypt_*` metrics — also parameterized by optional prefix).
- [ ] Implement `auth/oidc.ts` (discovery, 32-byte `code_verifier` + `state`, native `crypto.subtle.digest('SHA-256')` `S256` challenge, optional `audience`, selectable `oidcTokenField`, transient `sessionStorage` key deleted immediately on callback) and `auth/AuthContext.tsx` (strictly in-memory `{ token, method, expiresAt, namespace }`, non-admin probe accepting any non-`401` including `403`, `signOut()` clearing state + `queryClient.clear()`).
- [ ] Implement `audit/verifyChain.ts` matching `audit_signer.rs` field order (`details` before `chain_status` and `prev_hash`, omitted when `null`/`undefined`), recursive lexicographic key sorter matching `BTreeMap` (including `"10"` before `"2"`), `verify.rs` cross-boot `nodeLastSigned` continuity rule, `UnsealedPending` unsigned check, SHA-256 `event_hash`, and native Web Crypto Ed25519 verification with graceful unsupported-browser detection.
- [ ] Generate real Rust-signed Ed25519 fixture(s) from `tirocryptd` (and verify `globalThis.crypto.subtle` Ed25519 works under Vitest in Node 26 without being shadowed by `jsdom` — configure `test.environmentOptions` or restore Web Crypto in `src/test/setup.ts` if needed).
- [ ] Write unit tests (`brand.test.ts`, `auth.test.tsx`, `oidc.test.ts`, `metrics.test.ts`, `verifyChain.test.ts`).
- [ ] Run `cd portal && npm test && npx tsc --noEmit`.
- [ ] Commit (`feat(portal): scaffold app, config, api client, auth, and Ed25519 verifier`).

### Task 2: UI Primitives, `Layout`, `LoginPage`, & `ClusterPage`

**Files:**
- Create: `portal/src/components/ui/Button.tsx`, `Card.tsx`, `Badge.tsx`, `Modal.tsx`, `ConfirmModal.tsx`, `SecretReveal.tsx`, `Pagination.tsx`, `Alert.tsx`, `Spinner.tsx`, `EmptyState.tsx`, `index.ts`
- Create: `portal/src/components/Layout.tsx`
- Create: `portal/src/pages/LoginPage.tsx`
- Create: `portal/src/pages/ClusterPage.tsx`
- Create: `portal/src/__tests__/LoginPage.test.tsx`, `portal/src/__tests__/ClusterPage.test.tsx`

**Steps:**
- [ ] Build lean, accessible Tailwind UI primitives (keyboard `Escape` to close modals, ARIA roles/labels, focus styling, dark-first CSS token palette with clean light mode).
- [ ] Build `Layout.tsx`: responsive sidebar (hides Playground link when `!config.enablePlayground`), top bar with live seal status badge (`Unsealed`/`Sealed`/`Uninitialized` + generation), namespace selector (fetched list + custom slug input so non-admin users who get `403` on `list_namespaces` can still type their namespace), dark/light theme toggle, sign out button.
- [ ] Build `LoginPage.tsx`: masked token input with `config.tokenPrefix` hint + optional namespace field (default `"default"`), optional OIDC PKCE button when `config.oidcEnabled === true` (and handles callback code exchange cleanly), banner on session expiry, plus unauthenticated quick access to **Init / Unseal** when cluster is `Uninitialized` or `Sealed`, and **"Join In-Flight Rekey"** when `GET /v1/sys/rekey/status` returns `active: true`.
- [ ] Build `ClusterPage.tsx`:
  - `Uninitialized`: Init wizard (`shares`, `threshold`), copy-once shares + bootstrap token in `SecretReveal`, offline JSON download, mandatory save acknowledgment checkbox before clearing state.
  - `Sealed`: progress bar (`progress / threshold`), masked share submit (`POST /v1/sys/unseal`).
  - `Unsealed`: health & generation cards, parsed Prometheus KPI strip (gracefully hidden if `/metrics` is unreachable/404), **Emergency Seal** (`ConfirmModal` requiring typed `"SEAL"`), **Quorum Rekey** wizard (`init` → share progress displaying `nonce` → copy-once `new_shares` + `audit_warning` banner, or cancel via `DELETE /v1/sys/rekey`), and **Join In-Flight Rekey** panel (masked `nonce` + share submit).
- [ ] Write `LoginPage.test.tsx` and `ClusterPage.test.tsx`.
- [ ] Run `cd portal && npm test && npx tsc --noEmit`.
- [ ] Commit (`feat(portal): add UI primitives, layout, login, and cluster lifecycle pages`).

### Task 3: `NamespacesPage`, `KeysPage`, `PoliciesPage`, & `TokensPage`

**Files:**
- Create: `portal/src/pages/NamespacesPage.tsx`
- Create: `portal/src/pages/KeysPage.tsx`
- Create: `portal/src/pages/PoliciesPage.tsx`
- Create: `portal/src/pages/TokensPage.tsx`
- Create: `portal/src/__tests__/KeysPage.test.tsx`, `portal/src/__tests__/PoliciesPage.test.tsx`, `portal/src/__tests__/TokensPage.test.tsx`

**Steps:**
- [ ] `NamespacesPage.tsx`: paginated table, create namespace modal with slug validation (`^[a-z0-9][a-z0-9-]{0,62}$`), quick switch button.
- [ ] `KeysPage.tsx`: paginated table, create key spec modal (`HkdfAes256Gcm`, `Aes256GcmSiv`, `XChaCha20Poly1305`, `allowed_ops` checkboxes, `require_aad`, `max_payload_bytes`, `auto_rotate` + `interval_secs`), detail drawer with `PATCH` policy editor, **Key Versions** table (`GET .../versions`), **Rotate Now**, **Schedule Deletion** (grace period + typed key name confirmation), **Cancel Deletion**, **Purge Old Versions** (confirmed). Graceful `403` state.
- [ ] `PoliciesPage.tsx`: paginated list, create (`POST`) & zero-downtime edit (`PUT`) modal with synced **Visual Rule Builder** (`Allow`/`Deny`, `key_spec_pattern`, grouped `Action` checkboxes) ↔ **Raw JSON** tab, confirmed `DELETE`, **Bindings drawer** (`GET`/`POST` `.../bindings`, `DELETE .../bindings/{id}`).
- [ ] `TokensPage.tsx`: paginated metadata table (never raw hashes), mint scoped token modal (multi-select policies + TTL → copy-once raw token `SecretReveal` wiped from state on close), confirmed revoke (`DELETE .../tokens/{id}`).
- [ ] Write `KeysPage.test.tsx`, `PoliciesPage.test.tsx`, `TokensPage.test.tsx`.
- [ ] Run `cd portal && npm test && npx tsc --noEmit`.
- [ ] Commit (`feat(portal): add namespaces, keys, policies, and tokens pages`).

### Task 4: `AuditPage`, Env-Gated `PlaygroundPage`, & `App.tsx` Routing

**Files:**
- Create: `portal/src/pages/AuditPage.tsx`
- Create: `portal/src/pages/PlaygroundPage.tsx`
- Create: `portal/src/App.tsx`, `portal/src/main.tsx`
- Create: `portal/src/__tests__/AuditPage.test.tsx`, `portal/src/__tests__/PlaygroundPage.test.tsx`

**Steps:**
- [ ] `AuditPage.tsx`:
  - **Online Explorer tab:** paginated filterable table (`action`, `key_spec`, `from`, `to` RFC3339), expandable row JSON showing `details`, `aad_sha256`, `prev_hash`, `event_hash`, `signature`; graceful info banner when server returns `400` non-queryable sink.
  - **Offline Verifier tab:** auto-fetch (`GET /v1/sys/audit-pubkey`) or paste Ed25519 base64 pubkey, drag-and-drop / file picker `.jsonl`, run `verifyAuditJsonl()`, show summary (events verified, `UnsealedPending` count, cross-boot continuations) or exact failing 1-based line number & reason; clear banner if browser lacks Web Crypto Ed25519.
- [ ] `PlaygroundPage.tsx`: dev/staging warning banner, tabs for **Encrypt**, **Decrypt** (optional `key_version`), **Rewrap** (optional `key_version`), **DataKey** (Generate with `return_plaintext` toggle & Decrypt). UTF-8 / Base64 toggles, optional AAD, `config.ciphertextPrefix` placeholder, copy result. Clears transient inputs/outputs on unmount.
- [ ] `App.tsx` + `main.tsx`: `QueryClientProvider`, `AuthProvider`, `BrowserRouter` (`react-router-dom` v7). Route guard blocks `/playground` when `!config.enablePlayground`. Unauthenticated routes cleanly show `LoginPage` (plus Cluster Init/Unseal/Join-Rekey mode when unsealed/sealed/rekey active). Call `document.title` from `config.brandName`.
- [ ] Write `AuditPage.test.tsx` and `PlaygroundPage.test.tsx` (verify hidden & route-blocked when `enablePlayground === false`, functional when `true`).
- [ ] Run `cd portal && npm test && npm run build`.
- [ ] Commit (`feat(portal): add audit explorer/verifier, env-gated playground, and routing`).

### Task 5: Non-Root Nginx Container, `docker-compose.yml`, CI Job, Docs, & Live Container Smoke Test

**Files:**
- Create: `portal/nginx/default.conf.template`, `portal/nginx/99-portal-config.sh`, `portal/Dockerfile`, `portal/.dockerignore`
- Modify: `docker-compose.yml`, `.github/workflows/ci.yml`, `README.md`

**Steps:**
- [ ] Create `portal/nginx/99-portal-config.sh` (executable POSIX `sh`): uses pure-POSIX `awk` JSON-string escaper (handles `\`, `"`, `\b`, `\f`, `\n`, `\r`, `\t`, other control chars `\u00xx`, and `</script>` → `<\/script>`) to emit `/usr/share/nginx/html/config.js` with `window.__PORTAL_CONFIG__ = Object.freeze({...});`. Also computes `OIDC_CONNECT_SRC` (issuer origin + `PORTAL_OIDC_CONNECT_ORIGINS`) and optional `PROXY_SSL_TRUSTED_CERT_DIRECTIVE` into the rendered Nginx config. Check `nginxinc/nginx-unprivileged` entrypoint runs `/docker-entrypoint.d/*.sh` and check writable path permissions for uid `101`.
- [ ] Create `portal/nginx/default.conf.template`: listens on `8080`, `GET /healthz` returns `200 ok`, `/api/` proxies to `${VAULT_UPSTREAM_URL}/` with `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, `Authorization`, `proxy_ssl_verify`, `config.js` with `Cache-Control: no-store`, hashed assets `immutable`, `index.html` `no-cache`, SPA `try_files $uri $uri/ /index.html`, and strict CSP + `X-Frame-Options: DENY` + `X-Content-Type-Options: nosniff` + `Referrer-Policy: no-referrer` + `Permissions-Policy`.
- [ ] Create `portal/Dockerfile` (`node:22-alpine` builder running `npm ci && npm run build` → `nginxinc/nginx-unprivileged:1.27-alpine`, `PORTAL_ENABLE_PLAYGROUND="false"` default, `EXPOSE 8080`, `HEALTHCHECK` on `/healthz`). Ensure `99-portal-config.sh` runs cleanly as non-root uid `101` (writable config directory / `chmod`).
- [ ] Update root `docker-compose.yml` to add `portal` service (`8080:8080`, `PORTAL_ENABLE_PLAYGROUND: "true"`, `VAULT_UPSTREAM_URL: "http://tirocrypt:8200"`, `depends_on: [tirocrypt]`).
- [ ] Update `.github/workflows/ci.yml` to add a `portal` job (`npm ci`, `npm test`, `npm run build`, `docker build -t tirocrypt-portal:ci ./portal`).
- [ ] Update `README.md` with Admin Portal section (quick start, env vars, runtime `/config.js`, rebranding, offline audit verification, and note on `client_addr`/rate-limiting behind Nginx).
- [ ] Smoke test (`BypassSandbox: true` for Docker/loopback):
  1. `docker build -t tirocrypt-portal:ci ./portal`
  2. Verify non-root uid (`id`) and `PORTAL_ENABLE_PLAYGROUND` default `"false"`.
  3. Run container against a live local `tirocryptd` instance (testing XSS-tricky env var like `PORTAL_BRAND_NAME='Tiro"Crypt</script>'` to confirm safe JSON escaping in `/config.js`!).
  4. Verify `GET /healthz` (`200`), `GET /config.js` (`Cache-Control: no-store`, valid safe JS), security headers (`CSP`, `X-Frame-Options`, `Referrer-Policy`, `X-Content-Type-Options`), and `GET /api/v1/sys/seal-status` proxying cleanly to `tirocryptd`.
  5. Confirm `git diff main -- Cargo.toml Cargo.lock crates/ proto/` is completely empty.
- [ ] Commit (`feat(portal): add non-root nginx container, compose, CI, and docs`).

---

## Final Verification

- `cd portal && npm test && npm run build`
- `docker build -t tirocrypt-portal:ci ./portal`
- `git diff main -- Cargo.toml Cargo.lock crates/ proto/` (empty)
- Final whole-branch review (`main..HEAD`) + scoped fix wave if needed
