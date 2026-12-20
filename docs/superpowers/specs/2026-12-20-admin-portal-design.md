# TiroCrypt Admin Portal — Design Specification

**Date:** 2026-12-20
**Status:** Ready for Approval (builder-reviewed)
**Deployment:** Standalone non-root Nginx + static SPA Docker container (`portal/`)
**Backend Contract:** TiroCrypt Core (`vault-api`) v1 REST API

---

## 1. Intent & Positioning

TiroCrypt Core ships a hardened pure-Rust vault engine (`tirocryptd`) with a zero-extra-dependency supply-chain posture and a CLI (`tirocrypt-cli`). **Project 2: TiroCrypt Admin Portal** provides an intuitive, enterprise-grade web console for operators, security teams, and evaluators — running in its own completely separate Docker container so frontend dependencies never touch the vault engine.

The portal covers cluster lifecycle (`init`, `unseal`, quorum `rekey`, `seal`, health & Prometheus metrics), multi-tenant namespaces, key specs & version lifecycle, visual + JSON RBAC policy & binding management, scoped token minting/revocation, online audit log exploration, **in-browser offline Ed25519 JSONL audit verification**, and an env-gated **Crypto Playground** for dev/staging evaluation.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Isolated Docker container:** Self-contained `portal/` app built into a small non-root Nginx image (`nginxinc/nginx-unprivileged:1.27-alpine`), with zero Node runtime in production and zero coupling to the Rust Cargo workspace.
- **Zero-rebuild runtime configuration:** Inject brand, feature flags (`ENABLE_PLAYGROUND`), and OIDC settings via runtime `/config.js` at container startup so Docker/Kubernetes operators can rebrand or toggle features via env vars without rebuilding.
- **Strict in-memory browser auth:** Bearer tokens and JWTs live **only** in React memory (never persisted to `localStorage`, `sessionStorage`, IndexedDB, or cookies). Supports both scoped token login (`tc_tok_...`) and native Web Crypto OIDC PKCE (`S256`).
- **Same-origin reverse proxy:** Nginx proxies `/api/*` → `tirocryptd` on the same origin with strict CSP and security headers (eliminating CORS configuration for standard deployments and supporting HTTPS/custom-CA upstreams).
- **Full v1 REST control/system coverage:** Every system, namespace, key spec, key version, policy, binding, token, and audit endpoint in `crates/vault-api/src/rest.rs`.
- **Native Web Crypto verification:** Client-side Ed25519 hash-chain and signature verification matching `vault-crypto`'s `CanonicalAuditEvent` byte-for-byte — zero third-party JS crypto libraries.
- **Env-gated Crypto Playground:** Disabled by default (`PORTAL_ENABLE_PLAYGROUND=false`) in the production `Dockerfile`, enabled (`true`) in local `docker-compose.yml`.
- **Easy rebranding:** Centralized `src/config/brand.ts` defaults + CSS design tokens + runtime `/config.js` overrides.

### Non-Goals
- **Backend-for-Frontend (BFF) Node session server / `HttpOnly` cookies:** Selected static SPA + Nginx model (#1) instead.
- **Embedding portal static assets inside `tirocryptd`:** Portal remains strictly a separate container.
- **Format-Preserving Encryption (FPE) UI:** Added later when FPE ships in `vault-crypto` (the Playground Decrypt/Rewrap forms already reserve optional `key_version` for seamless readiness).
- **Multi-cluster switcher:** One configured upstream `tirocryptd` per portal container.

### Anti-Goals
- Persisting vault tokens, Shamir shares, rekey nonces, data keys, or plaintexts in `localStorage`, `sessionStorage`, cookies, URL query strings, or `console.log`. *(The only transient `sessionStorage` item permitted is the short-lived random OIDC PKCE `code_verifier` + `state` during the IdP redirect round-trip, deleted immediately upon callback exchange.)*
- Enabling the Crypto Playground by default in production container builds.
- Allowing accidental one-click destructive operations (`Seal`, `ScheduleDeletion`, `PurgeOldVersions`, `DeletePolicy`, `RevokeToken`) without explicit confirmation.
- Pulling heavy kitchen-sink UI kits (MUI/AntD) or redundant JS cryptography libraries.

---

## 3. Approaches Considered

1. **Approach A — Lean React 19 + TypeScript + Vite + Tailwind CSS + TanStack Query + `lucide-react` + native Web Crypto [SELECTED]**
   - *Trade-offs:* Small bundle, lean npm dependency tree, crisp dark-first security-console aesthetic, trivial CSS-token/env rebranding, zero extra crypto packages (Web Crypto handles OIDC PKCE `S256` and Ed25519 audit verification).
2. **Approach B — Heavy Enterprise UI Kit (MUI / Ant Design)**
   - *Trade-offs:* Rich built-in grids, but heavy 1–2 MB+ bundle, large transitive npm tree, and opinionated styling that resists clean rebranding.
3. **Approach C — Radix UI Primitives (`@radix-ui/*`) + Tailwind CSS**
   - *Trade-offs:* Strong ARIA primitives out of the box, at the cost of ~10–15 extra npm packages and wrapper boilerplate compared to focused custom accessible Tailwind components.

**Decision:** **Approach A** was chosen by the user.

---

## 4. Container, Proxy & Runtime Configuration Architecture

### 4.1 Directory Layout (`portal/`)
```text
portal/
├── package.json
├── package-lock.json
├── tsconfig.json
├── vite.config.ts
├── index.html
├── Dockerfile
├── nginx/
│   ├── default.conf.template
│   └── 99-portal-config.sh
└── src/
    ├── main.tsx
    ├── App.tsx
    ├── index.css                  # Tailwind + dark/light CSS theme tokens
    ├── config/
    │   └── brand.ts               # Runtime window.__PORTAL_CONFIG__ loader + defaults
    ├── auth/
    │   ├── AuthContext.tsx        # Strictly in-memory session state
    │   └── oidc.ts                # Native Web Crypto PKCE (S256) discovery & exchange
    ├── api/
    │   ├── client.ts              # Typed fetch wrapper (/api/v1/*), 401/503 interceptors
    │   ├── types.ts               # Exact mirror of vault-api REST DTOs
    │   └── metrics.ts             # Lightweight Prometheus text 0.0.4 parser
    ├── audit/
    │   └── verifyChain.ts         # Native Web Crypto Ed25519 JSONL verifier
    ├── components/
    │   ├── Layout.tsx             # Sidebar, top bar, seal badge, namespace switcher, theme toggle
    │   └── ui/                    # Focused accessible primitives (Button, Card, Modal, ConfirmModal, SecretReveal, Badge, Table, Pagination)
    ├── pages/
    │   ├── LoginPage.tsx          # Scoped Token + optional OIDC PKCE
    │   ├── ClusterPage.tsx        # Init / Unseal / Rekey / Seal / Live Metrics
    │   ├── NamespacesPage.tsx
    │   ├── KeysPage.tsx           # List, Create, Detail drawer, Policy edit, Versions, Rotate, Delete/Cancel/Purge
    │   ├── PoliciesPage.tsx       # Visual Rule Builder + Raw JSON + PUT update + Bindings drawer
    │   ├── TokensPage.tsx         # List, Mint copy-once, Revoke
    │   ├── AuditPage.tsx          # Online Explorer + Offline Ed25519 Verifier
    │   └── PlaygroundPage.tsx     # Env-gated Encrypt / Decrypt / Rewrap / DataKey
    └── __tests__/                 # Vitest + Testing Library unit & integration tests
```

### 4.2 Runtime Configuration (`/config.js`)
At container startup, `nginx/99-portal-config.sh` renders `/usr/share/nginx/html/config.js` setting `window.__PORTAL_CONFIG__ = Object.freeze({...})`. All string values are safely JSON-escaped (preventing env-var XSS).

| Env Var | Default | Purpose |
|---|---|---|
| `PORTAL_BRAND_NAME` | `"TiroCrypt"` | Display brand name across header, login, and `<title>` |
| `PORTAL_BRAND_TAGLINE` | `"Enterprise Encryption Console"` | Login subtitle |
| `PORTAL_CIPHERTEXT_PREFIX` | `"tc:v1:"` | Placeholder/hint text in Playground |
| `PORTAL_TOKEN_PREFIX` | `"tc_tok_"` | Placeholder/hint text in Login & Tokens |
| `PORTAL_API_BASE` | `"/api"` | Base path for REST calls (same-origin Nginx proxy) |
| `PORTAL_ENABLE_PLAYGROUND` | `"false"` | Enables `/playground` nav & route (`"true"` in local `docker-compose.yml`) |
| `PORTAL_OIDC_ENABLED` | `"false"` | Shows OIDC PKCE login button |
| `PORTAL_OIDC_ISSUER` | `""` | IdP issuer base URL (also added to CSP `connect-src`) |
| `PORTAL_OIDC_CLIENT_ID` | `""` | Public SPA client ID |
| `PORTAL_OIDC_AUDIENCE` | `""` | Optional `audience` parameter appended to `/authorize` (needed by Auth0/Entra to issue JWT access tokens) |
| `PORTAL_OIDC_TOKEN_FIELD` | `"access_token"` | Which token from `/token` response to send as `Bearer`: `"access_token"` or `"id_token"` |
| `PORTAL_OIDC_CONNECT_ORIGINS` | `""` | Optional extra space-separated origins appended to CSP `connect-src` (if `token_endpoint` differs from issuer origin) |
| `PORTAL_OIDC_REDIRECT_URI` | `""` | Callback URL (defaults to `window.location.origin + "/"`) |
| `PORTAL_OIDC_SCOPES` | `"openid profile email"` | Requested OIDC scopes |
| `VAULT_UPSTREAM_URL` | `"http://tirocrypt:8200"` | Nginx `proxy_pass` upstream for `/api/` |
| `VAULT_UPSTREAM_SSL_VERIFY` | `"on"` | Nginx `proxy_ssl_verify` for HTTPS upstreams |
| `VAULT_UPSTREAM_CA_CERT` | `""` | Optional CA bundle path for `proxy_ssl_trusted_certificate` |

### 4.3 Nginx Security Headers & Proxy
- Non-root `nginxinc/nginx-unprivileged:1.27-alpine`, listening on port `8080`.
- Dedicated `GET /healthz` returning `200 ok` for container/K8s liveness checks.
- Proxies `/api/` → `${VAULT_UPSTREAM_URL}/` forwarding `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `Authorization`.
  - *(Note — Engineering Call: `tirocryptd` v0.1 uses socket `ConnectInfo<SocketAddr>` for `client_addr` and rate limiting, ignoring forwarded IP headers. Project 2 keeps the Rust engine untouched, so deployments behind Nginx share one Nginx container IP bucket and record Nginx's IP in `client_addr` until trusted-proxy CIDR support is added to `vault-server`.)*
- `config.js` served with `Cache-Control: no-store`; hashed Vite assets served with `immutable` long cache; `index.html` with `no-cache`.
- Security headers:
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ${OIDC_CONNECT_ORIGIN}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
  - `X-Frame-Options: DENY`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- Wired into root `docker-compose.yml` as service `portal` (port `8080:8080`, `PORTAL_ENABLE_PLAYGROUND=true`, `VAULT_UPSTREAM_URL=http://tirocrypt:8200`, depends on `tirocrypt`).

---

## 5. Authentication & Session Security

- **In-memory session store (`AuthContext`):**
  - Holds `{ token, method, expiresAt, namespace }` in React state only.
  - Reloading or closing the tab clears the session completely.
  - Manual Sign Out clears state AND invokes `queryClient.clear()` so zero cached API responses remain in memory.
- **Scoped Token Login:**
  - Masked input expecting `tc_tok_...` (configurable prefix hint) + optional Namespace field (default `"default"`).
  - Validates credentials cleanly without locking out non-admin roles (`PolicyAdmin`, `TokenAdmin`, `AuditRead`, Playground-only, or prefix-scoped `KeyRead`):
    - First calls `GET /api/v1/sys/seal-status` (public) so an `Uninitialized` or `Sealed` cluster can be managed immediately even before logging in (operators can navigate directly to Init/Unseal — or join an in-flight Rekey — from the Login screen!).
    - On an `Unsealed` cluster, validates the token against `GET /api/v1/namespaces/{ns}/keys?limit=1` (and optionally `GET /api/v1/namespaces?limit=1` to populate the namespace picker). **Any non-`401` response** (including `403 Forbidden`) confirms the token authenticated cleanly; `401 Unauthenticated` rejects login, and individual pages surface `403` gracefully if the token lacks a specific action. *(Engineering Call: keeps Project 2 strictly zero-Rust-changes with no new `whoami` endpoint; a tiny `GET /v1/auth/self` can be added to `vault-api` later to eliminate the single probe `DENIED` audit event for non-admin logins.)*
- **OIDC PKCE (`S256`) Login:**
  - Uses `${issuer}/.well-known/openid-configuration` discovery + native `crypto.getRandomValues` (32-byte `code_verifier`, `state`) + `crypto.subtle.digest('SHA-256', ...)`.
  - Appends `audience=${PORTAL_OIDC_AUDIENCE}` to `/authorize` when configured; selects `tokenResponse[PORTAL_OIDC_TOKEN_FIELD]` (`access_token` default, or `id_token`) to match `vault-auth`'s strict `iss`/`aud`/`exp`/`sub`/`RS256|ES256|EdDSA` JWT validator.
  - Temporarily stores **only** `{ code_verifier, state, return_namespace }` in `sessionStorage` across the IdP redirect and deletes it immediately on callback handling before storing the JWT strictly in React memory.
- **Global Error Interceptors (`api/client.ts`):**
  - `401 UNAUTHENTICATED` → clears in-memory session & query cache, redirects to Login with a clear session-expired banner.
  - `503 SEALED` / `UNINITIALIZED` → refreshes `seal-status` query and surfaces the Cluster lifecycle view.
  - `429 RATE_LIMITED` → parses `Retry-After` header and shows a clear countdown/retry message.

---

## 6. Pages & Exact Backend Endpoint Mapping

All calls go through `config.apiBase` (`/api` by default).

| Page | Features | Live REST Endpoints |
|---|---|---|
| **Shell / Top Bar** | Seal state badge (`Unsealed`/`Sealed`/`Uninitialized` + generation), namespace selector (listed namespaces + custom slug input), theme toggle (dark default / light), sign out | `GET /v1/sys/seal-status`, `GET /v1/sys/health`, `GET /v1/namespaces` |
| **Cluster (`/`)** | **Uninitialized:** Init wizard (`shares`, `threshold`) with copy-once shares + bootstrap token, offline JSON download, mandatory save acknowledgment before clearing state.<br>**Sealed:** Progress bar (`progress / threshold`), masked share submit.<br>**Unsealed:** Health/generation cards, parsed Prometheus KPI strip (gracefully hidden if `/metrics` unreachable/404), **Emergency Seal** (typed `"SEAL"` confirmation), **Quorum Rekey** wizard (init → share progress with `nonce` → one-time new shares + `audit_warning` banner, or cancel) **plus** a **"Join In-Flight Rekey"** panel (masked `nonce` + share submit, also reachable from the Login screen when `rekey/status.active === true` so multiple custodians can participate from separate browsers). | `GET /v1/sys/seal-status`, `GET /v1/sys/health`, `POST /v1/sys/init`, `POST /v1/sys/unseal`, `POST /v1/sys/seal`, `GET /v1/sys/rekey/status`, `POST /v1/sys/rekey/init`, `POST /v1/sys/rekey/update`, `DELETE /v1/sys/rekey`, `GET /metrics` |
| **Namespaces (`/namespaces`)** | Paginated table, create namespace modal (slug validation `[a-z0-9][a-z0-9-]{0,62}`), quick switch to namespace | `GET /v1/namespaces?offset=&limit=`, `POST /v1/namespaces` |
| **Key Specs (`/keys`)** | Paginated table, create key spec (`HkdfAes256Gcm`, `Aes256GcmSiv`, `XChaCha20Poly1305`, `allowed_ops` checkboxes, `require_aad`, `max_payload_bytes`, `auto_rotate` + `interval_secs`), detail drawer with policy update, **Key Versions** table (`version`, `state`, `created_at`), **Rotate Now**, **Schedule Deletion** (grace period + typed key name), **Cancel Deletion**, **Purge Old Versions** (confirmed) | `GET/POST /v1/namespaces/{ns}/keys`, `GET/PATCH /v1/namespaces/{ns}/keys/{key}`, `GET .../versions`, `POST .../rotate`, `POST .../delete`, `POST .../cancel-delete`, `POST .../purge-versions` |
| **Policies (`/policies`)** | Paginated list, create & zero-downtime **Edit (`PUT`)** modal with synced **Visual Rule Builder** (`Allow`/`Deny`, `key_spec_pattern`, grouped `Action` checkboxes) and **Raw JSON** tab, delete policy (confirmed), **Bindings drawer** (list/add/remove `Principal`/`Role` bindings) | `GET/POST /v1/namespaces/{ns}/policies`, `GET/PUT/DELETE .../policies/{name}`, `GET/POST .../bindings`, `DELETE .../bindings/{id}` |
| **Tokens (`/tokens`)** | Paginated metadata table (never raw hashes), mint scoped token (multi-select namespace policies + TTL → copy-once raw token modal wiped on close), revoke token (confirmed) | `GET/POST /v1/namespaces/{ns}/tokens`, `DELETE /v1/namespaces/{ns}/tokens/{id}` |
| **Audit (`/audit`)** | **Online Explorer tab:** paginated filterable table (`action`, `key_spec`, `from`, `to`), expandable row JSON showing `details`, `aad_sha256`, `prev_hash`, `event_hash`, `signature`; friendly banner if server returns non-queryable sink (`400`).<br>**Offline Verifier tab:** auto-fetches or accepts pasted Ed25519 base64 pubkey, drag-and-drop `.jsonl` file, native Web Crypto Ed25519 + SHA-256 chain verification matching `vault-audit`'s cross-boot `node_last_signed` continuity rule (and unsigned `UnsealedPending` check), reporting exact summary or offending line number | `GET /v1/namespaces/{ns}/audit?action=&key_spec=&from=&to=&offset=&limit=`, `GET /v1/sys/audit-pubkey` |
| **Playground (`/playground`)** *(gated by `PORTAL_ENABLE_PLAYGROUND`)* | Disabled in nav AND blocked by route guard when `false`. Dev/staging warning banner. Tabs: **Encrypt**, **Decrypt** (with optional `key_version`), **Rewrap** (with optional `key_version`), **DataKey** (`Generate` w/ `return_plaintext` toggle & `Decrypt`). UTF-8 / Base64 toggles, optional AAD, copy result | `POST /v1/namespaces/{ns}/keys/{key}/{encrypt,decrypt,rewrap,datakey,datakey/decrypt}` |

---

## 7. In-Browser Offline Ed25519 Audit Verification Parity

To match `crates/vault-crypto/src/audit_signer.rs` and `crates/vault-audit/src/verify.rs` byte-for-byte:
- `CanonicalAuditEvent` constructs a plain JS object with keys in **exact `audit_signer.rs` declaration order** (note `details` precedes `chain_status` and `prev_hash`!):
  `event_id`, `node_id`, `boot_id`, `seq`, `timestamp`, `request_id`, `namespace_id`, `principal_id`, `auth_method`, `action`, `resource_key_spec`, `resource_key_version`, `outcome`, `error_code`, `aad_sha256`, `client_addr`, *(optional `details`, omitted when `null`/`undefined` matching `skip_serializing_if = "Option::is_none"`)*, `chain_status`, `prev_hash`.
- **Recursive lexicographic key sorting for `details`:** Because `serde_json` in this repo uses its default `BTreeMap`-backed `Map`, the verifier serializes nested objects inside `details` with a small custom recursive canonicalizer sorting object keys lexicographically by UTF-8/code-unit order (matching `BTreeMap` even for integer-index keys like `"2"` vs `"10"` where JS `JSON.stringify` differs!). Test fixtures MUST be generated directly by `vault-crypto` (not hand-constructed in JS).
- **Cross-boot chain continuity (`verify.rs` parity):** Track `nodeLastSigned` per `node_id` alongside per-`(node_id, boot_id)` state. `UnsealedPending` events must have `signature == null` and do not advance either map. For a new `(node_id, boot_id)` whose first `Signed` event has `prev_hash !== GENESIS_HASH`, require `prev_hash === nodeLastSigned.hash` and `seq === nodeLastSigned.seq + 1`; only `prev_hash === GENESIS_HASH` starts a fresh chain.
- `event_hash = SHA-256(raw_prev_hash_32_bytes || UTF-8(canonicalJson))` verified against `event.event_hash` (64 lowercase hex chars).
- Ed25519 signature verified with Web Crypto `crypto.subtle.importKey('raw', pubkey32, { name: 'Ed25519' }, false, ['verify'])` and `crypto.subtle.verify('Ed25519', key, sig64, eventHash32)`. If the browser lacks Web Crypto Ed25519 support, display a clear banner directing operators to run `tirocrypt-cli audit verify`.

---

## 8. Testing & Verification Strategy

- **Unit & component tests (`vitest` + `@testing-library/react` + `jsdom`):**
  - Auth: token never written to `localStorage`/`sessionStorage`; `401` wipes memory & query cache; namespace-scoped login fallback works on `403` from `/v1/namespaces`.
  - Cluster: `Uninitialized` → `Init` one-time share modal requires acknowledgment and clears shares on dismiss; `Sealed` → `Unseal` progress; `Unsealed` → `Rekey` wizard & `Seal` typed `"SEAL"` confirmation.
  - Policies & Tokens: visual rule builder ↔ raw JSON sync, `PUT` update, copy-once token cleared on modal close.
  - Audit verifier: valid Ed25519 chain passes (including `UnsealedPending` prefix and legacy event without `details`); tampered field, deleted line, or wrong pubkey fails with exact line number.
  - Playground gate: hidden & route-blocked when `enablePlayground === false`; works when `true`.
  - Prometheus parser: extracts expected `tirocrypt_*` counters/gauges cleanly and handles missing/404 `/metrics`.
- **Build & container checks:**
  - `npm run build` (`tsc --noEmit && vite build`) with zero TypeScript errors.
  - `docker build -t tirocrypt-portal:ci ./portal` verifying non-root unprivileged Nginx (`uid=101`).
  - Live `docker-compose.yml` / local integration test against running `tirocryptd` verifying same-origin `/api/*` proxying and security headers.
