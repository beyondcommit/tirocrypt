import type { PortalConfig } from '../config/brand';

/**
 * Strictly scoped transient sessionStorage key holding ONLY PKCE state during
 * the IdP redirect round-trip. Deleted immediately upon callback consumption.
 */
export const OIDC_PKCE_STORAGE_KEY = 'tirocrypt_oidc_pkce_state';

export interface OidcDiscoveryDocument {
  authorization_endpoint: string;
  token_endpoint: string;
  issuer?: string;
}

export interface PendingOidcState {
  code_verifier: string;
  state: string;
  return_namespace: string;
}

export interface OidcCallbackResult {
  token: string;
  namespace: string;
  expiresAt: number | null;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToString(input: string): string {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return atob(padded);
}

function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function generateRandomBase64Url(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

/**
 * Computes an RFC 7636 S256 PKCE code challenge using native Web Crypto.
 */
export async function computePkceChallenge(codeVerifier: string): Promise<string> {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return bytesToBase64Url(new Uint8Array(digest));
}

function resolveRedirectUri(config: PortalConfig): string {
  if (config.oidcRedirectUri) return config.oidcRedirectUri;
  return `${window.location.origin}/`;
}

function validateEndpointUrl(raw: unknown, field: string): string {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`OIDC discovery missing ${field}`);
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`OIDC discovery returned invalid URL for ${field}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`OIDC discovery returned unsupported protocol for ${field}`);
  }
  return parsed.toString();
}

export async function discoverOidc(issuer: string): Promise<OidcDiscoveryDocument> {
  const base = issuer.replace(/\/+$/, '');
  if (!base) {
    throw new Error('OIDC issuer URL is not configured');
  }
  const response = await fetch(`${base}/.well-known/openid-configuration`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    credentials: 'omit',
  });
  if (!response.ok) {
    throw new Error(
      `OIDC discovery failed (${response.status}) for issuer ${base}`,
    );
  }
  const doc = (await response.json()) as Partial<OidcDiscoveryDocument>;
  return {
    authorization_endpoint: validateEndpointUrl(
      doc.authorization_endpoint,
      'authorization_endpoint',
    ),
    token_endpoint: validateEndpointUrl(doc.token_endpoint, 'token_endpoint'),
    issuer: typeof doc.issuer === 'string' ? doc.issuer : undefined,
  };
}

/**
 * Initiates an OIDC Authorization Code + PKCE (`S256`) login flow.
 * Writes only `{ code_verifier, state, return_namespace }` to sessionStorage.
 */
export async function buildOidcAuthorizationUrl(
  config: PortalConfig,
  returnNamespace = 'default',
): Promise<string> {
  if (!config.oidcIssuer || !config.oidcClientId) {
    throw new Error('OIDC issuer and client ID must be configured');
  }
  const discovery = await discoverOidc(config.oidcIssuer);
  const codeVerifier = generateRandomBase64Url(32);
  const state = generateRandomBase64Url(32);
  const codeChallenge = await computePkceChallenge(codeVerifier);

  const pending: PendingOidcState = {
    code_verifier: codeVerifier,
    state,
    return_namespace: returnNamespace.trim() || 'default',
  };
  window.sessionStorage.setItem(OIDC_PKCE_STORAGE_KEY, JSON.stringify(pending));

  const authUrl = new URL(discovery.authorization_endpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', config.oidcClientId);
  authUrl.searchParams.set('redirect_uri', resolveRedirectUri(config));
  authUrl.searchParams.set('scope', config.oidcScopes || 'openid profile email');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  if (config.oidcAudience) {
    authUrl.searchParams.set('audience', config.oidcAudience);
  }
  return authUrl.toString();
}

export async function startOidcLogin(
  config: PortalConfig,
  returnNamespace = 'default',
): Promise<void> {
  const url = await buildOidcAuthorizationUrl(config, returnNamespace);
  window.location.assign(url);
}

function cleanOidcQueryParams(): void {
  const url = new URL(window.location.href);
  const paramsToStrip = [
    'code',
    'state',
    'error',
    'error_description',
    'session_state',
    'iss',
  ];
  let changed = false;
  for (const key of paramsToStrip) {
    if (url.searchParams.has(key)) {
      url.searchParams.delete(key);
      changed = true;
    }
  }
  if (changed) {
    const clean = `${url.pathname}${url.search}${url.hash}`;
    window.history.replaceState(null, '', clean);
  }
}

function readAndClearPendingState(): PendingOidcState | null {
  const raw = window.sessionStorage.getItem(OIDC_PKCE_STORAGE_KEY);
  // Always delete transient PKCE state immediately, even if parsing/validation fails.
  window.sessionStorage.removeItem(OIDC_PKCE_STORAGE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<PendingOidcState>;
    if (
      typeof parsed.code_verifier !== 'string' ||
      typeof parsed.state !== 'string'
    ) {
      return null;
    }
    return {
      code_verifier: parsed.code_verifier,
      state: parsed.state,
      return_namespace:
        typeof parsed.return_namespace === 'string' && parsed.return_namespace.trim()
          ? parsed.return_namespace.trim()
          : 'default',
    };
  } catch {
    return null;
  }
}

function extractJwtExpiryMs(token: string): number | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(base64UrlToString(parts[1])) as { exp?: unknown };
    if (typeof payload.exp === 'number' && Number.isFinite(payload.exp)) {
      return payload.exp * 1000;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Checks whether the current URL contains an OIDC redirect callback, consumes
 * and deletes the transient PKCE sessionStorage entry, exchanges the code, and
 * returns the selected token purely in memory.
 */
export async function consumeOidcCallback(
  config: PortalConfig,
  search: string = window.location.search,
): Promise<OidcCallbackResult | null> {
  const params = new URLSearchParams(search);
  const code = params.get('code');
  const state = params.get('state');
  const oidcError = params.get('error');
  const oidcErrorDesc = params.get('error_description');

  if (!code && !oidcError) {
    return null;
  }

  cleanOidcQueryParams();
  const pending = readAndClearPendingState();

  if (oidcError) {
    throw new Error(oidcErrorDesc || `OIDC sign-in failed: ${oidcError}`);
  }
  if (!pending) {
    throw new Error('Missing or expired OIDC PKCE state; please try signing in again.');
  }
  if (!state || !constantTimeEqual(state, pending.state)) {
    throw new Error('OIDC state mismatch; possible CSRF attempt rejected.');
  }

  const discovery = await discoverOidc(config.oidcIssuer);
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: config.oidcClientId,
    code: code as string,
    redirect_uri: resolveRedirectUri(config),
    code_verifier: pending.code_verifier,
  });

  const tokenResp = await fetch(discovery.token_endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
    credentials: 'omit',
  });

  if (!tokenResp.ok) {
    throw new Error(`OIDC token exchange failed (${tokenResp.status})`);
  }

  const tokenJson = (await tokenResp.json()) as Record<string, unknown>;
  const field = config.oidcTokenField;
  const selectedToken = tokenJson[field];
  if (typeof selectedToken !== 'string' || !selectedToken.trim()) {
    throw new Error(`OIDC token response did not include a valid "${field}"`);
  }

  const expiresIn = tokenJson.expires_in;
  const expiresAt =
    typeof expiresIn === 'number' && Number.isFinite(expiresIn)
      ? Date.now() + expiresIn * 1000
      : extractJwtExpiryMs(selectedToken);

  return {
    token: selectedToken.trim(),
    namespace: pending.return_namespace,
    expiresAt,
  };
}
