import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  OIDC_PKCE_STORAGE_KEY,
  buildOidcAuthorizationUrl,
  computePkceChallenge,
  consumeOidcCallback,
} from '../auth/oidc';
import { DEFAULT_PORTAL_CONFIG, type PortalConfig } from '../config/brand';

function makeOidcConfig(overrides: Partial<PortalConfig> = {}): PortalConfig {
  return {
    ...DEFAULT_PORTAL_CONFIG,
    oidcEnabled: true,
    oidcIssuer: 'https://idp.example.test',
    oidcClientId: 'tirocrypt-portal',
    oidcAudience: 'https://vault.example.test',
    oidcRedirectUri: 'https://portal.example.test/',
    oidcScopes: 'openid profile email',
    oidcTokenField: 'access_token',
    ...overrides,
  };
}

describe('OIDC PKCE S256 helper', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('computes RFC 7636 S256 challenge using native Web Crypto', async () => {
    // RFC 7636 Appendix B test vector
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await computePkceChallenge(verifier);
    expect(challenge).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('builds authorize URL with S256 challenge, optional audience, and transient sessionStorage state', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          authorization_endpoint: 'https://idp.example.test/oauth2/authorize',
          token_endpoint: 'https://idp.example.test/oauth2/token',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const urlStr = await buildOidcAuthorizationUrl(makeOidcConfig(), 'payments');
    const url = new URL(urlStr);
    expect(url.origin + url.pathname).toBe(
      'https://idp.example.test/oauth2/authorize',
    );
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('client_id')).toBe('tirocrypt-portal');
    expect(url.searchParams.get('redirect_uri')).toBe('https://portal.example.test/');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('audience')).toBe('https://vault.example.test');

    expect(OIDC_PKCE_STORAGE_KEY).toBe('vault_oidc_pkce_state');
    const storedRaw = window.sessionStorage.getItem(OIDC_PKCE_STORAGE_KEY);
    expect(storedRaw).not.toBeNull();
    const stored = JSON.parse(storedRaw!);
    expect(Object.keys(stored).sort()).toEqual([
      'code_verifier',
      'return_namespace',
      'state',
    ]);
    expect(stored.return_namespace).toBe('payments');
    expect(url.searchParams.get('state')).toBe(stored.state);
    expect(url.searchParams.get('code_challenge')).toBe(
      await computePkceChallenge(stored.code_verifier),
    );
    expect(window.localStorage.length).toBe(0);
  });

  it('omits audience when not configured', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          authorization_endpoint: 'https://idp.example.test/auth',
          token_endpoint: 'https://idp.example.test/token',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const url = new URL(
      await buildOidcAuthorizationUrl(makeOidcConfig({ oidcAudience: '' })),
    );
    expect(url.searchParams.has('audience')).toBe(false);
  });

  it('exchanges code, honors oidcTokenField, cleans URL, and wipes sessionStorage without persisting token', async () => {
    window.sessionStorage.setItem(
      OIDC_PKCE_STORAGE_KEY,
      JSON.stringify({
        code_verifier: 'verifier-123',
        state: 'state-xyz',
        return_namespace: 'billing',
      }),
    );
    window.history.replaceState(null, '', '/?code=auth-code-1&state=state-xyz');

    fetchMock
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            authorization_endpoint: 'https://idp.example.test/auth',
            token_endpoint: 'https://idp.example.test/token',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: 'access.jwt.value',
            id_token: 'id.jwt.value',
            expires_in: 300,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    const result = await consumeOidcCallback(
      makeOidcConfig({ oidcTokenField: 'id_token' }),
    );
    expect(result?.token).toBe('id.jwt.value');
    expect(result?.namespace).toBe('billing');
    expect(typeof result?.expiresAt).toBe('number');

    expect(window.sessionStorage.length).toBe(0);
    expect(window.localStorage.length).toBe(0);
    expect(window.location.search).toBe('');

    const tokenCall = fetchMock.mock.calls[1];
    const sentBody = new URLSearchParams(tokenCall[1].body as string);
    expect(sentBody.get('code_verifier')).toBe('verifier-123');
    expect(sentBody.get('code')).toBe('auth-code-1');
  });

  it('wipes transient sessionStorage even on state mismatch', async () => {
    window.sessionStorage.setItem(
      OIDC_PKCE_STORAGE_KEY,
      JSON.stringify({
        code_verifier: 'verifier-123',
        state: 'expected-state',
        return_namespace: 'default',
      }),
    );
    window.history.replaceState(null, '', '/?code=auth-code-1&state=wrong-state');

    await expect(consumeOidcCallback(makeOidcConfig())).rejects.toThrow(/state mismatch/i);
    expect(window.sessionStorage.length).toBe(0);
    expect(window.localStorage.length).toBe(0);
    expect(window.location.search).toBe('');
  });
});
