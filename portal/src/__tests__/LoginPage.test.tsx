import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { StrictMode, useEffect } from 'react';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import { OIDC_PKCE_STORAGE_KEY } from '../auth/oidc';
import { LoginPage } from '../pages/LoginPage';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function unsealedStatus(generation = 2) {
  return {
    state: 'Unsealed',
    seal_type: 'shamir',
    threshold: 3,
    shares: 5,
    progress: 3,
    generation,
  };
}

function renderLogin(options?: {
  onSuccess?: () => void;
  onOpenClusterLifecycle?: () => void;
  expiredReason?: string;
}) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  function ExpiredTrigger() {
    const { signOut } = useAuth();
    useEffect(() => {
      if (options?.expiredReason) {
        signOut(options.expiredReason);
      }
    }, [signOut]);
    return null;
  }

  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <ExpiredTrigger />
        <LoginPage
          onSuccess={options?.onSuccess}
          onOpenClusterLifecycle={options?.onOpenClusterLifecycle}
        />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('LoginPage', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    delete window.__PORTAL_CONFIG__;
    window.history.replaceState(null, '', '/');
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    delete window.__PORTAL_CONFIG__;
    vi.unstubAllGlobals();
  });

  it('renders custom brand config and hides OIDC button when disabled', async () => {
    window.__PORTAL_CONFIG__ = {
      brandName: 'AcmeVault',
      brandTagline: 'Zero-Trust Key Console',
      tokenPrefix: 'av_tok_',
      oidcEnabled: false,
    };

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(jsonResponse(unsealedStatus()));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 3,
            new_shares: 5,
            new_threshold: 3,
            generation: 2,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderLogin();

    expect(screen.getByRole('heading', { name: 'AcmeVault' })).toBeInTheDocument();
    expect(screen.getByText('Zero-Trust Key Console')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('av_tok_...')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /sign in with oidc/i }),
    ).not.toBeInTheDocument();
  });

  it('shows OIDC button when enabled and consumes PKCE callback on mount', async () => {
    window.__PORTAL_CONFIG__ = {
      oidcEnabled: true,
      oidcIssuer: 'https://idp.example.com',
      oidcClientId: 'portal-client',
      oidcTokenField: 'access_token',
    };
    window.sessionStorage.setItem(
      OIDC_PKCE_STORAGE_KEY,
      JSON.stringify({
        code_verifier: 'verifier-123',
        state: 'state-xyz',
        return_namespace: 'security',
      }),
    );
    window.history.replaceState(null, '', '/?code=auth-code-1&state=state-xyz');

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return Promise.resolve(
          jsonResponse({
            authorization_endpoint: 'https://idp.example.com/authorize',
            token_endpoint: 'https://idp.example.com/token',
          }),
        );
      }
      if (url === 'https://idp.example.com/token') {
        return Promise.resolve(
          jsonResponse({
            access_token: 'oidc.jwt.token',
            expires_in: 3600,
          }),
        );
      }
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(jsonResponse(unsealedStatus()));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 3,
            new_shares: 5,
            new_threshold: 3,
            generation: 2,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    const onSuccess = vi.fn();
    renderLogin({ onSuccess });

    expect(
      screen.getByRole('button', { name: /sign in with oidc/i }),
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledTimes(1);
    });
    expect(window.sessionStorage.getItem(OIDC_PKCE_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.length).toBe(0);
    expect(window.location.search).toBe('');
  });

  it('logs in with scoped token and keeps zero browser storage writes', async () => {
    const user = userEvent.setup();
    const onSuccess = vi.fn();

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(jsonResponse(unsealedStatus()));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 3,
            new_shares: 5,
            new_threshold: 3,
            generation: 2,
          }),
        );
      }
      if (url.includes('/v1/namespaces/payments/keys?limit=1')) {
        return Promise.resolve(jsonResponse({ items: [], total: 0, next_offset: null }));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderLogin({ onSuccess });

    await user.type(screen.getByLabelText(/scoped token/i), 'tc_tok_valid_123');
    const nsInput = screen.getByLabelText(/namespace/i);
    await user.clear(nsInput);
    await user.type(nsInput, 'payments');
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));

    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledTimes(1);
    });
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('displays 401 error and session-expired banner', async () => {
    const user = userEvent.setup();

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(jsonResponse(unsealedStatus()));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 3,
            new_shares: 5,
            new_threshold: 3,
            generation: 2,
          }),
        );
      }
      if (url.includes('/v1/namespaces/default/keys?limit=1')) {
        return Promise.resolve(
          jsonResponse(
            { error: { code: 'UNAUTHENTICATED', message: 'invalid token' } },
            401,
          ),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderLogin({ expiredReason: 'Your session expired. Please sign in again.' });

    expect(
      await screen.findByText('Your session expired. Please sign in again.'),
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/scoped token/i), 'tc_tok_bad');
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));

    expect(
      await screen.findByText(/authentication failed/i),
    ).toBeInTheDocument();
  });

  it('shows Init quick action when Uninitialized and Unseal when Sealed', async () => {
    const user = userEvent.setup();
    const onOpenLifecycle = vi.fn();

    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        state: 'Uninitialized',
        seal_type: 'shamir',
        threshold: null,
        shares: null,
        progress: 0,
        generation: 0,
      }),
    );

    const { unmount } = renderLogin({ onOpenClusterLifecycle: onOpenLifecycle });
    const initBtn = await screen.findByRole('button', {
      name: /initialize cluster/i,
    });
    await user.click(initBtn);
    expect(onOpenLifecycle).toHaveBeenCalledTimes(1);
    unmount();

    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        state: 'Sealed',
        seal_type: 'shamir',
        threshold: 3,
        shares: 5,
        progress: 1,
        generation: 1,
      }),
    );

    renderLogin({ onOpenClusterLifecycle: onOpenLifecycle });
    expect(
      await screen.findByRole('button', { name: /unseal cluster/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('1 / 3')).toBeInTheDocument();
  });

  it('shows Join In-Flight Rekey when rekey status is active', async () => {
    const user = userEvent.setup();

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(jsonResponse(unsealedStatus()));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: true,
            progress: 1,
            required_threshold: 3,
            new_shares: 5,
            new_threshold: 3,
            generation: 2,
          }),
        );
      }
      if (url.endsWith('/v1/sys/rekey/update') && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse({
            complete: false,
            status: {
              active: true,
              progress: 2,
              required_threshold: 3,
              new_shares: 5,
              new_threshold: 3,
              generation: 2,
            },
            shares: null,
            audit_warning: null,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderLogin();

    const joinBtn = await screen.findByRole('button', {
      name: /join in-flight rekey/i,
    });
    await user.click(joinBtn);

    await user.type(screen.getByLabelText(/^rekey nonce$/i), 'nonce-abc');
    await user.type(screen.getByLabelText(/^unseal share$/i), 'c2hhcmUy');
    await user.click(screen.getByRole('button', { name: /submit rekey share/i }));

    expect(await screen.findByText(/share accepted \(2 \/ 3\)/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^unseal share$/i)).toHaveValue('');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('keeps OIDC button enabled under StrictMode when no callback params are present', async () => {
    window.__PORTAL_CONFIG__ = {
      oidcEnabled: true,
      oidcIssuer: 'https://idp.example.com',
      oidcClientId: 'portal-client',
    };

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(jsonResponse(unsealedStatus()));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 3,
            new_shares: 5,
            new_threshold: 3,
            generation: 2,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <StrictMode>
        <QueryClientProvider client={queryClient}>
          <AuthProvider>
            <LoginPage />
          </AuthProvider>
        </QueryClientProvider>
      </StrictMode>,
    );

    const oidcBtn = await screen.findByRole('button', {
      name: /sign in with oidc/i,
    });
    expect(oidcBtn).toBeEnabled();
    expect(oidcBtn).not.toHaveAttribute('aria-busy', 'true');
  });

  it('completes OIDC callback cleanly under StrictMode by reusing the in-flight promise', async () => {
    window.__PORTAL_CONFIG__ = {
      oidcEnabled: true,
      oidcIssuer: 'https://idp.example.com',
      oidcClientId: 'portal-client',
      oidcTokenField: 'access_token',
    };
    window.sessionStorage.setItem(
      OIDC_PKCE_STORAGE_KEY,
      JSON.stringify({
        code_verifier: 'verifier-strict',
        state: 'state-strict',
        return_namespace: 'ops',
      }),
    );
    window.history.replaceState(null, '', '/?code=strict-code&state=state-strict');

    let tokenExchangeCalls = 0;
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return Promise.resolve(
          jsonResponse({
            authorization_endpoint: 'https://idp.example.com/authorize',
            token_endpoint: 'https://idp.example.com/token',
          }),
        );
      }
      if (url === 'https://idp.example.com/token') {
        tokenExchangeCalls += 1;
        return Promise.resolve(
          jsonResponse({
            access_token: 'strict.oidc.jwt',
            expires_in: 3600,
          }),
        );
      }
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(jsonResponse(unsealedStatus()));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 3,
            new_shares: 5,
            new_threshold: 3,
            generation: 2,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    const onSuccess = vi.fn();
    let observedToken: string | undefined;
    let observedNs: string | undefined;
    function SessionSpy() {
      const { session } = useAuth();
      observedToken = session?.token;
      observedNs = session?.namespace;
      return null;
    }

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <StrictMode>
        <QueryClientProvider client={queryClient}>
          <AuthProvider>
            <SessionSpy />
            <LoginPage onSuccess={onSuccess} />
          </AuthProvider>
        </QueryClientProvider>
      </StrictMode>,
    );

    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledTimes(1);
    });
    expect(tokenExchangeCalls).toBe(1);
    expect(observedToken).toBe('strict.oidc.jwt');
    expect(observedNs).toBe('ops');
    expect(window.sessionStorage.getItem(OIDC_PKCE_STORAGE_KEY)).toBeNull();
    expect(window.location.search).toBe('');

    const oidcBtn = screen.getByRole('button', { name: /sign in with oidc/i });
    expect(oidcBtn).toBeEnabled();
    expect(oidcBtn).not.toHaveAttribute('aria-busy', 'true');
  });
});
