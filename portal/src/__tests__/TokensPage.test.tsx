import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useEffect } from 'react';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import type { Policy, ServiceTokenMetadata } from '../api/types';
import { TokensPage } from '../pages/TokensPage';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const POLICY_A: Policy = {
  id: '00000000-0000-0000-0000-000000000201',
  namespace_id: '00000000-0000-0000-0000-000000000001',
  name: 'payments-encrypt',
  rules: [
    { effect: 'Allow', key_spec_pattern: 'payments-*', actions: ['Encrypt'] },
  ],
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z',
};

const EXISTING_TOKEN: ServiceTokenMetadata = {
  id: '00000000-0000-0000-0000-000000000401',
  namespace_id: '00000000-0000-0000-0000-000000000001',
  name: 'checkout-worker',
  policy_ids: [POLICY_A.id],
  created_by: 'bootstrap-admin',
  created_at: '2026-12-01T10:00:00Z',
  expires_at: '2099-12-31T23:59:59Z',
  revoked_at: null,
};

function renderTokens() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  function AutoAuth() {
    const { completeOidcLogin } = useAuth();
    useEffect(() => {
      completeOidcLogin('session-token-for-test', 'default');
    }, [completeOidcLogin]);
    return null;
  }

  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <AutoAuth />
        <TokensPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('TokensPage', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    window.__PORTAL_CONFIG__ = {
      brandName: 'AcmeVault',
      tokenPrefix: 'av_tok_',
    };
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    delete window.__PORTAL_CONFIG__;
    vi.unstubAllGlobals();
  });

  it('lists token metadata, mints a scoped token with SecretReveal acknowledgment, wipes token on close, revokes, and writes zero browser storage', async () => {
    const user = userEvent.setup();
    const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const mintedSecret = 'av_tok_ephemeral_secret_value_12345';
    let tokens: ServiceTokenMetadata[] = [EXISTING_TOKEN];
    let capturedCreateBody: unknown = null;
    let revokeCalled = false;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/policies')) {
        return Promise.resolve(
          jsonResponse({ items: [POLICY_A], total: 1, next_offset: null }),
        );
      }
      if (url.includes('/v1/namespaces/default/tokens?') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(
          jsonResponse({ items: tokens, total: tokens.length, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/tokens') && init?.method === 'POST') {
        capturedCreateBody = JSON.parse(String(init.body));
        const createdMeta: ServiceTokenMetadata = {
          id: '00000000-0000-0000-0000-000000000402',
          namespace_id: '00000000-0000-0000-0000-000000000001',
          name: 'billing-job',
          policy_ids: [POLICY_A.id],
          created_by: 'bootstrap-admin',
          created_at: '2026-12-20T12:00:00Z',
          expires_at: '2099-12-20T14:00:00Z',
          revoked_at: null,
        };
        tokens = [...tokens, createdMeta];
        return Promise.resolve(
          jsonResponse({ token: mintedSecret, metadata: createdMeta }, 201),
        );
      }
      if (
        url.endsWith('/v1/namespaces/default/tokens/00000000-0000-0000-0000-000000000401') &&
        init?.method === 'DELETE'
      ) {
        revokeCalled = true;
        tokens = tokens.map((t) =>
          t.id === EXISTING_TOKEN.id
            ? { ...t, revoked_at: '2026-12-20T13:00:00Z' }
            : t,
        );
        return Promise.resolve(jsonResponse({ revoked: true }));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderTokens();

    expect(await screen.findByText('checkout-worker')).toBeInTheDocument();
    expect(await screen.findByText('payments-encrypt')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('token_hash');

    // Mint scoped token
    await user.click(screen.getByRole('button', { name: /mint scoped token/i }));
    const mintDialog = screen.getByRole('dialog', { name: /mint scoped token/i });
    expect(within(mintDialog).getByText(/av_tok_/i)).toBeInTheDocument();

    await user.type(within(mintDialog).getByLabelText(/token name/i), 'billing-job');
    await user.click(within(mintDialog).getByRole('button', { name: '8h' }));
    await user.click(within(mintDialog).getByLabelText(/payments-encrypt/i));
    await user.click(within(mintDialog).getByRole('button', { name: /^mint token$/i }));

    expect(capturedCreateBody).toEqual({
      name: 'billing-job',
      policy_ids: [POLICY_A.id],
      ttl_secs: 28800,
    });

    // SecretReveal dialog opens with token masked until explicitly revealed
    const revealDialog = await screen.findByRole('dialog', {
      name: /scoped token minted/i,
    });
    expect(within(revealDialog).getByText(/prefix: av_tok_/i)).toBeInTheDocument();
    expect(screen.queryByText(mintedSecret)).not.toBeInTheDocument();

    const closeBtn = within(revealDialog).getByRole('button', {
      name: /clear & close/i,
    });
    expect(closeBtn).toBeDisabled();

    await user.click(
      within(revealDialog).getByRole('button', { name: /reveal scoped token/i }),
    );
    expect(within(revealDialog).getByText(mintedSecret)).toBeInTheDocument();

    await user.click(within(revealDialog).getByRole('checkbox'));
    expect(closeBtn).toBeEnabled();
    await user.click(closeBtn);

    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /scoped token minted/i })).not.toBeInTheDocument();
    });
    // Raw token wiped completely from DOM and never written to storage or console
    expect(document.body.textContent).not.toContain(mintedSecret);
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(consoleSpy).not.toHaveBeenCalled();
    consoleSpy.mockRestore();

    // Revoke existing token with confirmation
    await user.click(screen.getByRole('button', { name: /revoke token checkout-worker/i }));
    const confirmDialog = screen.getByRole('dialog', {
      name: /revoke token "checkout-worker"/i,
    });
    await user.click(within(confirmDialog).getByRole('button', { name: /^revoke token$/i }));

    await waitFor(() => {
      expect(revokeCalled).toBe(true);
    });
    expect(await screen.findByText('Revoked')).toBeInTheDocument();
  });

  it('falls back to manual comma-separated policy UUID input when listPolicies returns 403', async () => {
    const user = userEvent.setup();
    let capturedCreateBody: unknown = null;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/policies')) {
        return Promise.resolve(
          jsonResponse(
            { error: { code: 'PERMISSION_DENIED', message: 'missing PolicyAdmin' } },
            403,
          ),
        );
      }
      if (url.includes('/v1/namespaces/default/tokens?') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(
          jsonResponse({ items: [], total: 0, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/tokens') && init?.method === 'POST') {
        capturedCreateBody = JSON.parse(String(init.body));
        return Promise.resolve(
          jsonResponse(
            {
              token: 'av_tok_manual_uuid_test',
              metadata: {
                ...EXISTING_TOKEN,
                name: 'manual-token',
                policy_ids: [POLICY_A.id],
              },
            },
            201,
          ),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderTokens();

    await screen.findByText(/no service tokens in this namespace/i);
    await user.click(screen.getAllByRole('button', { name: /mint scoped token/i })[0]);

    const mintDialog = screen.getByRole('dialog', { name: /mint scoped token/i });
    expect(
      await within(mintDialog).findByText(/unable to list policies \(403 forbidden\)/i),
    ).toBeInTheDocument();

    await user.type(within(mintDialog).getByLabelText(/token name/i), 'manual-token');
    await user.type(
      within(mintDialog).getByLabelText(/policy uuids/i),
      `${POLICY_A.id}, ${POLICY_A.id}`,
    );
    await user.click(within(mintDialog).getByRole('button', { name: /^mint token$/i }));

    await waitFor(() => {
      expect(capturedCreateBody).toEqual({
        name: 'manual-token',
        policy_ids: [POLICY_A.id],
        ttl_secs: 3600,
      });
    });
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('displays graceful 403 permission-denied state when listing tokens is forbidden', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(
        jsonResponse(
          { error: { code: 'PERMISSION_DENIED', message: 'missing TokenAdmin' } },
          403,
        ),
      ),
    );

    renderTokens();

    expect(await screen.findByText(/permission denied/i)).toBeInTheDocument();
    expect(screen.getByText(/token management restricted/i)).toBeInTheDocument();
  });

  it('displays the originating namespace in SecretReveal when namespace switches mid-flight during mint', async () => {
    const user = userEvent.setup();
    let resolveCreate!: (value: Response) => void;
    let switchNamespace!: (ns: string) => void;

    function NamespaceSwitchHelper() {
      const { completeOidcLogin, setNamespace } = useAuth();
      useEffect(() => {
        completeOidcLogin('session-token-for-test', 'payments');
        switchNamespace = setNamespace;
      }, [completeOidcLogin, setNamespace]);
      return null;
    }

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/policies')) {
        return Promise.resolve(
          jsonResponse({ items: [POLICY_A], total: 1, next_offset: null }),
        );
      }
      if (url.includes('/tokens?') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(
          jsonResponse({ items: [], total: 0, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/payments/tokens') && init?.method === 'POST') {
        return new Promise<Response>((resolve) => {
          resolveCreate = resolve;
        });
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <NamespaceSwitchHelper />
          <TokensPage />
        </AuthProvider>
      </QueryClientProvider>,
    );

    await screen.findByText(/no service tokens in this namespace/i);
    await user.click(screen.getAllByRole('button', { name: /mint scoped token/i })[0]);
    const mintDialog = screen.getByRole('dialog', { name: /mint scoped token/i });

    await user.type(within(mintDialog).getByLabelText(/token name/i), 'race-token');
    await user.click(within(mintDialog).getByLabelText(/payments-encrypt/i));
    await user.click(within(mintDialog).getByRole('button', { name: /^mint token$/i }));

    // Switch namespace while createToken is still in flight
    await waitFor(() => {
      expect(resolveCreate).toBeDefined();
    });
    act(() => {
      switchNamespace('billing');
    });
    await waitFor(() => {
      expect(screen.getByText('billing')).toBeInTheDocument();
    });

    // Now resolve the payments token creation
    await act(async () => {
      resolveCreate(
        jsonResponse(
          {
            token: 'av_tok_race_secret',
            metadata: {
              ...EXISTING_TOKEN,
              id: '00000000-0000-0000-0000-000000000499',
              name: 'race-token',
            },
          },
          201,
        ),
      );
    });

    const revealDialog = await screen.findByRole('dialog', {
      name: /scoped token minted/i,
    });
    expect(
      within(revealDialog).getByText(/in namespace "payments"/i),
    ).toBeInTheDocument();
  });
});
