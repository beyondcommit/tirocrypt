import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useEffect } from 'react';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import { ClusterPage } from '../pages/ClusterPage';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function textResponse(body: string, status = 200) {
  return new Response(body, {
    status,
    headers: { 'Content-Type': 'text/plain' },
  });
}

function renderCluster(options?: {
  authenticated?: boolean;
  unauthenticatedOnly?: boolean;
}) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  function AutoAuth() {
    const { completeOidcLogin } = useAuth();
    useEffect(() => {
      if (options?.authenticated) {
        completeOidcLogin('tc_tok_admin_session', 'default');
      }
    }, [completeOidcLogin]);
    return null;
  }

  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <AutoAuth />
        <ClusterPage unauthenticatedOnly={options?.unauthenticatedOnly} />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('ClusterPage', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    delete window.__PORTAL_CONFIG__;
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('initializes cluster, requires SecretReveal acknowledgment, and clears secrets on dismiss', async () => {
    const user = userEvent.setup();
    let initialized = false;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(
          jsonResponse(
            initialized
              ? {
                  state: 'Sealed',
                  seal_type: 'shamir',
                  threshold: 2,
                  shares: 3,
                  progress: 0,
                  generation: 1,
                }
              : {
                  state: 'Uninitialized',
                  seal_type: 'shamir',
                  threshold: null,
                  shares: null,
                  progress: 0,
                  generation: 0,
                },
          ),
        );
      }
      if (url.endsWith('/v1/sys/health')) {
        return Promise.resolve(
          jsonResponse(
            {
              status: initialized ? 'sealed' : 'uninitialized',
              seal_state: initialized ? 'Sealed' : 'Uninitialized',
              initialized,
              sealed: true,
            },
            503,
          ),
        );
      }
      if (url.endsWith('/v1/sys/init') && init?.method === 'POST') {
        initialized = true;
        return Promise.resolve(
          jsonResponse({
            shares: ['share-alpha', 'share-beta', 'share-gamma'],
            bootstrap_token: 'tc_tok_bootstrap_secret',
            default_namespace_id: '00000000-0000-0000-0000-000000000001',
            system_admin_policy_id: '00000000-0000-0000-0000-000000000002',
            metadata: {
              seal_type: 'shamir',
              threshold: 2,
              shares: 3,
              generation: 1,
              created_at: '2026-12-20T00:00:00Z',
            },
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderCluster({ unauthenticatedOnly: true });

    const initBtn = await screen.findByRole('button', {
      name: /initialize cluster/i,
    });
    const sharesInput = screen.getByLabelText(/key shares/i);
    const thresholdInput = screen.getByLabelText(/threshold/i);
    await user.clear(sharesInput);
    await user.type(sharesInput, '3');
    await user.clear(thresholdInput);
    await user.type(thresholdInput, '2');
    await user.click(initBtn);

    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    // Secrets must be masked out of DOM until revealed
    expect(screen.queryByText('tc_tok_bootstrap_secret')).not.toBeInTheDocument();

    const doneBtn = screen.getByRole('button', { name: /clear & close/i });
    expect(doneBtn).toBeDisabled();

    await user.click(screen.getByRole('button', { name: /reveal all/i }));
    expect(screen.getByText('tc_tok_bootstrap_secret')).toBeInTheDocument();
    expect(screen.getByText('share-alpha')).toBeInTheDocument();

    await user.click(screen.getByRole('checkbox'));
    expect(doneBtn).toBeEnabled();
    await user.click(doneBtn);

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.body.textContent).not.toContain('tc_tok_bootstrap_secret');
    expect(document.body.textContent).not.toContain('share-alpha');
    expect(await screen.findByRole('heading', { name: /unseal cluster/i })).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('updates unseal progress and clears share input immediately', async () => {
    const user = userEvent.setup();
    let progress = 0;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(
          jsonResponse({
            state: 'Sealed',
            seal_type: 'shamir',
            threshold: 2,
            shares: 3,
            progress,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/v1/sys/health')) {
        return Promise.resolve(
          jsonResponse(
            {
              status: 'sealed',
              seal_state: 'Sealed',
              initialized: true,
              sealed: true,
            },
            503,
          ),
        );
      }
      if (url.endsWith('/v1/sys/unseal') && init?.method === 'POST') {
        progress = 1;
        return Promise.resolve(
          jsonResponse({
            sealed: true,
            threshold: 2,
            progress: 1,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderCluster({ unauthenticatedOnly: true });

    const shareInput = await screen.findByLabelText(/^unseal share$/i);
    await user.type(shareInput, 'c2hhcmUtMQ==');
    await user.click(screen.getByRole('button', { name: /submit unseal share/i }));

    expect(await screen.findByText(/share accepted \(1 \/ 2\)/i)).toBeInTheDocument();
    expect(shareInput).toHaveValue('');
    expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '1');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('requires exact typed "SEAL" before enabling emergency seal and hides KPI strip on /metrics 404', async () => {
    const user = userEvent.setup();
    let sealCalled = false;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(
          jsonResponse({
            state: sealCalled ? 'Sealed' : 'Unsealed',
            seal_type: 'shamir',
            threshold: 2,
            shares: 3,
            progress: sealCalled ? 0 : 2,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/v1/sys/health')) {
        return Promise.resolve(
          jsonResponse({
            status: sealCalled ? 'sealed' : 'ok',
            seal_state: sealCalled ? 'Sealed' : 'Unsealed',
            initialized: true,
            sealed: sealCalled,
          }),
        );
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 2,
            new_shares: 3,
            new_threshold: 2,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/metrics')) {
        return Promise.resolve(textResponse('not found', 404));
      }
      if (url.endsWith('/v1/sys/seal') && init?.method === 'POST') {
        sealCalled = true;
        return Promise.resolve(
          jsonResponse({ sealed: true, audit_warning: null }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderCluster({ authenticated: true });

    const sealBtn = await screen.findByRole('button', { name: /^seal cluster$/i });
    expect(screen.queryByText(/live telemetry/i)).not.toBeInTheDocument();

    await user.click(sealBtn);
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toBeInTheDocument();

    const confirmBtn = screen
      .getAllByRole('button', { name: /^seal cluster$/i })
      .find((btn) => dialog.contains(btn))!;
    expect(confirmBtn).toBeDisabled();

    const confirmInput = screen.getByPlaceholderText('SEAL');
    await user.type(confirmInput, 'seal');
    expect(confirmBtn).toBeDisabled();

    await user.clear(confirmInput);
    await user.type(confirmInput, 'SEAL');
    expect(confirmBtn).toBeEnabled();

    await user.click(confirmBtn);
    await waitFor(() => {
      expect(sealCalled).toBe(true);
    });
    expect(await screen.findByRole('heading', { name: /unseal cluster/i })).toBeInTheDocument();
  });

  it('runs full rekey wizard, shows new_shares and audit_warning, and renders Prometheus KPI strip', async () => {
    const user = userEvent.setup();
    let rekeyActive = false;
    let rekeyProgress = 0;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(
          jsonResponse({
            state: 'Unsealed',
            seal_type: 'shamir',
            threshold: 2,
            shares: 3,
            progress: 2,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/v1/sys/health')) {
        return Promise.resolve(
          jsonResponse({
            status: 'ok',
            seal_state: 'Unsealed',
            initialized: true,
            sealed: false,
          }),
        );
      }
      if (url.endsWith('/metrics')) {
        return Promise.resolve(
          textResponse(
            [
              'tirocrypt_requests_total{op="encrypt",outcome="ok"} 42',
              'tirocrypt_requests_total{op="decrypt",outcome="error"} 3',
              'tirocrypt_cache_hits_total 90',
              'tirocrypt_cache_misses_total 10',
              'tirocrypt_rate_limited_total{tier="general"} 2',
            ].join('\n'),
          ),
        );
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: rekeyActive,
            progress: rekeyProgress,
            required_threshold: 2,
            new_shares: 3,
            new_threshold: 2,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/v1/sys/rekey/init') && init?.method === 'POST') {
        rekeyActive = true;
        rekeyProgress = 0;
        return Promise.resolve(
          jsonResponse({
            nonce: 'rekey-nonce-secret',
            status: {
              active: true,
              progress: 0,
              required_threshold: 2,
              new_shares: 3,
              new_threshold: 2,
              generation: 1,
            },
          }),
        );
      }
      if (url.endsWith('/v1/sys/rekey/update') && init?.method === 'POST') {
        rekeyActive = false;
        rekeyProgress = 2;
        return Promise.resolve(
          jsonResponse({
            complete: true,
            status: {
              active: false,
              progress: 0,
              required_threshold: 2,
              new_shares: 3,
              new_threshold: 2,
              generation: 2,
            },
            shares: ['new-share-1', 'new-share-2', 'new-share-3'],
            audit_warning: 'Audit sink write failed after root key rotation.',
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderCluster({ authenticated: true });

    expect(await screen.findByText(/live telemetry/i)).toBeInTheDocument();
    expect(screen.getByText('45')).toBeInTheDocument();
    expect(screen.getByText('90.0%')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /start rekey/i }));

    const nonceInput = await screen.findByLabelText(/^rekey nonce$/i);
    expect(nonceInput).toHaveValue('rekey-nonce-secret');
    expect(nonceInput).toHaveAttribute('type', 'password');

    await user.type(screen.getByLabelText(/^unseal share$/i), 'final-share');
    await user.click(screen.getByRole('button', { name: /submit rekey share/i }));

    expect(
      await screen.findByRole('heading', { name: /rekey complete/i }),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText('Audit sink write failed after root key rotation.')
        .length,
    ).toBeGreaterThanOrEqual(1);

    await user.click(screen.getByRole('button', { name: /reveal all/i }));
    expect(screen.getByText('new-share-1')).toBeInTheDocument();

    const doneBtn = screen.getByRole('button', { name: /clear & close/i });
    expect(doneBtn).toBeDisabled();
    await user.click(screen.getByRole('checkbox'));
    await user.click(doneBtn);

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.body.textContent).not.toContain('new-share-1');
    expect(
      screen.getByText('Audit sink write failed after root key rotation.'),
    ).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('clears stale activeNonce when rekey status externally transitions to inactive', async () => {
    const user = userEvent.setup();
    let rekeyActive = false;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(
          jsonResponse({
            state: 'Unsealed',
            seal_type: 'shamir',
            threshold: 2,
            shares: 3,
            progress: 2,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/v1/sys/health')) {
        return Promise.resolve(
          jsonResponse({
            status: 'ok',
            seal_state: 'Unsealed',
            initialized: true,
            sealed: false,
          }),
        );
      }
      if (url.endsWith('/metrics')) {
        return Promise.resolve(textResponse('', 404));
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: rekeyActive,
            progress: 0,
            required_threshold: 2,
            new_shares: 3,
            new_threshold: 2,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/v1/sys/rekey/init') && init?.method === 'POST') {
        rekeyActive = true;
        return Promise.resolve(
          jsonResponse({
            nonce: 'stale-nonce-123',
            status: {
              active: true,
              progress: 0,
              required_threshold: 2,
              new_shares: 3,
              new_threshold: 2,
              generation: 1,
            },
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderCluster({ authenticated: true });

    await user.click(await screen.findByRole('button', { name: /start rekey/i }));
    const nonceInput = await screen.findByLabelText(/^rekey nonce$/i);
    expect(nonceInput).toHaveValue('stale-nonce-123');

    // Simulate external cancellation observed on refresh
    rekeyActive = false;
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    await screen.findByRole('button', { name: /start rekey/i });

    // Simulate a new rekey started externally by another operator
    rekeyActive = true;
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    const freshNonceInput = await screen.findByLabelText(/^rekey nonce$/i);
    expect(freshNonceInput).toHaveValue('');
  });

  it('shows Shamir Recovery Shares labels, auto_unseal_warning, and seal_type badge when auto-unseal is enabled', async () => {
    const user = userEvent.setup();
    let initialized = false;
    let state: 'Uninitialized' | 'Sealed' | 'Unsealed' = 'Uninitialized';
    let autoUnsealCalls = 0;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/sys/seal-status')) {
        return Promise.resolve(
          jsonResponse({
            state,
            seal_type: 'pkcs11_uds',
            threshold: initialized ? 2 : null,
            shares: initialized ? 3 : null,
            progress: state === 'Unsealed' ? 2 : 0,
            generation: initialized ? 1 : 0,
            auto_unseal_enabled: true,
          }),
        );
      }
      if (url.endsWith('/v1/sys/health')) {
        return Promise.resolve(
          jsonResponse(
            {
              status: state === 'Unsealed' ? 'ok' : 'sealed',
              seal_state: state,
              initialized,
              sealed: state !== 'Unsealed',
            },
            state === 'Unsealed' ? 200 : 503,
          ),
        );
      }
      if (url.endsWith('/v1/sys/rekey/status')) {
        return Promise.resolve(
          jsonResponse({
            active: false,
            progress: 0,
            required_threshold: 2,
            new_shares: 3,
            new_threshold: 2,
            generation: 1,
          }),
        );
      }
      if (url.endsWith('/metrics')) {
        return Promise.resolve(textResponse('', 404));
      }
      if (url.endsWith('/v1/sys/init') && init?.method === 'POST') {
        initialized = true;
        state = 'Sealed';
        return Promise.resolve(
          jsonResponse({
            shares: ['rec-1', 'rec-2', 'rec-3'],
            bootstrap_token: 'tc_tok_auto_bootstrap',
            default_namespace_id: '00000000-0000-0000-0000-000000000001',
            system_admin_policy_id: '00000000-0000-0000-0000-000000000002',
            metadata: {
              seal_type: 'pkcs11_uds',
              threshold: 2,
              shares: 3,
              generation: 1,
              created_at: '2026-12-20T00:00:00Z',
            },
            auto_unseal_warning:
              'Post-init auto-unseal failed; cluster remains sealed.',
          }),
        );
      }
      if (url.endsWith('/v1/sys/unseal/auto') && init?.method === 'POST') {
        autoUnsealCalls += 1;
        if (autoUnsealCalls === 1) {
          return Promise.resolve(
            jsonResponse(
              {
                error: {
                  code: 'INTERNAL',
                  message: 'external wrapper unavailable',
                },
              },
              500,
            ),
          );
        }
        state = 'Unsealed';
        return Promise.resolve(
          jsonResponse({
            state: 'Unsealed',
            seal_type: 'pkcs11_uds',
            threshold: 2,
            shares: 3,
            progress: 2,
            generation: 1,
            auto_unseal_enabled: true,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderCluster({ authenticated: true });

    expect(
      await screen.findByLabelText(/shamir recovery shares/i),
    ).toBeInTheDocument();
    expect(screen.getByText('pkcs11_uds')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /initialize cluster/i }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(
      screen.getAllByText('Post-init auto-unseal failed; cluster remains sealed.')
        .length,
    ).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Shamir Recovery Share 1')).toBeInTheDocument();

    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: /clear & close/i }));

    // Warning remains visible after closing SecretReveal, and Sealed UI offers Retry Auto-Unseal.
    expect(
      await screen.findByText(
        'Post-init auto-unseal failed; cluster remains sealed.',
      ),
    ).toBeInTheDocument();
    expect(
      await screen.findByLabelText(/^shamir recovery share$/i),
    ).toBeInTheDocument();

    const retryBtn = screen.getByRole('button', { name: /retry auto-unseal/i });
    await user.click(retryBtn);
    expect(
      await screen.findByText('external wrapper unavailable'),
    ).toBeInTheDocument();
    expect(autoUnsealCalls).toBe(1);

    await user.click(retryBtn);
    await waitFor(() => {
      expect(autoUnsealCalls).toBe(2);
    });
    expect(
      await screen.findByRole('button', { name: /^seal cluster$/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('pkcs11_uds')).toBeInTheDocument();
    expect(
      screen.getByText(/rotate the shamir recovery shares/i),
    ).toBeInTheDocument();
  });
});
