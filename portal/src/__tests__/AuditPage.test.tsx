import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useEffect } from 'react';
import fixtureJsonl from './fixtures/audit-sample.jsonl?raw';
import fixturePubkey from './fixtures/audit-pubkey.txt?raw';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import type { AuditEvent } from '../api/types';
import { resetEd25519SupportCache } from '../audit/verifyChain';
import { AuditPage } from '../pages/AuditPage';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderAuditPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  function AutoAuth() {
    const { completeOidcLogin } = useAuth();
    useEffect(() => {
      completeOidcLogin('tc_tok_audit_reader', 'default');
    }, [completeOidcLogin]);
    return null;
  }

  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <AutoAuth />
        <AuditPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_EVENTS: AuditEvent[] = (
  fixtureJsonl
    .trim()
    .split('\n')
    .slice(2, 6)
    .map((line) => JSON.parse(line) as AuditEvent)
);

describe('AuditPage', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    resetEd25519SupportCache();
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    resetEd25519SupportCache();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('filters online audit events with RFC3339 timestamps and expands formatted JSON details', async () => {
    const user = userEvent.setup();
    const capturedUrls: string[] = [];

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      capturedUrls.push(url);
      if (url.includes('/v1/namespaces/default/audit')) {
        const parsed = new URL(url, 'http://localhost');
        const actionFilter = parsed.searchParams.get('action');
        const filtered = actionFilter
          ? SAMPLE_EVENTS.filter((e) => e.action === actionFilter)
          : SAMPLE_EVENTS;
        return Promise.resolve(
          jsonResponse({
            events: filtered,
            total: filtered.length,
            offset: 0,
            limit: 25,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderAuditPage();

    expect(await screen.findByText('policy.create')).toBeInTheDocument();
    expect(screen.getByText('token.create')).toBeInTheDocument();

    // Expand the token.create row (which has details)
    const tokenEvent = SAMPLE_EVENTS.find((e) => e.action === 'token.create')!;
    const expandBtn = screen.getByRole('button', {
      name: new RegExp(`Toggle details for event ${tokenEvent.event_id}`, 'i'),
    });
    await user.click(expandBtn);

    expect(expandBtn).toHaveAttribute('aria-expanded', 'true');
    const pre = document.querySelector('pre');
    expect(pre).not.toBeNull();
    expect(pre?.textContent).toContain('"details"');
    expect(pre?.textContent).toContain('"aad_sha256"');
    expect(pre?.textContent).toContain('"prev_hash"');
    expect(pre?.textContent).toContain('"event_hash"');
    expect(pre?.textContent).toContain('"signature"');
    expect(pre?.textContent).toContain(tokenEvent.event_hash);

    // Apply filters
    await user.type(screen.getByLabelText(/^Action$/i), 'token.create');
    await user.type(screen.getByLabelText(/^Key Spec$/i), 'app-key');
    await user.type(
      screen.getByLabelText(/^From \(RFC3339\)$/i),
      '2026-12-20T15:00:00Z',
    );
    await user.type(
      screen.getByLabelText(/^To \(RFC3339\)$/i),
      '2026-12-20T16:00:00Z',
    );
    await user.click(screen.getByRole('button', { name: /apply filters/i }));

    await waitFor(() => {
      const last = capturedUrls[capturedUrls.length - 1];
      expect(last).toContain('action=token.create');
      expect(last).toContain('key_spec=app-key');
      expect(last).toContain('from=2026-12-20T15%3A00%3A00Z');
      expect(last).toContain('to=2026-12-20T16%3A00%3A00Z');
    });
  });

  it('shows a graceful info banner when server returns 400 for a non-queryable audit sink', async () => {
    const user = userEvent.setup();

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/audit')) {
        return Promise.resolve(
          jsonResponse(
            {
              error: {
                code: 'INVALID_INPUT',
                message: 'configured audit sink does not support queries',
              },
            },
            400,
          ),
        );
      }
      if (url.endsWith('/v1/sys/audit-pubkey')) {
        return Promise.resolve(
          jsonResponse({
            algorithm: 'Ed25519',
            public_key: fixturePubkey.trim(),
            public_key_hex: 'ce1094909de6a469a08fa2e2f069b8db56a18bfb69555fef7d123b2aad4e6d52',
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderAuditPage();

    expect(
      await screen.findByText(/online audit querying is not enabled/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/configured audit sink does not support queries/i),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: /open offline verifier/i }),
    );
    expect(
      screen.getByRole('tab', { name: /offline verifier/i }),
    ).toHaveAttribute('aria-selected', 'true');
  });

  it('verifies real Rust fixture JSONL in Offline Verifier and reports exact failing line on tamper', async () => {
    const user = userEvent.setup();

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/audit')) {
        return Promise.resolve(
          jsonResponse({ events: [], total: 0, offset: 0, limit: 25 }),
        );
      }
      if (url.endsWith('/v1/sys/audit-pubkey')) {
        return Promise.resolve(
          jsonResponse({
            algorithm: 'Ed25519',
            public_key: fixturePubkey.trim(),
            public_key_hex: 'ce1094909de6a469a08fa2e2f069b8db56a18bfb69555fef7d123b2aad4e6d52',
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderAuditPage();

    await user.click(screen.getByRole('tab', { name: /offline verifier/i }));

    const pubkeyBox = screen.getByLabelText(/ed25519 public key/i);
    await waitFor(() => {
      expect(pubkeyBox).toHaveValue(fixturePubkey.trim());
    });

    const fileInput = screen.getByLabelText(/audit jsonl file/i);
    const validFile = new File([fixtureJsonl], 'audit-sample.jsonl', {
      type: 'application/x-ndjson',
    });
    await user.upload(fileInput, validFile);

    const passAlert = await screen.findByRole('status');
    expect(within(passAlert).getByText(/audit chain verified/i)).toBeInTheDocument();
    expect(
      within(within(passAlert).getByText('Total Lines').closest('div')!).getByText('10'),
    ).toBeInTheDocument();
    expect(
      within(within(passAlert).getByText('Signed Verified').closest('div')!).getByText('6'),
    ).toBeInTheDocument();
    expect(
      within(within(passAlert).getByText('UnsealedPending').closest('div')!).getByText('3'),
    ).toBeInTheDocument();
    expect(
      within(within(passAlert).getByText('Cross-Boot Links').closest('div')!).getByText('1'),
    ).toBeInTheDocument();
    expect(
      within(within(passAlert).getByText('Nodes Verified').closest('div')!).getByText('1'),
    ).toBeInTheDocument();

    // Now upload a tampered fixture at line 4
    const lines = fixtureJsonl.trim().split('\n');
    const tampered = JSON.parse(lines[3]) as AuditEvent;
    tampered.action = 'policy.delete';
    lines[3] = JSON.stringify(tampered);

    const tamperedFile = new File([lines.join('\n')], 'tampered.jsonl', {
      type: 'application/x-ndjson',
    });
    await user.upload(fileInput, tamperedFile);

    const failAlert = await screen.findByRole('alert');
    expect(within(failAlert).getByText(/audit verification failed/i)).toBeInTheDocument();
    expect(within(failAlert).getByText(/line 4/i)).toBeInTheDocument();
    expect(within(failAlert).getByText(/hash mismatch/i)).toBeInTheDocument();
  });

  it('displays CLI warning banner when Web Crypto Ed25519 is unsupported', async () => {
    const user = userEvent.setup();
    resetEd25519SupportCache();
    vi.spyOn(globalThis.crypto.subtle, 'importKey').mockRejectedValue(
      new DOMException('Ed25519 not supported', 'NotSupportedError'),
    );

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/audit')) {
        return Promise.resolve(
          jsonResponse({ events: [], total: 0, offset: 0, limit: 25 }),
        );
      }
      if (url.endsWith('/v1/sys/audit-pubkey')) {
        return Promise.resolve(
          jsonResponse({
            algorithm: 'Ed25519',
            public_key: fixturePubkey.trim(),
            public_key_hex: 'ce109490',
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderAuditPage();
    await user.click(screen.getByRole('tab', { name: /offline verifier/i }));

    expect(
      await screen.findByText(/browser lacks native web crypto ed25519 support/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/tirocrypt-cli audit verify/i),
    ).toBeInTheDocument();
  });

  it('shows permission-denied alert when audit query returns 403', async () => {
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/audit')) {
        return Promise.resolve(
          jsonResponse(
            { error: { code: 'PERMISSION_DENIED', message: 'missing AuditRead' } },
            403,
          ),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderAuditPage();

    expect(await screen.findByText(/audit access restricted/i)).toBeInTheDocument();
  });

  it('cancels in-flight verification when clearing the loaded audit file', async () => {
    const user = userEvent.setup();
    let resolveVerify!: (value: boolean) => void;
    const origVerify = globalThis.crypto.subtle.verify.bind(globalThis.crypto.subtle);
    vi.spyOn(globalThis.crypto.subtle, 'verify').mockImplementation(
      () =>
        new Promise<boolean>((resolve) => {
          resolveVerify = resolve;
        }),
    );

    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/audit')) {
        return Promise.resolve(
          jsonResponse({ events: [], total: 0, offset: 0, limit: 25 }),
        );
      }
      if (url.endsWith('/v1/sys/audit-pubkey')) {
        return Promise.resolve(
          jsonResponse({
            algorithm: 'Ed25519',
            public_key: fixturePubkey.trim(),
            public_key_hex: 'ce109490',
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderAuditPage();
    await user.click(screen.getByRole('tab', { name: /offline verifier/i }));

    const pubkeyBox = screen.getByLabelText(/ed25519 public key/i);
    await waitFor(() => {
      expect(pubkeyBox).toHaveValue(fixturePubkey.trim());
    });

    const fileInput = screen.getByLabelText(/audit jsonl file/i);
    const validFile = new File([fixtureJsonl], 'audit-sample.jsonl', {
      type: 'application/x-ndjson',
    });
    await user.upload(fileInput, validFile);

    expect(
      await screen.findByText(/verifying sha-256 chain/i),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: /clear loaded audit file/i }),
    );
    expect(
      screen.queryByText(/verifying sha-256 chain/i),
    ).not.toBeInTheDocument();

    // Resolving the stale verification promise must not populate a result banner.
    resolveVerify(true);
    await waitFor(() => {
      expect(
        screen.queryByText(/audit chain verified/i),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByText(/verifying sha-256 chain/i),
      ).not.toBeInTheDocument();
    });
    expect(origVerify).toBeDefined();
  });

  it('uses configured cliName in the unsupported Ed25519 banner', async () => {
    const user = userEvent.setup();
    window.__PORTAL_CONFIG__ = { cliName: 'acme-vault-cli' };
    try {
      resetEd25519SupportCache();
      vi.spyOn(globalThis.crypto.subtle, 'importKey').mockRejectedValue(
        new DOMException('Ed25519 not supported', 'NotSupportedError'),
      );

      fetchMock.mockImplementation((input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/v1/namespaces/default/audit')) {
          return Promise.resolve(
            jsonResponse({ events: [], total: 0, offset: 0, limit: 25 }),
          );
        }
        if (url.endsWith('/v1/sys/audit-pubkey')) {
          return Promise.resolve(
            jsonResponse({
              algorithm: 'Ed25519',
              public_key: fixturePubkey.trim(),
              public_key_hex: 'ce109490',
            }),
          );
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      });

      renderAuditPage();
      await user.click(screen.getByRole('tab', { name: /offline verifier/i }));

      expect(
        await screen.findByText(/acme-vault-cli audit verify/i),
      ).toBeInTheDocument();
    } finally {
      delete window.__PORTAL_CONFIG__;
    }
  });
});
