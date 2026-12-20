import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useEffect } from 'react';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import { KeyUsageBit, type KeySpec, type KeyVersionMetadata } from '../api/types';
import { KeysPage } from '../pages/KeysPage';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeKeySpec(overrides: Partial<KeySpec> = {}): KeySpec {
  return {
    id: '00000000-0000-0000-0000-000000000101',
    namespace_id: '00000000-0000-0000-0000-000000000001',
    name: 'payments-primary',
    algorithm: 'HkdfAes256Gcm',
    algorithm_params: 'None',
    allowed_ops: KeyUsageBit.ALL,
    current_version: 2,
    min_decryption_version: 1,
    require_aad: false,
    max_payload_bytes: 65536,
    rotation_policy: {
      auto_rotate: false,
      interval_secs: null,
      next_rotation_at: null,
    },
    state: 'Active',
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-02T10:00:00Z',
    ...overrides,
  };
}

function renderKeys() {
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
        <KeysPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('KeysPage', () => {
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

  it('creates a key spec with selected algorithm, bitmask, AAD requirement, and auto-rotate interval', async () => {
    const user = userEvent.setup();
    let specs: KeySpec[] = [];
    let capturedCreateBody: Record<string, unknown> | null = null;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/keys') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(
          jsonResponse({ items: specs, total: specs.length, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/keys') && init?.method === 'POST') {
        capturedCreateBody = JSON.parse(String(init.body)) as Record<string, unknown>;
        const created = makeKeySpec({
          name: String(capturedCreateBody.name),
          algorithm: capturedCreateBody.algorithm as KeySpec['algorithm'],
          allowed_ops: capturedCreateBody.allowed_ops as number,
          require_aad: Boolean(capturedCreateBody.require_aad),
          max_payload_bytes: capturedCreateBody.max_payload_bytes as number,
          rotation_policy: capturedCreateBody.rotation_policy as KeySpec['rotation_policy'],
          current_version: 1,
        });
        specs = [created];
        return Promise.resolve(jsonResponse(created, 201));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderKeys();

    await screen.findByText(/no key specs in this namespace/i);
    await user.click(screen.getAllByRole('button', { name: /create key spec/i })[0]);

    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText(/key spec name/i), 'pii-vault');
    await user.selectOptions(within(dialog).getByLabelText(/algorithm/i), 'XChaCha20Poly1305');
    // Uncheck Rewrap (bit 4) and Envelope (bit 8) => ENCRYPT (1) | DECRYPT (2) = 3
    await user.click(within(dialog).getByLabelText(/rewrap/i));
    await user.click(within(dialog).getByLabelText(/envelope/i));
    await user.click(within(dialog).getByLabelText(/require aad/i));
    const maxPayloadInput = within(dialog).getByLabelText(/max payload bytes/i);
    await user.clear(maxPayloadInput);
    await user.type(maxPayloadInput, '32768');
    await user.click(within(dialog).getByLabelText(/enable automatic rotation/i));
    const intervalInput = within(dialog).getByLabelText(/rotation interval/i);
    await user.clear(intervalInput);
    await user.type(intervalInput, '7200');

    await user.click(within(dialog).getByRole('button', { name: /^create key spec$/i }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    expect(capturedCreateBody).toEqual({
      name: 'pii-vault',
      algorithm: 'XChaCha20Poly1305',
      allowed_ops: KeyUsageBit.ENCRYPT | KeyUsageBit.DECRYPT,
      require_aad: true,
      max_payload_bytes: 32768,
      rotation_policy: {
        auto_rotate: true,
        interval_secs: 7200,
        next_rotation_at: null,
      },
    });
    expect(await screen.findByText('pii-vault')).toBeInTheDocument();
  });

  it('inspects versions, rotates key, schedules deletion requiring exact key name, cancels deletion, and purges old versions', async () => {
    const user = userEvent.setup();
    let spec = makeKeySpec();
    let versions: KeyVersionMetadata[] = [
      { version: 1, state: 'DecryptOnly', created_at: '2026-12-01T10:00:00Z' },
      { version: 2, state: 'Active', created_at: '2026-12-02T10:00:00Z' },
    ];
    let capturedDeleteBody: unknown = null;
    let purgeCalledWithBody: unknown = 'NOT_CALLED';

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/keys?') || url.endsWith('/v1/namespaces/default/keys')) {
        return Promise.resolve(
          jsonResponse({ items: [spec], total: 1, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-primary/versions')) {
        return Promise.resolve(jsonResponse(versions));
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-primary/rotate') && init?.method === 'POST') {
        spec = { ...spec, current_version: spec.current_version + 1 };
        versions = [
          ...versions.map((v) => ({ ...v, state: 'DecryptOnly' as const })),
          { version: spec.current_version, state: 'Active', created_at: '2026-12-20T12:00:00Z' },
        ];
        return Promise.resolve(jsonResponse(spec));
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-primary/delete') && init?.method === 'POST') {
        capturedDeleteBody = JSON.parse(String(init.body));
        spec = {
          ...spec,
          state: { PendingDeletion: { delete_after: '2026-12-27T12:00:00Z' } },
        };
        return Promise.resolve(jsonResponse(spec));
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-primary/cancel-delete') && init?.method === 'POST') {
        spec = { ...spec, state: 'Active' };
        return Promise.resolve(jsonResponse(spec));
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-primary/purge-versions') && init?.method === 'POST') {
        purgeCalledWithBody = init.body;
        return Promise.resolve(jsonResponse({ purged_versions: 1 }));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderKeys();

    await user.click(await screen.findByRole('button', { name: 'payments-primary' }));

    const drawer = screen.getByRole('dialog', { name: /key spec details for payments-primary/i });
    const versionsTable = await within(drawer).findByRole('table');
    expect(within(versionsTable).getByText('v1')).toBeInTheDocument();
    expect(within(versionsTable).getByText('DecryptOnly')).toBeInTheDocument();

    // Rotate
    await user.click(within(drawer).getByRole('button', { name: /rotate now/i }));
    expect(await within(drawer).findByText(/rotated "payments-primary" to version v3/i)).toBeInTheDocument();
    expect(await within(versionsTable).findByText('v3')).toBeInTheDocument();

    // Schedule deletion requires exact typed key name
    await user.click(within(drawer).getByRole('button', { name: /schedule deletion/i }));
    const deleteDialog = screen.getByRole('dialog', { name: /schedule deletion for "payments-primary"/i });
    const confirmDeleteBtn = within(deleteDialog).getByRole('button', { name: /^schedule deletion$/i });
    expect(confirmDeleteBtn).toBeDisabled();

    const graceInput = within(deleteDialog).getByLabelText(/grace period/i);
    fireEvent.change(graceInput, { target: { value: '172800' } });

    const confirmInput = within(deleteDialog).getByPlaceholderText('payments-primary');
    await user.type(confirmInput, 'wrong-name');
    expect(confirmDeleteBtn).toBeDisabled();

    await user.clear(confirmInput);
    await user.type(confirmInput, 'payments-primary');
    expect(confirmDeleteBtn).toBeEnabled();
    await user.click(confirmDeleteBtn);

    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /schedule deletion for/i })).not.toBeInTheDocument();
    });
    expect(capturedDeleteBody).toEqual({ grace_period_secs: 172800 });
    expect(await within(drawer).findByText('Pending Deletion')).toBeInTheDocument();

    // Cancel deletion
    await user.click(within(drawer).getByRole('button', { name: /cancel deletion/i }));
    expect(await within(drawer).findByText(/cancelled scheduled deletion/i)).toBeInTheDocument();

    // Purge old versions confirmed (no request body)
    await user.click(within(drawer).getByRole('button', { name: /purge old versions/i }));
    const purgeDialog = screen.getByRole('dialog', { name: /purge old versions of "payments-primary"/i });
    await user.click(within(purgeDialog).getByRole('button', { name: /^purge old versions$/i }));

    expect(await within(drawer).findByText(/purged 1 old key version/i)).toBeInTheDocument();
    expect(purgeCalledWithBody).toBeUndefined();
  });

  it('displays graceful 403 permission-denied state when listing keys is forbidden', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(
        jsonResponse(
          { error: { code: 'PERMISSION_DENIED', message: 'missing KeyRead' } },
          403,
        ),
      ),
    );

    renderKeys();

    expect(await screen.findByText(/permission denied/i)).toBeInTheDocument();
    expect(screen.getByText(/key specs restricted/i)).toBeInTheDocument();
  });
});
