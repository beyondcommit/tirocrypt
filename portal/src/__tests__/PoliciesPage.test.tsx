import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useEffect } from 'react';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import type { Policy, PolicyBinding } from '../api/types';
import { PoliciesPage } from '../pages/PoliciesPage';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makePolicy(overrides: Partial<Policy> = {}): Policy {
  return {
    id: '00000000-0000-0000-0000-000000000201',
    namespace_id: '00000000-0000-0000-0000-000000000001',
    name: 'payments-rw',
    rules: [
      {
        effect: 'Allow',
        key_spec_pattern: 'payments-*',
        actions: ['Encrypt', 'Decrypt'],
      },
    ],
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-02T10:00:00Z',
    ...overrides,
  };
}

function renderPolicies() {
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
        <PoliciesPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('PoliciesPage', () => {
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

  it('syncs Visual Builder <-> Raw JSON bidirectionally, blocks invalid JSON without wiping text, and saves via POST', async () => {
    const user = userEvent.setup();
    let policies: Policy[] = [];
    let capturedCreateBody: Record<string, unknown> | null = null;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/policies') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(
          jsonResponse({ items: policies, total: policies.length, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/policies') && init?.method === 'POST') {
        capturedCreateBody = JSON.parse(String(init.body)) as Record<string, unknown>;
        const created = makePolicy({
          name: String(capturedCreateBody.name),
          rules: capturedCreateBody.rules as Policy['rules'],
        });
        policies = [created];
        return Promise.resolve(jsonResponse(created, 201));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderPolicies();

    await screen.findByText(/no policies in this namespace/i);
    await user.click(screen.getAllByRole('button', { name: /create policy/i })[0]);

    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText(/policy name/i), 'auditor-deny');
    await user.selectOptions(within(dialog).getByLabelText(/^effect$/i), 'Deny');
    const patternInput = within(dialog).getByLabelText(/key spec pattern/i);
    await user.clear(patternInput);
    await user.type(patternInput, 'secrets-*');
    await user.click(within(dialog).getByLabelText('AuditRead'));

    // Visual -> Raw JSON
    await user.click(within(dialog).getByRole('tab', { name: /raw json/i }));
    const textarea = within(dialog).getByLabelText(/rules json array/i) as HTMLTextAreaElement;
    expect(JSON.parse(textarea.value)).toEqual([
      {
        effect: 'Deny',
        key_spec_pattern: 'secrets-*',
        actions: ['Encrypt', 'Decrypt', 'AuditRead'],
      },
    ]);

    // Invalid JSON blocks tab switch and save without wiping user text
    const brokenJson = '[{"effect": "Maybe"';
    fireEvent.change(textarea, { target: { value: brokenJson } });
    await user.click(within(dialog).getByRole('tab', { name: /visual builder/i }));
    expect(await within(dialog).findByText(/invalid json/i)).toBeInTheDocument();
    expect(textarea.value).toBe(brokenJson);

    await user.click(within(dialog).getByRole('button', { name: /^create policy$/i }));
    expect(await within(dialog).findByText(/invalid json/i)).toBeInTheDocument();
    expect(capturedCreateBody).toBeNull();

    // Valid Raw JSON -> Visual Builder
    const validUpdated = [
      {
        effect: 'Allow',
        key_spec_pattern: 'audit-*',
        actions: ['AuditRead', 'KeyRead'],
      },
    ];
    fireEvent.change(textarea, {
      target: { value: JSON.stringify(validUpdated, null, 2) },
    });
    await user.click(within(dialog).getByRole('tab', { name: /visual builder/i }));
    expect(within(dialog).getByLabelText(/key spec pattern/i)).toHaveValue('audit-*');
    expect(within(dialog).getByLabelText('AuditRead')).toBeChecked();
    expect(within(dialog).getByLabelText('KeyRead')).toBeChecked();
    expect(within(dialog).getByLabelText('Encrypt')).not.toBeChecked();

    await user.click(within(dialog).getByRole('button', { name: /^create policy$/i }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(capturedCreateBody).toEqual({
      name: 'auditor-deny',
      rules: validUpdated,
    });
    expect(await screen.findByText('auditor-deny')).toBeInTheDocument();
  });

  it('supports zero-downtime PUT update and confirmed DELETE', async () => {
    const user = userEvent.setup();
    let policies: Policy[] = [makePolicy()];
    let capturedPutBody: unknown = null;
    let deleteCalled = false;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/policies?') || url.endsWith('/v1/namespaces/default/policies')) {
        return Promise.resolve(
          jsonResponse({ items: policies, total: policies.length, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/policies/payments-rw') && init?.method === 'PUT') {
        capturedPutBody = JSON.parse(String(init.body));
        const updated = makePolicy({
          rules: (capturedPutBody as { rules: Policy['rules'] }).rules,
        });
        policies = [updated];
        return Promise.resolve(jsonResponse(updated));
      }
      if (url.endsWith('/v1/namespaces/default/policies/payments-rw') && init?.method === 'DELETE') {
        deleteCalled = true;
        policies = [];
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderPolicies();

    await screen.findByText('payments-rw');
    await user.click(screen.getByRole('button', { name: /^edit$/i }));

    const dialog = screen.getByRole('dialog', { name: /edit policy: payments-rw/i });
    expect(within(dialog).getByLabelText(/policy name/i)).toBeDisabled();
    await user.click(within(dialog).getByLabelText('Rewrap'));
    await user.click(within(dialog).getByRole('button', { name: /save changes/i }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(capturedPutBody).toEqual({
      rules: [
        {
          effect: 'Allow',
          key_spec_pattern: 'payments-*',
          actions: ['Encrypt', 'Decrypt', 'Rewrap'],
        },
      ],
    });

    // Confirmed DELETE
    await user.click(screen.getByRole('button', { name: /delete policy payments-rw/i }));
    const confirmDialog = screen.getByRole('dialog', { name: /delete policy "payments-rw"/i });
    await user.click(within(confirmDialog).getByRole('button', { name: /^delete policy$/i }));

    await waitFor(() => {
      expect(deleteCalled).toBe(true);
    });
    expect(await screen.findByText(/no policies in this namespace/i)).toBeInTheDocument();
  });

  it('lists, adds, and removes policy bindings in the bindings drawer', async () => {
    const user = userEvent.setup();
    let bindings: PolicyBinding[] = [
      {
        id: '00000000-0000-0000-0000-000000000301',
        namespace_id: '00000000-0000-0000-0000-000000000001',
        policy_id: '00000000-0000-0000-0000-000000000201',
        subject_type: 'Role',
        subject_id: 'payments-svc',
        created_at: '2026-12-01T10:00:00Z',
      },
    ];
    let capturedBindBody: unknown = null;

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/policies?')) {
        return Promise.resolve(
          jsonResponse({ items: [makePolicy()], total: 1, next_offset: null }),
        );
      }
      if (
        url.endsWith('/v1/namespaces/default/policies/payments-rw/bindings') &&
        (!init?.method || init.method === 'GET')
      ) {
        return Promise.resolve(jsonResponse(bindings));
      }
      if (
        url.endsWith('/v1/namespaces/default/policies/payments-rw/bindings') &&
        init?.method === 'POST'
      ) {
        capturedBindBody = JSON.parse(String(init.body));
        const created: PolicyBinding = {
          id: '00000000-0000-0000-0000-000000000302',
          namespace_id: '00000000-0000-0000-0000-000000000001',
          policy_id: '00000000-0000-0000-0000-000000000201',
          subject_type: (capturedBindBody as { subject_type: PolicyBinding['subject_type'] })
            .subject_type,
          subject_id: (capturedBindBody as { subject_id: string }).subject_id,
          created_at: '2026-12-20T10:00:00Z',
        };
        bindings = [...bindings, created];
        return Promise.resolve(jsonResponse(created, 201));
      }
      if (
        url.endsWith('/v1/namespaces/default/policies/payments-rw/bindings/00000000-0000-0000-0000-000000000301') &&
        init?.method === 'DELETE'
      ) {
        bindings = bindings.filter(
          (b) => b.id !== '00000000-0000-0000-0000-000000000301',
        );
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderPolicies();

    await screen.findByText('payments-rw');
    await user.click(screen.getByRole('button', { name: /bindings/i }));

    const drawer = screen.getByRole('dialog', { name: /bindings for policy payments-rw/i });
    expect(await within(drawer).findByText('payments-svc')).toBeInTheDocument();

    // Add binding
    await user.selectOptions(within(drawer).getByLabelText(/subject type/i), 'Principal');
    await user.type(within(drawer).getByLabelText(/subject id/i), 'alice@example.com');
    await user.click(within(drawer).getByRole('button', { name: /add binding/i }));

    expect(await within(drawer).findByText('alice@example.com')).toBeInTheDocument();
    expect(capturedBindBody).toEqual({
      subject_type: 'Principal',
      subject_id: 'alice@example.com',
    });

    // Remove binding with confirmation
    await user.click(within(drawer).getByRole('button', { name: /remove binding payments-svc/i }));
    const confirmDialog = screen.getByRole('dialog', { name: /remove policy binding/i });
    await user.click(within(confirmDialog).getByRole('button', { name: /^remove binding$/i }));

    await waitFor(() => {
      expect(within(drawer).queryByText('payments-svc')).not.toBeInTheDocument();
    });
  });

  it('displays graceful 403 permission-denied state when listing policies is forbidden', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(
        jsonResponse(
          { error: { code: 'PERMISSION_DENIED', message: 'missing PolicyAdmin' } },
          403,
        ),
      ),
    );

    renderPolicies();

    expect(await screen.findByText(/permission denied/i)).toBeInTheDocument();
    expect(screen.getByText(/policies restricted/i)).toBeInTheDocument();
  });
});
