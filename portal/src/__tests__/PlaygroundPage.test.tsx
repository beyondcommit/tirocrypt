import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useEffect } from 'react';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import type { KeySpec } from '../api/types';
import { App } from '../App';
import { PlaygroundPage } from '../pages/PlaygroundPage';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const KEY_SPEC_1: KeySpec = {
  id: '00000000-0000-0000-0000-000000000101',
  namespace_id: '00000000-0000-0000-0000-000000000001',
  name: 'payments-key',
  algorithm: 'HkdfAes256Gcm',
  algorithm_params: 'None',
  allowed_ops: 15,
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
  updated_at: '2026-12-01T10:00:00Z',
};

function renderPlayground() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  function AutoAuth() {
    const { completeOidcLogin } = useAuth();
    useEffect(() => {
      completeOidcLogin('tc_tok_playground', 'default');
    }, [completeOidcLogin]);
    return null;
  }

  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <AutoAuth />
        <PlaygroundPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('PlaygroundPage', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    window.__PORTAL_CONFIG__ = {
      brandName: 'AcmeVault',
      ciphertextPrefix: 'av:v1:',
      tokenPrefix: 'av_tok_',
      enablePlayground: true,
    };
    window.history.replaceState(null, '', '/');
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    delete window.__PORTAL_CONFIG__;
    window.history.replaceState(null, '', '/');
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('supports Encrypt, Decrypt (with optional key_version), Rewrap, and DataKey flows with UTF-8/Base64 encoding and zero browser storage', async () => {
    const user = userEvent.setup();
    const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const clipboardSpy = vi
      .spyOn(navigator.clipboard, 'writeText')
      .mockResolvedValue(undefined);

    const capturedCalls: Array<{ url: string; body: unknown }> = [];

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const parsedBody = init?.body ? JSON.parse(String(init.body)) : undefined;
      if (init?.method === 'POST') {
        capturedCalls.push({ url, body: parsedBody });
      }

      if (url.includes('/v1/namespaces/default/keys?')) {
        return Promise.resolve(
          jsonResponse({ items: [KEY_SPEC_1], total: 1, next_offset: null }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-key/encrypt')) {
        return Promise.resolve(
          jsonResponse({ ciphertext: 'av:v1:encrypted_blob', key_version: 2 }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-key/decrypt')) {
        return Promise.resolve(
          jsonResponse({ plaintext: 'aMOpbGxvIPCflJA=', key_version: 1 }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-key/rewrap')) {
        return Promise.resolve(
          jsonResponse({ ciphertext: 'av:v1:rewrapped_blob', key_version: 2 }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-key/datakey')) {
        const req = parsedBody as { return_plaintext?: boolean };
        return Promise.resolve(
          jsonResponse({
            wrapped_key: 'av:v1:wrapped_dek_1',
            plaintext_key:
              req.return_plaintext === false ? null : 'ZGF0YWtleV9wbGFpbnRleHRfMQ==',
            key_version: 2,
          }),
        );
      }
      if (url.endsWith('/v1/namespaces/default/keys/payments-key/datakey/decrypt')) {
        return Promise.resolve(
          jsonResponse({
            plaintext_key: 'ZGF0YWtleV9wbGFpbnRleHRfMQ==',
            key_version: 1,
          }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    const { unmount } = renderPlayground();

    expect(
      await screen.findByText(/dev & staging evaluation only/i),
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByLabelText(/target key spec/i)).toHaveValue('payments-key');
    });

    // 1. Encrypt multi-byte UTF-8 ("héllo 🔐") + AAD ("order-1")
    await user.type(screen.getByLabelText(/^Plaintext$/i), 'héllo 🔐');
    await user.type(
      screen.getByLabelText(/additional authenticated data/i),
      'order-1',
    );
    await user.click(screen.getByRole('button', { name: /^encrypt$/i }));

    expect(await screen.findByText('av:v1:encrypted_blob')).toBeInTheDocument();
    expect(capturedCalls[0]).toEqual({
      url: '/api/v1/namespaces/default/keys/payments-key/encrypt',
      body: {
        plaintext: 'aMOpbGxvIPCflJA=',
        aad: 'b3JkZXItMQ==',
      },
    });

    // Copy result button shows "Copied"
    await user.click(screen.getByRole('button', { name: /copy ciphertext/i }));
    expect(clipboardSpy).toHaveBeenCalledWith('av:v1:encrypted_blob');
    expect(screen.getByRole('button', { name: /copy ciphertext/i })).toHaveTextContent(
      'Copied',
    );

    // 2. Decrypt tab with optional key_version and ciphertextPrefix placeholder
    await user.click(screen.getByRole('tab', { name: /^decrypt$/i }));
    const decryptCiphertextInput = screen.getByLabelText(/^Ciphertext$/i);
    expect(decryptCiphertextInput).toHaveAttribute('placeholder', 'av:v1:1:...');

    await user.type(decryptCiphertextInput, 'av:v1:encrypted_blob');
    await user.type(screen.getByLabelText(/key version \(optional\)/i), '1');
    await user.click(screen.getByRole('button', { name: /^decrypt$/i }));

    expect(await screen.findByText('héllo 🔐')).toBeInTheDocument();
    expect(capturedCalls[1]).toEqual({
      url: '/api/v1/namespaces/default/keys/payments-key/decrypt',
      body: {
        ciphertext: 'av:v1:encrypted_blob',
        key_version: 1,
      },
    });

    // Toggle decrypted output view to Base64
    const viewToggle = screen.getByRole('group', {
      name: /decrypted plaintext view/i,
    });
    await user.click(within(viewToggle).getByRole('button', { name: /^Base64$/i }));
    expect(screen.getByText('aMOpbGxvIPCflJA=')).toBeInTheDocument();

    // 3. Rewrap tab with optional key_version
    await user.click(screen.getByRole('tab', { name: /^rewrap$/i }));
    await user.type(screen.getByLabelText(/source ciphertext/i), 'av:v1:old_blob');
    await user.type(screen.getByLabelText(/target key version \(optional\)/i), '2');
    await user.click(screen.getByRole('button', { name: /^rewrap$/i }));

    expect(await screen.findByText('av:v1:rewrapped_blob')).toBeInTheDocument();
    expect(capturedCalls[2]).toEqual({
      url: '/api/v1/namespaces/default/keys/payments-key/rewrap',
      body: {
        ciphertext: 'av:v1:old_blob',
        key_version: 2,
      },
    });

    // 4. DataKey Generate (toggle return_plaintext) & Decrypt
    await user.click(screen.getByRole('tab', { name: /^datakey$/i }));
    await user.click(screen.getByRole('button', { name: /generate data key/i }));

    expect(await screen.findByText('av:v1:wrapped_dek_1')).toBeInTheDocument();
    expect(screen.getByText('ZGF0YWtleV9wbGFpbnRleHRfMQ==')).toBeInTheDocument();
    expect(capturedCalls[3]).toEqual({
      url: '/api/v1/namespaces/default/keys/payments-key/datakey',
      body: {
        key_bits: 256,
        return_plaintext: true,
      },
    });

    // Toggle return_plaintext off and generate again
    await user.click(screen.getByLabelText(/return plaintext data key/i));
    await user.click(screen.getByRole('button', { name: /generate data key/i }));
    await waitFor(() => {
      expect(capturedCalls[4]).toEqual({
        url: '/api/v1/namespaces/default/keys/payments-key/datakey',
        body: {
          key_bits: 256,
          return_plaintext: false,
        },
      });
    });

    // Decrypt data key
    await user.type(screen.getByLabelText(/^Wrapped Key$/i), 'av:v1:wrapped_dek_1');
    await user.type(screen.getByLabelText(/key version \(optional\)/i), '1');
    await user.click(screen.getByRole('button', { name: /decrypt data key/i }));

    expect(
      await screen.findByText('ZGF0YWtleV9wbGFpbnRleHRfMQ=='),
    ).toBeInTheDocument();
    expect(capturedCalls[5]).toEqual({
      url: '/api/v1/namespaces/default/keys/payments-key/datakey/decrypt',
      body: {
        wrapped_key: 'av:v1:wrapped_dek_1',
        key_version: 1,
      },
    });

    unmount();

    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(consoleSpy).not.toHaveBeenCalled();
  });

  it('falls back to custom key name text input when listKeySpecs returns 403 Forbidden', async () => {
    const user = userEvent.setup();

    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/v1/namespaces/default/keys?')) {
        return Promise.resolve(
          jsonResponse(
            { error: { code: 'PERMISSION_DENIED', message: 'missing KeyRead' } },
            403,
          ),
        );
      }
      if (
        url.endsWith('/v1/namespaces/default/keys/blind-key/encrypt') &&
        init?.method === 'POST'
      ) {
        return Promise.resolve(
          jsonResponse({ ciphertext: 'av:v1:blind_ct', key_version: 1 }),
        );
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });

    renderPlayground();

    expect(
      await screen.findByText(/key listing returned 403 forbidden/i),
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/target key spec/i), 'blind-key');
    await user.type(screen.getByLabelText(/^Plaintext$/i), 'hello');
    await user.click(screen.getByRole('button', { name: /^encrypt$/i }));

    expect(await screen.findByText('av:v1:blind_ct')).toBeInTheDocument();
  });

  it('hides Playground in nav and blocks /playground route when enablePlayground === false, and enables it when true', async () => {
    const user = userEvent.setup();

    const setupAppMocks = () => {
      fetchMock.mockImplementation((input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/v1/auth/self')) {
          return Promise.resolve(jsonResponse({ id: 'token:1', auth_method: 'ScopedToken', namespace_scope: null }));
        }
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
        if (url.includes('/v1/namespaces/default/keys')) {
          return Promise.resolve(
            jsonResponse({ items: [KEY_SPEC_1], total: 1, next_offset: null }),
          );
        }
        if (url.includes('/v1/namespaces')) {
          return Promise.resolve(
            jsonResponse({ items: [], total: 0, next_offset: null }),
          );
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      });
    };

    // Case 1: enablePlayground === false
    window.__PORTAL_CONFIG__ = {
      brandName: 'AcmeVault',
      tokenPrefix: 'av_tok_',
      enablePlayground: false,
    };
    window.history.replaceState(null, '', '/playground');
    setupAppMocks();

    const firstRender = render(<App />);
    expect(document.title).toBe('AcmeVault — Admin Portal');

    await user.type(screen.getByLabelText(/scoped token/i), 'av_tok_test_123');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    expect(
      await screen.findByText(/crypto playground disabled/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('link', { name: /playground/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/dev & staging evaluation only/i),
    ).not.toBeInTheDocument();

    firstRender.unmount();

    // Case 2: enablePlayground === true
    window.__PORTAL_CONFIG__ = {
      brandName: 'AcmeVault',
      tokenPrefix: 'av_tok_',
      enablePlayground: true,
    };
    window.history.replaceState(null, '', '/playground');
    fetchMock.mockReset();
    setupAppMocks();

    render(<App />);

    await user.type(screen.getByLabelText(/scoped token/i), 'av_tok_test_123');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    expect(
      await screen.findByText(/dev & staging evaluation only/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('link', { name: /playground/i }),
    ).toBeInTheDocument();
  });
});
