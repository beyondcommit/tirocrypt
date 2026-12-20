import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { AuthProvider, LoginProbeError, useAuth } from '../auth/AuthContext';
import { api, parseRetryAfter } from '../api/client';

function createWrapper(queryClient: QueryClient) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return (
      <QueryClientProvider client={queryClient}>
        <AuthProvider>{children}</AuthProvider>
      </QueryClientProvider>
    );
  };
}

function jsonResponse(body: unknown, status = 200, headers?: Record<string, string>) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

describe('AuthContext and API client interceptors', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('keeps tokens strictly in memory and accepts non-admin 403 login probe', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { result } = renderHook(() => useAuth(), {
      wrapper: createWrapper(queryClient),
    });

    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({
          state: 'Unsealed',
          seal_type: 'shamir',
          threshold: 2,
          shares: 3,
          progress: 2,
          generation: 1,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          { error: { code: 'PERMISSION_DENIED', message: 'permission denied' } },
          403,
        ),
      );

    await act(async () => {
      await result.current.loginWithToken('tc_tok_non_admin_secret', 'payments');
    });

    expect(result.current.isAuthenticated).toBe(true);
    expect(result.current.session?.token).toBe('tc_tok_non_admin_secret');
    expect(result.current.session?.namespace).toBe('payments');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
  });

  it('rejects 401 token probe without creating a session', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { result } = renderHook(() => useAuth(), {
      wrapper: createWrapper(queryClient),
    });

    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({
          state: 'Unsealed',
          seal_type: 'shamir',
          threshold: 2,
          shares: 3,
          progress: 2,
          generation: 1,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          { error: { code: 'UNAUTHENTICATED', message: 'authentication failed' } },
          401,
        ),
      );

    await expect(
      act(async () => {
        await result.current.loginWithToken('tc_tok_bad', 'default');
      }),
    ).rejects.toBeInstanceOf(LoginProbeError);

    expect(result.current.isAuthenticated).toBe(false);
    expect(result.current.session).toBeNull();
  });

  it('wipes session state and query cache on 401 interceptor and signOut', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    queryClient.setQueryData(['keys', 'default'], [{ name: 'secret-key' }]);

    const { result } = renderHook(() => useAuth(), {
      wrapper: createWrapper(queryClient),
    });

    act(() => {
      result.current.completeOidcLogin('eyJ.payload.sig', 'default', Date.now() + 60_000);
    });
    expect(result.current.isAuthenticated).toBe(true);
    expect(queryClient.getQueryData(['keys', 'default'])).toBeDefined();

    // Trigger 401 through api client
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        { error: { code: 'UNAUTHENTICATED', message: 'authentication failed' } },
        401,
      ),
    );
    let caught: unknown;
    await act(async () => {
      try {
        await api.listNamespaces();
      } catch (err) {
        caught = err;
      }
    });
    expect(caught).toMatchObject({ status: 401, code: 'UNAUTHENTICATED' });

    await waitFor(() => {
      expect(result.current.isAuthenticated).toBe(false);
    });
    expect(result.current.sessionExpiredReason).toMatch(/expired|revoked/i);
    expect(queryClient.getQueryData(['keys', 'default'])).toBeUndefined();

    // Manual signOut also clears query cache
    queryClient.setQueryData(['policies', 'default'], [{ name: 'p1' }]);
    act(() => {
      result.current.completeOidcLogin('eyJ.payload.sig2', 'default', null);
    });
    act(() => {
      result.current.signOut();
    });
    expect(result.current.isAuthenticated).toBe(false);
    expect(queryClient.getQueryData(['policies', 'default'])).toBeUndefined();
  });

  it('parses Retry-After header seconds and HTTP-date for 429 responses', async () => {
    expect(parseRetryAfter('42')).toBe(42);
    const futureDate = new Date(Date.now() + 15_000).toUTCString();
    const parsedDate = parseRetryAfter(futureDate);
    expect(parsedDate).toBeGreaterThan(0);
    expect(parsedDate).toBeLessThanOrEqual(20);
    expect(parseRetryAfter('invalid')).toBeUndefined();

    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        { error: { code: 'RATE_LIMITED', message: 'rate limit exceeded' } },
        429,
        { 'Retry-After': '12' },
      ),
    );
    await expect(api.getSealStatus()).rejects.toMatchObject({
      status: 429,
      code: 'RATE_LIMITED',
      retryAfterSecs: 12,
    });
  });

  it('returns HealthResponse cleanly even when /v1/sys/health responds 503 while sealed', async () => {
    fetchMock.mockResolvedValueOnce(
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

    const health = await api.getHealth();
    expect(health).toEqual({
      status: 'sealed',
      seal_state: 'Sealed',
      initialized: true,
      sealed: true,
    });
  });

  it('rejects pre-auth 429, 500, and non-seal 503 responses during login probe', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { result } = renderHook(() => useAuth(), {
      wrapper: createWrapper(queryClient),
    });

    const unsealedStatus = () =>
      jsonResponse({
        state: 'Unsealed',
        seal_type: 'shamir',
        threshold: 2,
        shares: 3,
        progress: 2,
        generation: 1,
      });

    for (const [status, code, msg] of [
      [429, 'RATE_LIMITED', 'rate limit exceeded'],
      [500, 'INTERNAL', 'internal server error'],
      [503, 'AUDIT_UNAVAILABLE', 'audit subsystem unavailable'],
    ] as const) {
      fetchMock
        .mockResolvedValueOnce(unsealedStatus())
        .mockResolvedValueOnce(jsonResponse({ error: { code, message: msg } }, status));

      let caught: unknown;
      await act(async () => {
        try {
          await result.current.loginWithToken('tc_tok_probe', 'default');
        } catch (err) {
          caught = err;
        }
      });
      expect(caught).toBeInstanceOf(LoginProbeError);
      expect((caught as LoginProbeError).kind).toBe('error');
      expect(result.current.isAuthenticated).toBe(false);
    }
  });

  it('ignores stale 401 responses from a previous token without wiping the new session', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { result } = renderHook(() => useAuth(), {
      wrapper: createWrapper(queryClient),
    });

    act(() => {
      result.current.completeOidcLogin('token-old', 'default', null);
    });
    queryClient.setQueryData(['keys', 'default'], [{ name: 'fresh-data' }]);

    let rejectOld!: (value: Response) => void;
    fetchMock.mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          rejectOld = resolve;
        }),
    );

    // Start in-flight request while token-old is active
    const inFlight = api.listNamespaces();

    // User switches session to token-new before token-old request finishes
    act(() => {
      result.current.completeOidcLogin('token-new', 'default', null);
    });

    let caught: unknown;
    await act(async () => {
      rejectOld(
        jsonResponse(
          { error: { code: 'UNAUTHENTICATED', message: 'authentication failed' } },
          401,
        ),
      );
      try {
        await inFlight;
      } catch (err) {
        caught = err;
      }
    });

    expect(caught).toMatchObject({ status: 401, code: 'UNAUTHENTICATED' });
    expect(result.current.isAuthenticated).toBe(true);
    expect(result.current.session?.token).toBe('token-new');
    expect(result.current.sessionExpiredReason).toBeNull();
    expect(queryClient.getQueryData(['keys', 'default'])).toEqual([
      { name: 'fresh-data' },
    ]);
  });
});
