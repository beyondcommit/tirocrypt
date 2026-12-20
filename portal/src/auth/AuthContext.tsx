import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useQueryClient } from '@tanstack/react-query';
import {
  ApiError,
  api,
  configureApiInterceptors,
  resetApiInterceptors,
} from '../api/client';
import type { SealState } from '../api/types';

export type SessionAuthMethod = 'token' | 'oidc';

export interface AuthSession {
  token: string;
  method: SessionAuthMethod;
  expiresAt: number | null;
  namespace: string;
}

export class LoginProbeError extends Error {
  readonly kind: 'uninitialized' | 'sealed' | 'unauthorized' | 'invalid' | 'error';

  constructor(
    kind: 'uninitialized' | 'sealed' | 'unauthorized' | 'invalid' | 'error',
    message: string,
  ) {
    super(message);
    this.name = 'LoginProbeError';
    this.kind = kind;
  }
}

export interface RateLimitState {
  expiresAt: number | null;
  message: string;
}

export interface AuthContextValue {
  session: AuthSession | null;
  isAuthenticated: boolean;
  namespace: string;
  sessionExpiredReason: string | null;
  rateLimit: RateLimitState | null;
  loginWithToken: (token: string, namespace?: string) => Promise<void>;
  completeOidcLogin: (
    token: string,
    namespace?: string,
    expiresAt?: number | null,
  ) => void;
  signOut: (reason?: string) => void;
  setNamespace: (namespace: string) => void;
  clearSessionExpiredReason: () => void;
  clearRateLimit: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export interface AuthProviderProps {
  children: ReactNode;
  initialNamespace?: string;
  onClusterSealed?: (state: SealState) => void;
}

/**
 * Holds authentication credentials strictly in React memory.
 * Never persists tokens, shares, or secrets to browser storage or console logs.
 */
export function AuthProvider({
  children,
  initialNamespace = 'default',
  onClusterSealed,
}: AuthProviderProps) {
  const queryClient = useQueryClient();
  const [session, setSession] = useState<AuthSession | null>(null);
  const [activeNamespace, setActiveNamespace] = useState<string>(
    initialNamespace.trim() || 'default',
  );
  const [sessionExpiredReason, setSessionExpiredReason] = useState<string | null>(
    null,
  );
  const [rateLimit, setRateLimit] = useState<RateLimitState | null>(null);

  // Keep a synchronous ref so interceptors never read a stale token.
  const sessionRef = useRef<AuthSession | null>(null);
  sessionRef.current = session;

  const onClusterSealedRef = useRef(onClusterSealed);
  onClusterSealedRef.current = onClusterSealed;

  const signOut = useCallback(
    (reason?: string) => {
      sessionRef.current = null;
      setSession(null);
      queryClient.clear();
      if (reason) {
        setSessionExpiredReason(reason);
      } else {
        setSessionExpiredReason(null);
      }
    },
    [queryClient],
  );

  const clearSessionExpiredReason = useCallback(() => {
    setSessionExpiredReason(null);
  }, []);

  const clearRateLimit = useCallback(() => {
    setRateLimit(null);
  }, []);

  const setNamespace = useCallback((nextNs: string) => {
    const cleaned = nextNs.trim() || 'default';
    setActiveNamespace(cleaned);
    setSession((prev) => {
      if (!prev) return null;
      const updated = { ...prev, namespace: cleaned };
      sessionRef.current = updated;
      return updated;
    });
  }, []);

  useEffect(() => {
    configureApiInterceptors({
      getToken: () => sessionRef.current?.token ?? null,
      onUnauthorized: (_error, failedToken) => {
        if (
          failedToken !== undefined &&
          failedToken === sessionRef.current?.token
        ) {
          signOut('Your session expired or the token was revoked. Please sign in again.');
        }
      },
      onSealed: (code) => {
        void queryClient.invalidateQueries({ queryKey: ['seal-status'] });
        onClusterSealedRef.current?.(
          code === 'UNINITIALIZED' ? 'Uninitialized' : 'Sealed',
        );
      },
      onRateLimited: (error) => {
        const secs = error.retryAfterSecs;
        setRateLimit({
          expiresAt:
            typeof secs === 'number' && secs > 0
              ? Date.now() + secs * 1000
              : null,
          message: error.message,
        });
      },
    });
    return () => {
      resetApiInterceptors();
    };
  }, [queryClient, signOut]);

  const loginWithToken = useCallback(
    async (rawToken: string, rawNamespace = 'default') => {
      const token = rawToken.trim();
      if (!token) {
        throw new LoginProbeError('invalid', 'Please enter a bearer token.');
      }
      const ns = rawNamespace.trim() || 'default';

      const sealStatus = await api.getSealStatus();
      if (sealStatus.state === 'Uninitialized') {
        throw new LoginProbeError(
          'uninitialized',
          'Cluster is not initialized yet. Initialize the cluster before signing in.',
        );
      }
      if (sealStatus.state === 'Sealed') {
        throw new LoginProbeError(
          'sealed',
          'Cluster is currently sealed. Unseal the cluster before signing in.',
        );
      }

      try {
        await api.listKeySpecs(
          ns,
          { limit: 1 },
          {
            token,
            skipAuthInterceptor: true,
            skipSealInterceptor: true,
          },
        );
      } catch (err) {
        if (err instanceof ApiError) {
          if (err.status === 401) {
            throw new LoginProbeError(
              'unauthorized',
              'Authentication failed. Check your token and try again.',
            );
          }
          if (err.status === 503 && err.code === 'UNINITIALIZED') {
            throw new LoginProbeError(
              'uninitialized',
              'Cluster is not initialized yet. Initialize the cluster before signing in.',
            );
          }
          if (err.status === 503 && err.code === 'SEALED') {
            throw new LoginProbeError(
              'sealed',
              'Cluster is currently sealed. Unseal the cluster before signing in.',
            );
          }
          // Only 403 Forbidden (e.g., PolicyAdmin/TokenAdmin/AuditRead) and 404 Not Found
          // confirm the token authenticated cleanly. Reject pre-auth 429, 5xx, and other statuses.
          if (err.status !== 403 && err.status !== 404) {
            throw new LoginProbeError('error', err.message);
          }
        } else {
          throw new LoginProbeError(
            'error',
            err instanceof Error ? err.message : 'Unable to reach vault server.',
          );
        }
      }

      const nextSession: AuthSession = {
        token,
        method: 'token',
        expiresAt: null,
        namespace: ns,
      };
      sessionRef.current = nextSession;
      setActiveNamespace(ns);
      setSessionExpiredReason(null);
      setSession(nextSession);
    },
    [],
  );

  const completeOidcLogin = useCallback(
    (
      rawToken: string,
      rawNamespace = 'default',
      expiresAt: number | null = null,
    ) => {
      const token = rawToken.trim();
      if (!token) return;
      const ns = rawNamespace.trim() || 'default';
      const nextSession: AuthSession = {
        token,
        method: 'oidc',
        expiresAt,
        namespace: ns,
      };
      sessionRef.current = nextSession;
      setActiveNamespace(ns);
      setSessionExpiredReason(null);
      setSession(nextSession);
    },
    [],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      session,
      isAuthenticated: session !== null,
      namespace: session?.namespace ?? activeNamespace,
      sessionExpiredReason,
      rateLimit,
      loginWithToken,
      completeOidcLogin,
      signOut,
      setNamespace,
      clearSessionExpiredReason,
      clearRateLimit,
    }),
    [
      session,
      activeNamespace,
      sessionExpiredReason,
      rateLimit,
      loginWithToken,
      completeOidcLogin,
      signOut,
      setNamespace,
      clearSessionExpiredReason,
      clearRateLimit,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside <AuthProvider>');
  }
  return ctx;
}
