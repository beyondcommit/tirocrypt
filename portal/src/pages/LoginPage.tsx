import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Eye,
  EyeOff,
  KeyRound,
  LogIn,
  Moon,
  Shield,
  Sun,
  Unlock,
  Users,
} from 'lucide-react';
import { api } from '../api/client';
import type { RekeyUpdateResponse } from '../api/types';
import { LoginProbeError, useAuth } from '../auth/AuthContext';
import {
  consumeOidcCallback,
  startOidcLogin,
  type OidcCallbackResult,
} from '../auth/oidc';
import { getPortalConfig } from '../config/brand';
import {
  ClusterPage,
  JoinRekeyPanel,
  type CompletedRekeyState,
} from './ClusterPage';
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  SecretReveal,
} from '../components/ui';

export interface LoginPageProps {
  onSuccess?: () => void;
  onOpenClusterLifecycle?: () => void;
}

function getInitialTheme(): 'dark' | 'light' {
  if (typeof document !== 'undefined') {
    return document.documentElement.getAttribute('data-theme') === 'light'
      ? 'light'
      : 'dark';
  }
  return 'dark';
}

export function LoginPage({ onSuccess, onOpenClusterLifecycle }: LoginPageProps) {
  const config = getPortalConfig();
  const queryClient = useQueryClient();
  const {
    loginWithToken,
    completeOidcLogin,
    sessionExpiredReason,
    clearSessionExpiredReason,
  } = useAuth();

  const tokenInputId = useId();
  const nsInputId = useId();

  const [theme, setTheme] = useState<'dark' | 'light'>(getInitialTheme);
  const [token, setToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [namespace, setNamespace] = useState('default');
  const [submitting, setSubmitting] = useState(false);
  const [oidcLoading, setOidcLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showLifecycle, setShowLifecycle] = useState(false);
  const [showJoinRekey, setShowJoinRekey] = useState(false);
  const [completedRekey, setCompletedRekey] =
    useState<CompletedRekeyState | null>(null);
  const [auditWarningBanner, setAuditWarningBanner] = useState<string | null>(
    null,
  );

  const oidcCallbackPromiseRef = useRef<Promise<OidcCallbackResult | null> | null>(
    null,
  );
  const oidcSettledRef = useRef(false);

  // Clear any sensitive transient state on unmount.
  useEffect(() => {
    return () => {
      setToken('');
      setCompletedRekey(null);
    };
  }, []);

  // Consume OIDC PKCE callback safely across React StrictMode mount/remount cycles.
  useEffect(() => {
    if (!config.oidcEnabled || oidcSettledRef.current) return;

    if (!oidcCallbackPromiseRef.current) {
      const params = new URLSearchParams(window.location.search);
      if (!params.has('code') && !params.has('error')) {
        return;
      }
      oidcCallbackPromiseRef.current = consumeOidcCallback(config);
    }

    let active = true;
    setOidcLoading(true);
    void oidcCallbackPromiseRef.current
      .then((result) => {
        oidcSettledRef.current = true;
        if (!active || !result) return;
        completeOidcLogin(result.token, result.namespace, result.expiresAt);
        onSuccess?.();
      })
      .catch((err: unknown) => {
        oidcSettledRef.current = true;
        if (!active) return;
        setError(err instanceof Error ? err.message : 'OIDC sign-in failed.');
      })
      .finally(() => {
        if (active) setOidcLoading(false);
      });

    return () => {
      active = false;
    };
    // Intentionally run once on mount to consume redirect query params.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const sealQuery = useQuery({
    queryKey: ['seal-status'],
    queryFn: () => api.getSealStatus(),
    retry: false,
  });

  const sealState = sealQuery.data?.state;

  const rekeyQuery = useQuery({
    queryKey: ['rekey-status'],
    queryFn: () => api.getRekeyStatus(),
    enabled: sealState === 'Unsealed',
    retry: false,
  });

  const rekeyStatus = rekeyQuery.data;

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    document.documentElement.setAttribute('data-theme', next);
  };

  const openLifecycle = () => {
    if (onOpenClusterLifecycle) {
      onOpenClusterLifecycle();
    } else {
      setShowLifecycle(true);
    }
  };

  const handleTokenLogin = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await loginWithToken(token, namespace);
      setToken('');
      setShowToken(false);
      onSuccess?.();
    } catch (err) {
      if (
        err instanceof LoginProbeError &&
        (err.kind === 'uninitialized' || err.kind === 'sealed')
      ) {
        void queryClient.invalidateQueries({ queryKey: ['seal-status'] });
      }
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleOidcStart = async () => {
    setError(null);
    setOidcLoading(true);
    try {
      await startOidcLogin(config, namespace);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to start OIDC sign-in.',
      );
      setOidcLoading(false);
    }
  };

  const handleRekeyComplete = (resp: RekeyUpdateResponse) => {
    setShowJoinRekey(false);
    queryClient.setQueryData(['rekey-status'], resp.status);
    if (resp.audit_warning) {
      setAuditWarningBanner(resp.audit_warning);
    }
    setCompletedRekey({
      shares: resp.shares ?? [],
      auditWarning: resp.audit_warning,
      newShares: resp.status.new_shares,
      newThreshold: resp.status.new_threshold,
      generation: resp.status.generation,
    });
    void queryClient.invalidateQueries({ queryKey: ['seal-status'] });
  };

  const rekeySecrets = completedRekey
    ? completedRekey.shares.map((s, idx) => ({
        label: `New Unseal Share ${idx + 1}`,
        value: s,
        hint: `Generation ${completedRekey.generation} (${completedRekey.newThreshold} of ${completedRekey.newShares})`,
      }))
    : [];

  if (showLifecycle) {
    return (
      <div className="min-h-screen bg-[var(--tc-bg)] px-4 py-8 text-[var(--tc-text)]">
        <div className="mx-auto max-w-4xl">
          <ClusterPage
            unauthenticatedOnly
            onBackToLogin={() => setShowLifecycle(false)}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center bg-[var(--tc-bg)] px-4 py-10 text-[var(--tc-text)]">
      <div className="pointer-events-none fixed inset-x-0 top-0 h-80 bg-[radial-gradient(ellipse_at_top,var(--tc-accent-muted),transparent_70%)]" />

      <div className="absolute right-4 top-4">
        <button
          type="button"
          onClick={toggleTheme}
          aria-label={
            theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'
          }
          className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] p-2 text-[var(--tc-text-muted)] transition-colors hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] cursor-pointer"
        >
          {theme === 'dark' ? (
            <Sun className="h-4 w-4" aria-hidden="true" />
          ) : (
            <Moon className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
      </div>

      <div className="relative z-10 w-full max-w-md space-y-5">
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-[var(--tc-accent)]/30 bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]">
            <Shield className="h-6 w-6" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--tc-text)]">
            {config.brandName}
          </h1>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            {config.brandTagline}
          </p>
        </div>

        {sessionExpiredReason && (
          <Alert
            variant="warning"
            title="Session ended"
            onDismiss={clearSessionExpiredReason}
          >
            {sessionExpiredReason}
          </Alert>
        )}

        {auditWarningBanner && (
          <Alert
            variant="warning"
            title="Audit warning"
            onDismiss={() => setAuditWarningBanner(null)}
          >
            {auditWarningBanner}
          </Alert>
        )}

        {/* Cluster lifecycle banners */}
        {sealState === 'Uninitialized' && (
          <Alert variant="info" title="Cluster not initialized">
            <div className="space-y-2.5">
              <p>
                This cluster has not been initialized yet. Generate root Shamir
                shares and a bootstrap token before signing in.
              </p>
              <Button
                variant="secondary"
                size="sm"
                onClick={openLifecycle}
                leftIcon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Initialize Cluster
              </Button>
            </div>
          </Alert>
        )}

        {sealState === 'Sealed' && (
          <Alert variant="warning" title="Cluster is sealed">
            <div className="space-y-2.5">
              <p>
                Quorum unseal shares are required (
                <span className="font-mono">
                  {sealQuery.data?.progress ?? 0} /{' '}
                  {sealQuery.data?.threshold ?? '?'}
                </span>
                ) before operators can authenticate.
              </p>
              <Button
                variant="secondary"
                size="sm"
                onClick={openLifecycle}
                leftIcon={<Unlock className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Unseal Cluster
              </Button>
            </div>
          </Alert>
        )}

        {sealState === 'Unsealed' && rekeyStatus?.active && (
          <Card className="border-[var(--tc-warning)]/40">
            <CardContent className="space-y-3 py-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge variant="warning" dot>
                    Rekey Active
                  </Badge>
                  <span className="font-mono text-xs text-[var(--tc-text-muted)]">
                    {rekeyStatus.progress} / {rekeyStatus.required_threshold} shares
                  </span>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setShowJoinRekey((prev) => !prev)}
                  leftIcon={<Users className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  {showJoinRekey ? 'Hide' : 'Join In-Flight Rekey'}
                </Button>
              </div>
              {showJoinRekey && (
                <div className="border-t border-[var(--tc-border)] pt-3">
                  <JoinRekeyPanel
                    status={rekeyStatus}
                    idPrefix="login-rekey-join"
                    onStatusChange={(next) =>
                      queryClient.setQueryData(['rekey-status'], next)
                    }
                    onComplete={handleRekeyComplete}
                  />
                </div>
              )}
            </CardContent>
          </Card>
        )}

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle>Sign In</CardTitle>
              {sealState === 'Unsealed' && (
                <Badge variant="success" dot>
                  Unsealed
                </Badge>
              )}
            </div>
            <CardDescription>
              Authenticate with a scoped bearer token
              {config.oidcEnabled ? ' or your identity provider.' : '.'}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {error && <Alert variant="error">{error}</Alert>}

            <form
              onSubmit={(e) => void handleTokenLogin(e)}
              className="space-y-3.5"
            >
              <div className="space-y-1.5">
                <label
                  htmlFor={tokenInputId}
                  className="block text-xs font-medium text-[var(--tc-text-muted)]"
                >
                  Scoped Token
                </label>
                <div className="relative">
                  <input
                    id={tokenInputId}
                    type={showToken ? 'text' : 'password'}
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    placeholder={`${config.tokenPrefix}...`}
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 pr-9 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                  <button
                    type="button"
                    aria-label={showToken ? 'Hide token' : 'Reveal token'}
                    onClick={() => setShowToken((prev) => !prev)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--tc-text-muted)] hover:text-[var(--tc-text)] cursor-pointer"
                  >
                    {showToken ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor={nsInputId}
                  className="block text-xs font-medium text-[var(--tc-text-muted)]"
                >
                  Namespace <span className="text-[var(--tc-text-subtle)]">(optional)</span>
                </label>
                <input
                  id={nsInputId}
                  type="text"
                  value={namespace}
                  onChange={(e) => setNamespace(e.target.value)}
                  placeholder="default"
                  autoComplete="off"
                  spellCheck={false}
                  className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                />
              </div>

              <Button
                type="submit"
                loading={submitting}
                className="w-full"
                leftIcon={<LogIn className="h-4 w-4" aria-hidden="true" />}
              >
                Sign In
              </Button>
            </form>

            {config.oidcEnabled && (
              <>
                <div className="flex items-center gap-3 text-xs text-[var(--tc-text-subtle)]">
                  <div className="h-px flex-1 bg-[var(--tc-border)]" />
                  <span>or</span>
                  <div className="h-px flex-1 bg-[var(--tc-border)]" />
                </div>
                <Button
                  variant="secondary"
                  loading={oidcLoading}
                  onClick={() => void handleOidcStart()}
                  className="w-full"
                >
                  Sign in with OIDC
                </Button>
              </>
            )}
          </CardContent>
        </Card>

        <p className="text-center text-xs text-[var(--tc-text-subtle)]">
          Credentials live strictly in memory and are cleared when this tab closes.
        </p>
      </div>

      <SecretReveal
        open={completedRekey !== null}
        title="Rekey Complete — Save New Shares"
        description="Previous unseal shares are no longer valid. Distribute and store these new shares securely offline."
        secrets={rekeySecrets}
        warningBanner={
          completedRekey?.auditWarning ? (
            <Alert variant="warning" title="Audit warning">
              {completedRekey.auditWarning}
            </Alert>
          ) : undefined
        }
        downloadFilename={
          completedRekey
            ? `cluster-rekey-gen-${completedRekey.generation}.json`
            : undefined
        }
        downloadPayload={
          completedRekey
            ? {
                generation: completedRekey.generation,
                threshold: completedRekey.newThreshold,
                total_shares: completedRekey.newShares,
                shares: completedRekey.shares,
                ...(completedRekey.auditWarning
                  ? { audit_warning: completedRekey.auditWarning }
                  : {}),
              }
            : undefined
        }
        onDone={() => {
          setCompletedRekey(null);
          void queryClient.invalidateQueries({ queryKey: ['rekey-status'] });
        }}
      />
    </div>
  );
}
