import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  ArrowLeft,
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  Unlock,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import { parseMetricsSummary, parsePrometheusMetrics } from '../api/metrics';
import type {
  InitResponse,
  RekeyStatus,
  RekeyUpdateResponse,
} from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { getPortalConfig } from '../config/brand';
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  ConfirmModal,
  SecretReveal,
  Spinner,
} from '../components/ui';

export interface CompletedRekeyState {
  shares: string[];
  auditWarning: string | null;
  newShares: number;
  newThreshold: number;
  generation: number;
}

export interface JoinRekeyPanelProps {
  status: RekeyStatus;
  initialNonce?: string;
  onStatusChange?: (status: RekeyStatus) => void;
  onComplete: (response: RekeyUpdateResponse) => void;
  idPrefix?: string;
  recoveryShares?: boolean;
}

/**
 * Reusable in-flight quorum rekey share submission form (no auth required).
 * Immediately clears the Shamir share input on submit and never persists the
 * nonce or share to browser storage.
 */
export function JoinRekeyPanel({
  status,
  initialNonce = '',
  onStatusChange,
  onComplete,
  idPrefix = 'rekey-join',
  recoveryShares = false,
}: JoinRekeyPanelProps) {
  const [nonce, setNonce] = useState(initialNonce);
  const [showNonce, setShowNonce] = useState(false);
  const [share, setShare] = useState('');
  const [showShare, setShowShare] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedNonce, setCopiedNonce] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (initialNonce) {
      setNonce(initialNonce);
    }
  }, [initialNonce]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const nonceId = `${idPrefix}-nonce`;
  const shareId = `${idPrefix}-share`;

  const handleCopyNonce = async () => {
    if (!nonce.trim()) return;
    try {
      await navigator.clipboard?.writeText(nonce.trim());
      setCopiedNonce(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => setCopiedNonce(false), 2000);
    } catch {
      setError('Unable to copy nonce automatically. Reveal it to copy manually.');
    }
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setNotice(null);

    const trimmedNonce = nonce.trim();
    const trimmedShare = share.trim();
    if (!trimmedNonce) {
      setError('Enter the active rekey nonce.');
      return;
    }
    if (!trimmedShare) {
      setError(
        recoveryShares
          ? 'Enter your Shamir recovery share.'
          : 'Enter your Shamir unseal share.',
      );
      return;
    }

    setSubmitting(true);
    try {
      const resp = await api.updateRekey({
        nonce: trimmedNonce,
        share: trimmedShare,
      });
      onStatusChange?.(resp.status);
      if (resp.complete) {
        setNonce('');
        setShowNonce(false);
        onComplete(resp);
      } else {
        setNotice(
          `Share accepted (${resp.status.progress} / ${resp.status.required_threshold}).`,
        );
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to submit rekey share.',
      );
    } finally {
      // Always clear the share input immediately after submission.
      setShare('');
      setShowShare(false);
      setSubmitting(false);
    }
  };

  const pct =
    status.required_threshold > 0
      ? Math.min(100, Math.round((status.progress / status.required_threshold) * 100))
      : 0;

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium text-[var(--tc-text)]">
            Rekey Progress:{' '}
            <span className="font-mono">
              {status.progress} / {status.required_threshold}
            </span>{' '}
            shares
          </span>
          <span className="text-[var(--tc-text-muted)]">
            Target: {status.new_threshold} of {status.new_shares} · Gen{' '}
            {status.generation}
          </span>
        </div>
        <div
          role="progressbar"
          aria-label="Rekey share progress"
          aria-valuenow={status.progress}
          aria-valuemin={0}
          aria-valuemax={status.required_threshold}
          className="h-2 w-full overflow-hidden rounded-full bg-[var(--tc-surface-elevated)]"
        >
          <div
            className="h-full rounded-full bg-[var(--tc-accent)] transition-all"
            style={{ width: `${pct}%` }}
          />
        </div>
      </div>

      {notice && <Alert variant="success">{notice}</Alert>}
      {error && <Alert variant="error">{error}</Alert>}

      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
        <div className="space-y-1.5">
          <label
            htmlFor={nonceId}
            className="block text-xs font-medium text-[var(--tc-text-muted)]"
          >
            Rekey Nonce
          </label>
          <div className="flex items-center gap-2">
            <div className="relative flex-1">
              <input
                id={nonceId}
                type={showNonce ? 'text' : 'password'}
                value={nonce}
                onChange={(e) => setNonce(e.target.value)}
                placeholder="Paste active rekey nonce"
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 pr-9 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
              />
              <button
                type="button"
                aria-label={showNonce ? 'Hide rekey nonce' : 'Reveal rekey nonce'}
                onClick={() => setShowNonce((prev) => !prev)}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--tc-text-muted)] hover:text-[var(--tc-text)] cursor-pointer"
              >
                {showNonce ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </button>
            </div>
            {nonce && (
              <Button
                variant="secondary"
                size="sm"
                aria-label="Copy rekey nonce"
                onClick={() => void handleCopyNonce()}
                leftIcon={
                  copiedNonce ? (
                    <Check
                      className="h-3.5 w-3.5 text-[var(--tc-success)]"
                      aria-hidden="true"
                    />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )
                }
              >
                {copiedNonce ? 'Copied' : 'Copy'}
              </Button>
            )}
          </div>
        </div>

        <div className="space-y-1.5">
          <label
            htmlFor={shareId}
            className="block text-xs font-medium text-[var(--tc-text-muted)]"
          >
            {recoveryShares ? 'Shamir Recovery Share' : 'Unseal Share'}
          </label>
          <div className="relative">
            <input
              id={shareId}
              type={showShare ? 'text' : 'password'}
              value={share}
              onChange={(e) => setShare(e.target.value)}
              placeholder={
                recoveryShares
                  ? 'Base64-encoded Shamir recovery share'
                  : 'Base64-encoded custodian share'
              }
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 pr-9 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
            />
            <button
              type="button"
              aria-label={showShare ? 'Hide rekey share' : 'Reveal rekey share'}
              onClick={() => setShowShare((prev) => !prev)}
              className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--tc-text-muted)] hover:text-[var(--tc-text)] cursor-pointer"
            >
              {showShare ? (
                <EyeOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Eye className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        <Button type="submit" loading={submitting}>
          Submit Rekey Share
        </Button>
      </form>
    </div>
  );
}

export interface ClusterPageProps {
  unauthenticatedOnly?: boolean;
  onBackToLogin?: () => void;
}

export function ClusterPage({
  unauthenticatedOnly = false,
  onBackToLogin,
}: ClusterPageProps) {
  const config = getPortalConfig();
  const { isAuthenticated } = useAuth();
  const queryClient = useQueryClient();
  const canRunAdminActions = !unauthenticatedOnly && isAuthenticated;

  const initSharesId = useId();
  const initThresholdId = useId();
  const unsealShareId = useId();
  const rekeySharesId = useId();
  const rekeyThresholdId = useId();

  // Init state (wiped on SecretReveal dismiss or unmount)
  const [initShares, setInitShares] = useState(5);
  const [initThreshold, setInitThreshold] = useState(3);
  const [initLoading, setInitLoading] = useState(false);
  const [initError, setInitError] = useState<string | null>(null);
  const [initResult, setInitResult] = useState<InitResponse | null>(null);

  // Unseal state
  const [unsealShare, setUnsealShare] = useState('');
  const [showUnsealShare, setShowUnsealShare] = useState(false);
  const [unsealLoading, setUnsealLoading] = useState(false);
  const [autoUnsealLoading, setAutoUnsealLoading] = useState(false);
  const [unsealError, setUnsealError] = useState<string | null>(null);
  const [unsealNotice, setUnsealNotice] = useState<string | null>(null);

  // Seal state
  const [sealModalOpen, setSealModalOpen] = useState(false);
  const [sealLoading, setSealLoading] = useState(false);
  const [sealError, setSealError] = useState<string | null>(null);

  // Rekey state (nonce & new shares live strictly in memory)
  const [rekeyShares, setRekeyShares] = useState(5);
  const [rekeyThreshold, setRekeyThreshold] = useState(3);
  const [rekeyInitLoading, setRekeyInitLoading] = useState(false);
  const [rekeyError, setRekeyError] = useState<string | null>(null);
  const [activeNonce, setActiveNonce] = useState('');
  const [cancelRekeyOpen, setCancelRekeyOpen] = useState(false);
  const [cancelRekeyLoading, setCancelRekeyLoading] = useState(false);
  const [cancelRekeyError, setCancelRekeyError] = useState<string | null>(null);
  const [completedRekey, setCompletedRekey] =
    useState<CompletedRekeyState | null>(null);
  const [auditWarningBanner, setAuditWarningBanner] = useState<string | null>(
    null,
  );
  const [autoUnsealWarningBanner, setAutoUnsealWarningBanner] = useState<
    string | null
  >(null);

  // Clear any sensitive transient state on unmount.
  useEffect(() => {
    return () => {
      setInitResult(null);
      setCompletedRekey(null);
      setActiveNonce('');
      setUnsealShare('');
    };
  }, []);

  const sealQuery = useQuery({
    queryKey: ['seal-status'],
    queryFn: () => api.getSealStatus(),
    refetchInterval: 10000,
    retry: false,
  });

  const sealState = sealQuery.data?.state;

  const healthQuery = useQuery({
    queryKey: ['health'],
    queryFn: () => api.getHealth(),
    enabled: sealState === 'Unsealed',
    refetchInterval: 15000,
    retry: false,
  });

  const rekeyQuery = useQuery({
    queryKey: ['rekey-status'],
    queryFn: () => api.getRekeyStatus(),
    enabled: sealState === 'Unsealed',
    refetchInterval: 10000,
    retry: false,
  });

  useEffect(() => {
    if (rekeyQuery.data?.active === false) {
      setActiveNonce('');
    }
  }, [rekeyQuery.data?.active]);

  const metricsQuery = useQuery({
    queryKey: ['metrics'],
    queryFn: () => api.getMetricsText(),
    enabled: sealState === 'Unsealed',
    refetchInterval: 15000,
    retry: false,
  });

  const metricsSummary =
    metricsQuery.isSuccess &&
    metricsQuery.data &&
    parsePrometheusMetrics(metricsQuery.data).length > 0
      ? parseMetricsSummary(metricsQuery.data, config.metricPrefix)
      : null;

  const handleInitSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setInitError(null);
    if (!Number.isInteger(initShares) || initShares < 1 || initShares > 255) {
      setInitError('Total shares must be an integer between 1 and 255.');
      return;
    }
    if (
      !Number.isInteger(initThreshold) ||
      initThreshold < 1 ||
      initThreshold > initShares
    ) {
      setInitError(`Threshold must be between 1 and ${initShares}.`);
      return;
    }

    setInitLoading(true);
    try {
      const resp = await api.initCluster({
        shares: initShares,
        threshold: initThreshold,
      });
      if (resp.auto_unseal_warning) {
        setAutoUnsealWarningBanner(resp.auto_unseal_warning);
      }
      // Keep SecretReveal mounted at the top level before refreshing seal status.
      setInitResult(resp);
    } catch (err) {
      setInitError(
        err instanceof Error ? err.message : 'Cluster initialization failed.',
      );
    } finally {
      setInitLoading(false);
    }
  };

  const handleInitDone = () => {
    setInitResult(null);
    void queryClient.invalidateQueries({ queryKey: ['seal-status'] });
    void queryClient.invalidateQueries({ queryKey: ['health'] });
  };

  const handleUnsealSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setUnsealError(null);
    setUnsealNotice(null);

    const trimmed = unsealShare.trim();
    if (!trimmed) {
      setUnsealError(
        usesRecoveryShares
          ? 'Enter a Shamir recovery share.'
          : 'Enter a Shamir unseal share.',
      );
      return;
    }

    setUnsealLoading(true);
    try {
      const resp = await api.unsealCluster({ share: trimmed });
      queryClient.setQueryData(['seal-status'], (prev) => {
        if (!prev || typeof prev !== 'object') return prev;
        return {
          ...prev,
          state: resp.sealed ? 'Sealed' : 'Unsealed',
          threshold: resp.threshold,
          progress: resp.progress,
        };
      });
      if (resp.sealed) {
        setUnsealNotice(
          `Share accepted (${resp.progress} / ${resp.threshold}). Submit remaining shares to unseal.`,
        );
      } else {
        setUnsealNotice('Cluster unsealed successfully.');
        void queryClient.invalidateQueries({ queryKey: ['seal-status'] });
        void queryClient.invalidateQueries({ queryKey: ['health'] });
      }
    } catch (err) {
      setUnsealError(
        err instanceof Error ? err.message : 'Failed to submit unseal share.',
      );
    } finally {
      setUnsealShare('');
      setShowUnsealShare(false);
      setUnsealLoading(false);
    }
  };

  const handleAutoUnseal = async () => {
    setUnsealError(null);
    setUnsealNotice(null);
    setAutoUnsealLoading(true);
    try {
      const resp = await api.autoUnseal();
      queryClient.setQueryData(['seal-status'], resp);
      if (resp.state === 'Unsealed') {
        setUnsealNotice('Cluster auto-unsealed successfully.');
      } else {
        setUnsealNotice(`Seal status updated: ${resp.state}.`);
      }
      void queryClient.invalidateQueries({ queryKey: ['seal-status'] });
      void queryClient.invalidateQueries({ queryKey: ['health'] });
    } catch (err) {
      setUnsealError(
        err instanceof Error ? err.message : 'Auto-unseal failed.',
      );
    } finally {
      setAutoUnsealLoading(false);
    }
  };

  const handleConfirmSeal = async () => {
    setSealError(null);
    setSealLoading(true);
    try {
      const resp = await api.sealCluster();
      setSealModalOpen(false);
      setActiveNonce('');
      if (resp.audit_warning) {
        setAuditWarningBanner(resp.audit_warning);
      }
      await queryClient.invalidateQueries({ queryKey: ['seal-status'] });
      await queryClient.invalidateQueries({ queryKey: ['health'] });
      await queryClient.invalidateQueries({ queryKey: ['rekey-status'] });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setSealError(
          'Permission denied (SystemAdmin required to seal the cluster).',
        );
      } else {
        setSealError(
          err instanceof Error ? err.message : 'Failed to seal cluster.',
        );
      }
    } finally {
      setSealLoading(false);
    }
  };

  const handleInitRekey = async (event: FormEvent) => {
    event.preventDefault();
    setRekeyError(null);
    if (!Number.isInteger(rekeyShares) || rekeyShares < 1 || rekeyShares > 255) {
      setRekeyError('New shares must be an integer between 1 and 255.');
      return;
    }
    if (
      !Number.isInteger(rekeyThreshold) ||
      rekeyThreshold < 1 ||
      rekeyThreshold > rekeyShares
    ) {
      setRekeyError(`New threshold must be between 1 and ${rekeyShares}.`);
      return;
    }

    setRekeyInitLoading(true);
    try {
      const resp = await api.initRekey({
        new_shares: rekeyShares,
        new_threshold: rekeyThreshold,
      });
      setActiveNonce(resp.nonce);
      queryClient.setQueryData(['rekey-status'], resp.status);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setRekeyError(
          'Permission denied (SystemAdmin required to initiate a rekey).',
        );
      } else {
        setRekeyError(
          err instanceof Error ? err.message : 'Failed to initiate rekey.',
        );
      }
    } finally {
      setRekeyInitLoading(false);
    }
  };

  const handleRekeyComplete = (resp: RekeyUpdateResponse) => {
    setActiveNonce('');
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
    void queryClient.invalidateQueries({ queryKey: ['health'] });
  };

  const handleRekeyDone = () => {
    setCompletedRekey(null);
    void queryClient.invalidateQueries({ queryKey: ['rekey-status'] });
    void queryClient.invalidateQueries({ queryKey: ['seal-status'] });
  };

  const handleCancelRekey = async () => {
    setCancelRekeyError(null);
    setCancelRekeyLoading(true);
    try {
      const nextStatus = await api.cancelRekey();
      setActiveNonce('');
      setCancelRekeyOpen(false);
      queryClient.setQueryData(['rekey-status'], nextStatus);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setCancelRekeyError(
          'Permission denied (SystemAdmin required to cancel rekey).',
        );
      } else {
        setCancelRekeyError(
          err instanceof Error ? err.message : 'Failed to cancel rekey.',
        );
      }
    } finally {
      setCancelRekeyLoading(false);
    }
  };

  const rekeyStatus = rekeyQuery.data;
  const sealData = sealQuery.data;
  const autoUnsealEnabled = Boolean(sealData?.auto_unseal_enabled);
  const usesRecoveryShares =
    autoUnsealEnabled || Boolean(sealData && sealData.seal_type !== 'shamir');
  const unsealThreshold = sealData?.threshold ?? 0;
  const unsealProgress = sealData?.progress ?? 0;
  const unsealPct =
    unsealThreshold > 0
      ? Math.min(100, Math.round((unsealProgress / unsealThreshold) * 100))
      : 0;

  const initUsesRecoveryShares =
    usesRecoveryShares ||
    Boolean(initResult && initResult.metadata.seal_type !== 'shamir');

  const initSecrets = initResult
    ? [
        {
          label: 'Bootstrap Token',
          value: initResult.bootstrap_token,
          hint: `Admin bearer token (${config.tokenPrefix}…)`,
        },
        ...initResult.shares.map((s, idx) => ({
          label: initUsesRecoveryShares
            ? `Shamir Recovery Share ${idx + 1}`
            : `Unseal Share ${idx + 1}`,
          value: s,
          hint: `of ${initResult.metadata.shares} (threshold ${initResult.metadata.threshold})`,
        })),
      ]
    : [];

  const rekeySecrets = completedRekey
    ? completedRekey.shares.map((s, idx) => ({
        label: usesRecoveryShares
          ? `New Shamir Recovery Share ${idx + 1}`
          : `New Unseal Share ${idx + 1}`,
        value: s,
        hint: `Generation ${completedRekey.generation} (${completedRekey.newThreshold} of ${completedRekey.newShares})`,
      }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            {onBackToLogin && (
              <Button
                variant="ghost"
                size="sm"
                onClick={onBackToLogin}
                leftIcon={<ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Back to Sign In
              </Button>
            )}
            <h1 className="text-xl font-semibold tracking-tight text-[var(--tc-text)]">
              Cluster Lifecycle
            </h1>
          </div>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            {unauthenticatedOnly
              ? `${config.brandName} initialization, unseal, and quorum rekey operations.`
              : `Seal status, health telemetry, and quorum key management for ${config.brandName}.`}
          </p>
        </div>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            void sealQuery.refetch();
            void healthQuery.refetch();
            if (sealState === 'Unsealed') {
              void rekeyQuery.refetch();
              void metricsQuery.refetch();
            }
          }}
          leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
        >
          Refresh
        </Button>
      </div>

      {autoUnsealWarningBanner && (
        <Alert
          variant="warning"
          title="Auto-unseal warning"
          onDismiss={() => setAutoUnsealWarningBanner(null)}
        >
          {autoUnsealWarningBanner}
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

      {sealQuery.isLoading && (
        <Card>
          <CardContent className="flex items-center gap-3 py-8 text-sm text-[var(--tc-text-muted)]">
            <Spinner size="sm" />
            Checking cluster seal status…
          </CardContent>
        </Card>
      )}

      {sealQuery.isError && (
        <Alert variant="error" title="Unable to reach cluster">
          {sealQuery.error instanceof Error
            ? sealQuery.error.message
            : 'Failed to query seal status.'}
        </Alert>
      )}

      {/* UNINITIALIZED */}
      {sealState === 'Uninitialized' && (
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle>Initialize Cluster</CardTitle>
              <div className="flex items-center gap-2">
                {sealData?.seal_type && (
                  <Badge variant={sealData.seal_type === 'shamir' ? 'neutral' : 'info'}>
                    {sealData.seal_type}
                  </Badge>
                )}
                <Badge variant="info" dot>
                  Uninitialized
                </Badge>
              </div>
            </div>
            <CardDescription>
              {usesRecoveryShares
                ? 'Generate the mandatory Shamir Recovery Shares and initial bootstrap admin token alongside auto-unseal. Values are shown once and never stored by the portal.'
                : 'Generate the root Shamir key shares and initial bootstrap admin token. Values are shown once and never stored by the portal.'}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {initError && <Alert variant="error">{initError}</Alert>}
            <form
              onSubmit={(e) => void handleInitSubmit(e)}
              className="grid max-w-md gap-4"
            >
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label
                    htmlFor={initSharesId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    {usesRecoveryShares
                      ? 'Shamir Recovery Shares (1–255)'
                      : 'Key Shares (1–255)'}
                  </label>
                  <input
                    id={initSharesId}
                    type="number"
                    min={1}
                    max={255}
                    value={initShares}
                    onChange={(e) => {
                      const val = Number.parseInt(e.target.value, 10);
                      setInitShares(Number.isNaN(val) ? 1 : val);
                    }}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor={initThresholdId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    Threshold (1–{initShares})
                  </label>
                  <input
                    id={initThresholdId}
                    type="number"
                    min={1}
                    max={Math.max(1, initShares)}
                    value={initThreshold}
                    onChange={(e) => {
                      const val = Number.parseInt(e.target.value, 10);
                      setInitThreshold(Number.isNaN(val) ? 1 : val);
                    }}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>
              </div>
              <div>
                <Button
                  type="submit"
                  loading={initLoading}
                  leftIcon={<KeyRound className="h-4 w-4" aria-hidden="true" />}
                >
                  Initialize Cluster
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      {/* SEALED */}
      {sealState === 'Sealed' && sealData && (
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle>Unseal Cluster</CardTitle>
              <div className="flex items-center gap-2">
                <Badge variant={sealData.seal_type === 'shamir' ? 'neutral' : 'info'}>
                  {sealData.seal_type}
                </Badge>
                <Badge variant="warning" dot>
                  Sealed
                </Badge>
              </div>
            </div>
            <CardDescription>
              {usesRecoveryShares
                ? 'Retry automatic unseal via the configured external wrapper, or submit quorum Shamir Recovery Shares to unlock cluster operations.'
                : 'Submit quorum Shamir unseal shares to decrypt the root key and unlock cluster operations.'}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                <p className="text-[11px] uppercase tracking-wider text-[var(--tc-text-subtle)]">
                  Seal Type
                </p>
                <p className="mt-1 font-mono text-sm font-medium text-[var(--tc-text)]">
                  {sealData.seal_type}
                </p>
              </div>
              <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                <p className="text-[11px] uppercase tracking-wider text-[var(--tc-text-subtle)]">
                  Generation
                </p>
                <p className="mt-1 font-mono text-sm font-medium text-[var(--tc-text)]">
                  {sealData.generation}
                </p>
              </div>
              <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                <p className="text-[11px] uppercase tracking-wider text-[var(--tc-text-subtle)]">
                  Quorum
                </p>
                <p className="mt-1 font-mono text-sm font-medium text-[var(--tc-text)]">
                  {sealData.threshold ?? '?'} of {sealData.shares ?? '?'}
                </p>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-[var(--tc-text)]">
                  Unseal Progress
                </span>
                <span className="font-mono text-[var(--tc-text-muted)]">
                  {unsealProgress} / {unsealThreshold || '?'}
                </span>
              </div>
              <div
                role="progressbar"
                aria-label="Unseal share progress"
                aria-valuenow={unsealProgress}
                aria-valuemin={0}
                aria-valuemax={unsealThreshold || 1}
                className="h-2.5 w-full overflow-hidden rounded-full bg-[var(--tc-surface-elevated)]"
              >
                <div
                  className="h-full rounded-full bg-[var(--tc-warning)] transition-all"
                  style={{ width: `${unsealPct}%` }}
                />
              </div>
            </div>

            {unsealNotice && <Alert variant="success">{unsealNotice}</Alert>}
            {unsealError && <Alert variant="error">{unsealError}</Alert>}

            <form
              onSubmit={(e) => void handleUnsealSubmit(e)}
              className="max-w-lg space-y-3"
            >
              <div className="space-y-1.5">
                <label
                  htmlFor={unsealShareId}
                  className="block text-xs font-medium text-[var(--tc-text-muted)]"
                >
                  {usesRecoveryShares ? 'Shamir Recovery Share' : 'Unseal Share'}
                </label>
                <div className="relative">
                  <input
                    id={unsealShareId}
                    type={showUnsealShare ? 'text' : 'password'}
                    value={unsealShare}
                    onChange={(e) => setUnsealShare(e.target.value)}
                    placeholder={
                      usesRecoveryShares
                        ? 'Base64-encoded Shamir recovery share'
                        : 'Base64-encoded Shamir share'
                    }
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 pr-9 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                  <button
                    type="button"
                    aria-label={
                      showUnsealShare ? 'Hide unseal share' : 'Reveal unseal share'
                    }
                    onClick={() => setShowUnsealShare((prev) => !prev)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--tc-text-muted)] hover:text-[var(--tc-text)] cursor-pointer"
                  >
                    {showUnsealShare ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="submit"
                  loading={unsealLoading}
                  leftIcon={<Unlock className="h-4 w-4" aria-hidden="true" />}
                >
                  {usesRecoveryShares
                    ? 'Submit Recovery Share'
                    : 'Submit Unseal Share'}
                </Button>
                {autoUnsealEnabled && (
                  <Button
                    type="button"
                    variant="secondary"
                    loading={autoUnsealLoading}
                    onClick={() => void handleAutoUnseal()}
                    leftIcon={<RefreshCw className="h-4 w-4" aria-hidden="true" />}
                  >
                    Retry Auto-Unseal
                  </Button>
                )}
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      {/* UNSEALED */}
      {sealState === 'Unsealed' && sealData && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card>
              <CardContent className="space-y-1 py-4">
                <p className="text-xs text-[var(--tc-text-subtle)]">Seal State</p>
                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <Badge variant="success" dot>
                    Unsealed
                  </Badge>
                  <Badge variant={sealData.seal_type === 'shamir' ? 'neutral' : 'info'}>
                    {sealData.seal_type}
                  </Badge>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="space-y-1 py-4">
                <p className="text-xs text-[var(--tc-text-subtle)]">Health</p>
                <p className="font-mono text-lg font-semibold text-[var(--tc-text)]">
                  {healthQuery.data?.status ?? '—'}
                </p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="space-y-1 py-4">
                <p className="text-xs text-[var(--tc-text-subtle)]">
                  Key Generation
                </p>
                <p className="font-mono text-lg font-semibold text-[var(--tc-text)]">
                  {sealData.generation}
                </p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="space-y-1 py-4">
                <p className="text-xs text-[var(--tc-text-subtle)]">
                  Unseal Quorum
                </p>
                <p className="font-mono text-lg font-semibold text-[var(--tc-text)]">
                  {sealData.threshold ?? '—'} of {sealData.shares ?? '—'}
                </p>
              </CardContent>
            </Card>
          </div>

          {/* Prometheus KPI Strip (gracefully hidden on 404/error/empty) */}
          {metricsSummary && (
            <Card>
              <CardHeader className="flex-row items-center justify-between py-3">
                <div className="flex items-center gap-2">
                  <Activity
                    className="h-4 w-4 text-[var(--tc-accent)]"
                    aria-hidden="true"
                  />
                  <CardTitle className="text-sm">Live Telemetry</CardTitle>
                </div>
                <span className="font-mono text-[11px] text-[var(--tc-text-subtle)]">
                  /metrics
                </span>
              </CardHeader>
              <CardContent>
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
                  <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                    <p className="text-[11px] text-[var(--tc-text-subtle)]">
                      Requests
                    </p>
                    <p className="mt-1 font-mono text-base font-semibold text-[var(--tc-text)]">
                      {metricsSummary.requestsTotal.toLocaleString()}
                    </p>
                    <p className="mt-0.5 text-[11px] text-[var(--tc-text-muted)]">
                      {(metricsSummary.requestsByOutcome.error ?? 0) +
                        (metricsSummary.requestsByOutcome.denied ?? 0)}{' '}
                      err/denied
                    </p>
                  </div>
                  <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                    <p className="text-[11px] text-[var(--tc-text-subtle)]">
                      Avg Latency
                    </p>
                    <p className="mt-1 font-mono text-base font-semibold text-[var(--tc-text)]">
                      {metricsSummary.avgLatencyMs !== null
                        ? `${metricsSummary.avgLatencyMs.toFixed(1)} ms`
                        : '—'}
                    </p>
                    <p className="mt-0.5 text-[11px] text-[var(--tc-text-muted)]">
                      {metricsSummary.requestDurationCount.toLocaleString()} samples
                    </p>
                  </div>
                  <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                    <p className="text-[11px] text-[var(--tc-text-subtle)]">
                      Cache Hit Rate
                    </p>
                    <p className="mt-1 font-mono text-base font-semibold text-[var(--tc-text)]">
                      {metricsSummary.cacheHitRate !== null
                        ? `${(metricsSummary.cacheHitRate * 100).toFixed(1)}%`
                        : '—'}
                    </p>
                    <p className="mt-0.5 text-[11px] text-[var(--tc-text-muted)]">
                      {metricsSummary.cacheHitsTotal} hit /{' '}
                      {metricsSummary.cacheMissesTotal} miss
                    </p>
                  </div>
                  <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                    <p className="text-[11px] text-[var(--tc-text-subtle)]">
                      Rate Limited
                    </p>
                    <p className="mt-1 font-mono text-base font-semibold text-[var(--tc-text)]">
                      {(
                        metricsSummary.rateLimitedGeneral +
                        metricsSummary.rateLimitedUnseal
                      ).toLocaleString()}
                    </p>
                    <p className="mt-0.5 text-[11px] text-[var(--tc-text-muted)]">
                      {metricsSummary.rateLimitedGeneral} gen /{' '}
                      {metricsSummary.rateLimitedUnseal} unseal
                    </p>
                  </div>
                  <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                    <p className="text-[11px] text-[var(--tc-text-subtle)]">
                      Auth Failures
                    </p>
                    <p className="mt-1 font-mono text-base font-semibold text-[var(--tc-text)]">
                      {metricsSummary.authFailuresTotal.toLocaleString()}
                    </p>
                    <p className="mt-0.5 text-[11px] text-[var(--tc-text-muted)]">
                      All methods
                    </p>
                  </div>
                  <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3">
                    <p className="text-[11px] text-[var(--tc-text-subtle)]">
                      Key Rotations
                    </p>
                    <p className="mt-1 font-mono text-base font-semibold text-[var(--tc-text)]">
                      {metricsSummary.rotationsOk.toLocaleString()}
                    </p>
                    <p className="mt-0.5 text-[11px] text-[var(--tc-text-muted)]">
                      {metricsSummary.rotationsError} error
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Quorum Rekey Card */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle>Quorum Rekey</CardTitle>
                  <CardDescription className="mt-0.5">
                    {usesRecoveryShares
                      ? 'Rotate the Shamir Recovery Shares and external auto-seal wrap without sealing the cluster.'
                      : 'Rotate the root Shamir key shares without sealing the cluster.'}
                  </CardDescription>
                </div>
                <Badge variant={rekeyStatus?.active ? 'warning' : 'neutral'} dot>
                  {rekeyStatus?.active ? 'In Progress' : 'Idle'}
                </Badge>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {rekeyError && <Alert variant="error">{rekeyError}</Alert>}

              {rekeyStatus?.active ? (
                <div className="space-y-4">
                  <JoinRekeyPanel
                    status={rekeyStatus}
                    initialNonce={activeNonce}
                    recoveryShares={usesRecoveryShares}
                    onStatusChange={(next) =>
                      queryClient.setQueryData(['rekey-status'], next)
                    }
                    onComplete={handleRekeyComplete}
                  />
                  {canRunAdminActions && (
                    <div className="border-t border-[var(--tc-border)] pt-3">
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => {
                          setCancelRekeyError(null);
                          setCancelRekeyOpen(true);
                        }}
                      >
                        Cancel Rekey
                      </Button>
                    </div>
                  )}
                </div>
              ) : canRunAdminActions ? (
                <form
                  onSubmit={(e) => void handleInitRekey(e)}
                  className="grid max-w-md gap-4"
                >
                  <div className="grid grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <label
                        htmlFor={rekeySharesId}
                        className="block text-xs font-medium text-[var(--tc-text-muted)]"
                      >
                        New Shares (1–255)
                      </label>
                      <input
                        id={rekeySharesId}
                        type="number"
                        min={1}
                        max={255}
                        value={rekeyShares}
                        onChange={(e) => {
                          const val = Number.parseInt(e.target.value, 10);
                          setRekeyShares(Number.isNaN(val) ? 1 : val);
                        }}
                        className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <label
                        htmlFor={rekeyThresholdId}
                        className="block text-xs font-medium text-[var(--tc-text-muted)]"
                      >
                        New Threshold (1–{rekeyShares})
                      </label>
                      <input
                        id={rekeyThresholdId}
                        type="number"
                        min={1}
                        max={Math.max(1, rekeyShares)}
                        value={rekeyThreshold}
                        onChange={(e) => {
                          const val = Number.parseInt(e.target.value, 10);
                          setRekeyThreshold(Number.isNaN(val) ? 1 : val);
                        }}
                        className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                      />
                    </div>
                  </div>
                  <div>
                    <Button type="submit" loading={rekeyInitLoading}>
                      Start Rekey
                    </Button>
                  </div>
                </form>
              ) : (
                <p className="text-sm text-[var(--tc-text-muted)]">
                  No rekey is currently active. Sign in with a SystemAdmin token to
                  initiate a rekey.
                </p>
              )}
            </CardContent>
          </Card>

          {/* Emergency Seal Card */}
          {canRunAdminActions && (
            <Card className="border-[var(--tc-danger)]/35">
              <CardHeader>
                <div className="flex items-center gap-2 text-[var(--tc-danger)]">
                  <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                  <CardTitle>Emergency Seal</CardTitle>
                </div>
                <CardDescription>
                  Immediately zeroize the in-memory root key and block all crypto and
                  control-plane operations until quorum unseal shares are resubmitted.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <Button
                  variant="danger"
                  onClick={() => {
                    setSealError(null);
                    setSealModalOpen(true);
                  }}
                  leftIcon={<Lock className="h-4 w-4" aria-hidden="true" />}
                >
                  Seal Cluster
                </Button>
              </CardContent>
            </Card>
          )}
        </>
      )}

      {/* Copy-once Init SecretReveal (mounted outside sealState branches) */}
      <SecretReveal
        open={initResult !== null}
        title="Cluster Initialized — Save Your Keys"
        description={
          initUsesRecoveryShares
            ? 'Save the bootstrap token and every Shamir Recovery Share offline before closing. They cannot be retrieved again.'
            : 'Save the bootstrap token and every Shamir unseal share offline before closing. They cannot be retrieved again.'
        }
        secrets={initSecrets}
        warningBanner={
          initResult?.auto_unseal_warning ? (
            <Alert variant="warning" title="Auto-unseal warning">
              {initResult.auto_unseal_warning}
            </Alert>
          ) : undefined
        }
        downloadFilename="cluster-init-keys.json"
        downloadPayload={
          initResult
            ? {
                bootstrap_token: initResult.bootstrap_token,
                shares: initResult.shares,
                default_namespace_id: initResult.default_namespace_id,
                system_admin_policy_id: initResult.system_admin_policy_id,
                metadata: initResult.metadata,
                ...(initResult.auto_unseal_warning
                  ? { auto_unseal_warning: initResult.auto_unseal_warning }
                  : {}),
              }
            : undefined
        }
        onDone={handleInitDone}
      />

      {/* Copy-once Rekey SecretReveal (mounted outside sealState branches) */}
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
        onDone={handleRekeyDone}
      />

      {/* Emergency Seal Confirmation */}
      <ConfirmModal
        open={sealModalOpen}
        onClose={() => setSealModalOpen(false)}
        onConfirm={() => void handleConfirmSeal()}
        title="Confirm Emergency Seal"
        description="Sealing immediately halts all encryption, decryption, and management requests until custodians supply quorum unseal shares."
        confirmLabel="Seal Cluster"
        requireText="SEAL"
        loading={sealLoading}
        error={sealError}
      />

      {/* Cancel Rekey Confirmation */}
      <ConfirmModal
        open={cancelRekeyOpen}
        onClose={() => setCancelRekeyOpen(false)}
        onConfirm={() => void handleCancelRekey()}
        title="Cancel Active Rekey"
        description="This discards all shares submitted for the current rekey attempt and invalidates its nonce."
        confirmLabel="Cancel Rekey"
        loading={cancelRekeyLoading}
        error={cancelRekeyError}
      />
    </div>
  );
}
