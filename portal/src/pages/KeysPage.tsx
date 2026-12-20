import { useEffect, useId, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  KeyRound,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Undo2,
  X,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import {
  KeyUsageBit,
  type CipherAlgorithm,
  type KeySpec,
  type KeyState,
  type KeyVersionMetadata,
  type VersionState,
} from '../api/types';
import { useAuth } from '../auth/AuthContext';
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  ConfirmModal,
  EmptyState,
  Modal,
  Pagination,
  Spinner,
  type BadgeVariant,
} from '../components/ui';

const PAGE_SIZE = 20;
const KEY_SLUG_RE = /^[a-z0-9][a-z0-9-_]{0,127}$/;
const DEFAULT_MAX_PAYLOAD_BYTES = 65536;
const DEFAULT_ROTATION_INTERVAL_SECS = 86400;
const MIN_ROTATION_INTERVAL_SECS = 3600;
const DEFAULT_GRACE_PERIOD_SECS = 604800;
const MIN_GRACE_PERIOD_SECS = 86400;
const MAX_GRACE_PERIOD_SECS = 7776000;

const ALGORITHMS: readonly CipherAlgorithm[] = [
  'HkdfAes256Gcm',
  'Aes256GcmSiv',
  'XChaCha20Poly1305',
  'FpeFf1',
];

const USAGE_OPTIONS: readonly { bit: number; label: string; description: string }[] = [
  { bit: KeyUsageBit.ENCRYPT, label: 'Encrypt', description: 'Direct encryption' },
  { bit: KeyUsageBit.DECRYPT, label: 'Decrypt', description: 'Direct decryption' },
  { bit: KeyUsageBit.REWRAP, label: 'Rewrap', description: 'Rotate ciphertexts' },
  { bit: KeyUsageBit.ENVELOPE, label: 'Envelope', description: 'Data key generate/decrypt' },
];

type EditableKeyState = 'Active' | 'DecryptOnly' | 'Disabled';

function isPendingDeletion(
  state: KeyState,
): state is { PendingDeletion: { delete_after: string } } {
  return typeof state === 'object' && state !== null && 'PendingDeletion' in state;
}

function keyStateBadge(state: KeyState): { variant: BadgeVariant; label: string } {
  if (isPendingDeletion(state)) {
    return { variant: 'danger', label: 'Pending Deletion' };
  }
  switch (state) {
    case 'Active':
      return { variant: 'success', label: 'Active' };
    case 'DecryptOnly':
      return { variant: 'warning', label: 'Decrypt Only' };
    case 'Disabled':
      return { variant: 'neutral', label: 'Disabled' };
  }
}

function versionStateBadge(state: VersionState): BadgeVariant {
  switch (state) {
    case 'Active':
      return 'success';
    case 'DecryptOnly':
      return 'warning';
    case 'Destroyed':
      return 'danger';
  }
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatDuration(secs: number | null): string {
  if (!secs || secs <= 0) return '—';
  if (secs % 86400 === 0) return `${secs / 86400}d`;
  if (secs % 3600 === 0) return `${secs / 3600}h`;
  return `${secs}s`;
}

function formatUsageSummary(bits: number): string[] {
  return USAGE_OPTIONS.filter((opt) => (bits & opt.bit) !== 0).map((opt) => opt.label);
}

function validateKeySlug(raw: string): string | null {
  if (raw.length === 0) return 'Key spec name is required.';
  if (raw.length > 128) return 'Key spec name must be 128 characters or fewer.';
  if (!KEY_SLUG_RE.test(raw)) {
    return 'Key spec name must start with [a-z0-9] and contain only [a-z0-9-_].';
  }
  return null;
}

interface KeyDetailDrawerProps {
  namespace: string;
  keySpec: KeySpec;
  onClose: () => void;
  onUpdated: (spec: KeySpec) => void;
}

function KeyDetailDrawer({
  namespace,
  keySpec,
  onClose,
  onUpdated,
}: KeyDetailDrawerProps) {
  const queryClient = useQueryClient();

  const [allowedOps, setAllowedOps] = useState(keySpec.allowed_ops);
  const [minDecryptionVersion, setMinDecryptionVersion] = useState(
    String(keySpec.min_decryption_version),
  );
  const [requireAad, setRequireAad] = useState(keySpec.require_aad);
  const [maxPayloadBytes, setMaxPayloadBytes] = useState(
    String(keySpec.max_payload_bytes),
  );
  const [autoRotate, setAutoRotate] = useState(keySpec.rotation_policy.auto_rotate);
  const [intervalSecs, setIntervalSecs] = useState(
    String(keySpec.rotation_policy.interval_secs ?? DEFAULT_ROTATION_INTERVAL_SECS),
  );
  const [editableState, setEditableState] = useState<EditableKeyState>(
    isPendingDeletion(keySpec.state) ? 'Active' : keySpec.state,
  );

  const [savingPolicy, setSavingPolicy] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [cancelingDelete, setCancelingDelete] = useState(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [gracePeriodInput, setGracePeriodInput] = useState(
    String(DEFAULT_GRACE_PERIOD_SECS),
  );
  const [schedulingDelete, setSchedulingDelete] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const [purgeModalOpen, setPurgeModalOpen] = useState(false);
  const [purging, setPurging] = useState(false);
  const [purgeError, setPurgeError] = useState<string | null>(null);

  const minVersionId = useId();
  const maxBytesId = useId();
  const stateSelectId = useId();
  const intervalId = useId();
  const gracePeriodId = useId();

  useEffect(() => {
    setAllowedOps(keySpec.allowed_ops);
    setMinDecryptionVersion(String(keySpec.min_decryption_version));
    setRequireAad(keySpec.require_aad);
    setMaxPayloadBytes(String(keySpec.max_payload_bytes));
    setAutoRotate(keySpec.rotation_policy.auto_rotate);
    setIntervalSecs(
      String(keySpec.rotation_policy.interval_secs ?? DEFAULT_ROTATION_INTERVAL_SECS),
    );
    if (!isPendingDeletion(keySpec.state)) {
      setEditableState(keySpec.state);
    }
  }, [keySpec]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !deleteModalOpen && !purgeModalOpen) {
        onClose();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [onClose, deleteModalOpen, purgeModalOpen]);

  const versionsQuery = useQuery({
    queryKey: ['key-versions', namespace, keySpec.name],
    queryFn: () => api.listKeyVersions(namespace, keySpec.name),
    retry: false,
  });

  const versionsForbidden =
    versionsQuery.error instanceof ApiError && versionsQuery.error.status === 403;
  const versions: KeyVersionMetadata[] =
    !versionsForbidden && versionsQuery.data ? versionsQuery.data : [];

  const pendingDelete = isPendingDeletion(keySpec.state);
  const stateInfo = keyStateBadge(keySpec.state);

  const formatOpError = (err: unknown, fallback: string): string => {
    if (err instanceof ApiError && err.status === 403) {
      return `Permission denied (403): ${err.message}`;
    }
    return err instanceof Error ? err.message : fallback;
  };

  const toggleOp = (bit: number) => {
    setAllowedOps((prev) => prev ^ bit);
  };

  const handleSavePolicy = async (event: FormEvent) => {
    event.preventDefault();
    setActionNotice(null);
    setActionError(null);

    const minVer = Number.parseInt(minDecryptionVersion, 10);
    if (!Number.isFinite(minVer) || minVer < 1 || minVer > keySpec.current_version) {
      setActionError(
        `Minimum decryption version must be between 1 and ${keySpec.current_version}.`,
      );
      return;
    }

    const maxBytes = Number.parseInt(maxPayloadBytes, 10);
    if (!Number.isFinite(maxBytes) || maxBytes < 1) {
      setActionError('Max payload bytes must be a positive integer.');
      return;
    }

    let parsedInterval: number | null = null;
    if (autoRotate) {
      parsedInterval = Number.parseInt(intervalSecs, 10);
      if (!Number.isFinite(parsedInterval) || parsedInterval < MIN_ROTATION_INTERVAL_SECS) {
        setActionError(
          `Rotation interval must be at least ${MIN_ROTATION_INTERVAL_SECS} seconds when auto-rotate is enabled.`,
        );
        return;
      }
    }

    setSavingPolicy(true);
    try {
      const updated = await api.updateKeySpecPolicy(namespace, keySpec.name, {
        allowed_ops: allowedOps,
        min_decryption_version: minVer,
        require_aad: requireAad,
        max_payload_bytes: maxBytes,
        rotation_policy: {
          auto_rotate: autoRotate,
          interval_secs: autoRotate ? parsedInterval : null,
          next_rotation_at: null,
        },
        ...(pendingDelete ? {} : { state: editableState }),
      });
      onUpdated(updated);
      await queryClient.invalidateQueries({ queryKey: ['keys', namespace] });
      setActionNotice('Key policy updated.');
    } catch (err) {
      setActionError(formatOpError(err, 'Failed to update key policy.'));
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleRotate = async () => {
    setActionNotice(null);
    setActionError(null);
    setRotating(true);
    try {
      const updated = await api.rotateKeySpec(namespace, keySpec.name);
      onUpdated(updated);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['keys', namespace] }),
        queryClient.invalidateQueries({
          queryKey: ['key-versions', namespace, keySpec.name],
        }),
      ]);
      setActionNotice(`Rotated "${keySpec.name}" to version v${updated.current_version}.`);
    } catch (err) {
      setActionError(formatOpError(err, 'Failed to rotate key spec.'));
    } finally {
      setRotating(false);
    }
  };

  const handleScheduleDelete = async () => {
    setDeleteError(null);
    const secs = Number.parseInt(gracePeriodInput, 10);
    if (
      !Number.isFinite(secs) ||
      secs < MIN_GRACE_PERIOD_SECS ||
      secs > MAX_GRACE_PERIOD_SECS
    ) {
      setDeleteError(
        `Grace period must be between ${MIN_GRACE_PERIOD_SECS} and ${MAX_GRACE_PERIOD_SECS} seconds.`,
      );
      return;
    }

    setSchedulingDelete(true);
    try {
      const updated = await api.scheduleKeyDeletion(namespace, keySpec.name, {
        grace_period_secs: secs,
      });
      onUpdated(updated);
      await queryClient.invalidateQueries({ queryKey: ['keys', namespace] });
      setDeleteModalOpen(false);
      setActionNotice(`Scheduled deletion for "${keySpec.name}".`);
    } catch (err) {
      setDeleteError(formatOpError(err, 'Failed to schedule key deletion.'));
    } finally {
      setSchedulingDelete(false);
    }
  };

  const handleCancelDelete = async () => {
    setActionNotice(null);
    setActionError(null);
    setCancelingDelete(true);
    try {
      const updated = await api.cancelKeyDeletion(namespace, keySpec.name);
      onUpdated(updated);
      await queryClient.invalidateQueries({ queryKey: ['keys', namespace] });
      setActionNotice(
        `Cancelled scheduled deletion for "${keySpec.name}". Key state is now Disabled — set it to Active below to resume crypto operations.`,
      );
    } catch (err) {
      setActionError(formatOpError(err, 'Failed to cancel key deletion.'));
    } finally {
      setCancelingDelete(false);
    }
  };

  const handlePurgeVersions = async () => {
    setPurgeError(null);
    setPurging(true);
    try {
      const result = await api.purgeOldVersions(namespace, keySpec.name);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['keys', namespace] }),
        queryClient.invalidateQueries({
          queryKey: ['key-versions', namespace, keySpec.name],
        }),
      ]);
      setPurgeModalOpen(false);
      setActionNotice(
        `Purged ${result.purged_versions} old key version${
          result.purged_versions === 1 ? '' : 's'
        }.`,
      );
    } catch (err) {
      setPurgeError(formatOpError(err, 'Failed to purge old versions.'));
    } finally {
      setPurging(false);
    }
  };

  return (
    <>
      <div
        className="fixed inset-0 z-40 flex justify-end bg-black/60 backdrop-blur-xs"
        onMouseDown={(event) => {
          if (event.target === event.currentTarget) onClose();
        }}
      >
        <div
          role="dialog"
          aria-modal="true"
          aria-label={`Key spec details for ${keySpec.name}`}
          className="flex h-full w-full max-w-2xl flex-col border-l border-[var(--tc-border-strong)] bg-[var(--tc-surface)] shadow-[var(--tc-shadow)]"
        >
          <div className="flex items-start justify-between gap-4 border-b border-[var(--tc-border)] px-6 py-4">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="truncate font-mono text-lg font-semibold text-[var(--tc-text)]">
                  {keySpec.name}
                </h2>
                <Badge variant={stateInfo.variant} dot>
                  {stateInfo.label}
                </Badge>
                <Badge variant="info">{keySpec.algorithm}</Badge>
              </div>
              <p className="text-xs text-[var(--tc-text-muted)]">
                Namespace <code className="font-mono">{namespace}</code> · Current{' '}
                <strong className="text-[var(--tc-text)]">v{keySpec.current_version}</strong> ·
                Min decryption{' '}
                <strong className="text-[var(--tc-text)]">
                  v{keySpec.min_decryption_version}
                </strong>
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close key details"
              className="rounded-md p-1.5 text-[var(--tc-text-muted)] transition-colors hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--tc-accent)] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
            {actionNotice && (
              <Alert variant="success" onDismiss={() => setActionNotice(null)}>
                {actionNotice}
              </Alert>
            )}
            {actionError && (
              <Alert variant="error" onDismiss={() => setActionError(null)}>
                {actionError}
              </Alert>
            )}

            {isPendingDeletion(keySpec.state) && (
              <Alert variant="warning" title="Scheduled for deletion">
                This key spec is scheduled for deletion after{' '}
                <strong>{formatDate(keySpec.state.PendingDeletion.delete_after)}</strong>.
                Cancelling deletion stops permanent removal and transitions the key to{' '}
                <strong>Disabled</strong> (fail-safe); explicitly update its state to{' '}
                <strong>Active</strong> afterward to resume crypto operations.
              </Alert>
            )}

            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--tc-text-subtle)]">
                Lifecycle Actions
              </h3>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  loading={rotating}
                  disabled={pendingDelete}
                  onClick={() => void handleRotate()}
                  leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Rotate Now
                </Button>
                {pendingDelete ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={cancelingDelete}
                    onClick={() => void handleCancelDelete()}
                    leftIcon={<Undo2 className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Cancel Deletion
                  </Button>
                ) : (
                  <Button
                    variant="danger"
                    size="sm"
                    onClick={() => {
                      setDeleteError(null);
                      setGracePeriodInput(String(DEFAULT_GRACE_PERIOD_SECS));
                      setDeleteModalOpen(true);
                    }}
                    leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Schedule Deletion
                  </Button>
                )}
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setPurgeError(null);
                    setPurgeModalOpen(true);
                  }}
                >
                  Purge Old Versions
                </Button>
              </div>
            </section>

            <section className="space-y-3 border-t border-[var(--tc-border)] pt-5">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--tc-text-subtle)]">
                Policy Settings
              </h3>
              <form onSubmit={handleSavePolicy} className="space-y-4">
                <fieldset className="space-y-2">
                  <legend className="text-xs font-medium text-[var(--tc-text-muted)]">
                    Allowed Operations
                  </legend>
                  <div className="grid grid-cols-2 gap-2">
                    {USAGE_OPTIONS.filter(opt => keySpec.algorithm !== 'FpeFf1' || opt.bit !== KeyUsageBit.ENVELOPE).map((opt) => (
                      <label
                        key={opt.bit}
                        className="flex cursor-pointer items-center gap-2 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] px-3 py-2 text-xs text-[var(--tc-text)]"
                      >
                        <input
                          type="checkbox"
                          checked={(allowedOps & opt.bit) !== 0}
                          onChange={() => toggleOp(opt.bit)}
                          className="h-3.5 w-3.5 rounded accent-[var(--tc-accent)]"
                        />
                        <span>{opt.label}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <label
                      htmlFor={minVersionId}
                      className="block text-xs font-medium text-[var(--tc-text-muted)]"
                    >
                      Min decryption version
                    </label>
                    <input
                      id={minVersionId}
                      type="number"
                      min={1}
                      max={keySpec.current_version}
                      value={minDecryptionVersion}
                      onChange={(e) => setMinDecryptionVersion(e.target.value)}
                      className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor={maxBytesId}
                      className="block text-xs font-medium text-[var(--tc-text-muted)]"
                    >
                      Max payload bytes
                    </label>
                    <input
                      id={maxBytesId}
                      type="number"
                      min={1}
                      value={maxPayloadBytes}
                      onChange={(e) => setMaxPayloadBytes(e.target.value)}
                      className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <label
                      htmlFor={stateSelectId}
                      className="block text-xs font-medium text-[var(--tc-text-muted)]"
                    >
                      Key state
                    </label>
                    <select
                      id={stateSelectId}
                      value={editableState}
                      disabled={pendingDelete}
                      onChange={(e) =>
                        setEditableState(e.target.value as EditableKeyState)
                      }
                      className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 text-sm text-[var(--tc-text)] disabled:opacity-50 focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                    >
                      <option value="Active">Active</option>
                      <option value="DecryptOnly">DecryptOnly</option>
                      <option value="Disabled">Disabled</option>
                    </select>
                    {pendingDelete && (
                      <p className="text-[11px] text-[var(--tc-text-subtle)]">
                        Cancel deletion to change key state.
                      </p>
                    )}
                  </div>
                  <div className="flex items-center sm:pt-6">
                    <label className="flex cursor-pointer items-center gap-2 text-sm text-[var(--tc-text)]">
                      <input
                        type="checkbox"
                        checked={requireAad} disabled={keySpec.algorithm === 'FpeFf1'}
                        onChange={(e) => setRequireAad(e.target.checked)}
                        className="h-4 w-4 rounded accent-[var(--tc-accent)]"
                      />
                      Require AAD
                    </label>
                  </div>
                </div>

                <div className="space-y-3 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3.5">
                  <label className="flex cursor-pointer items-center gap-2 text-sm text-[var(--tc-text)]">
                    <input
                      type="checkbox"
                      checked={autoRotate}
                      onChange={(e) => setAutoRotate(e.target.checked)}
                      className="h-4 w-4 rounded accent-[var(--tc-accent)]"
                    />
                    Enable automatic rotation
                  </label>
                  {autoRotate && (
                    <div className="space-y-1.5">
                      <label
                        htmlFor={intervalId}
                        className="block text-xs font-medium text-[var(--tc-text-muted)]"
                      >
                        Rotation interval (seconds)
                      </label>
                      <input
                        id={intervalId}
                        type="number"
                        min={MIN_ROTATION_INTERVAL_SECS}
                        value={intervalSecs}
                        onChange={(e) => setIntervalSecs(e.target.value)}
                        className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-surface)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                      />
                      <p className="text-[11px] text-[var(--tc-text-subtle)]">
                        Minimum {MIN_ROTATION_INTERVAL_SECS}s (1 hour). Current next rotation:{' '}
                        {keySpec.rotation_policy.next_rotation_at
                          ? formatDate(keySpec.rotation_policy.next_rotation_at)
                          : 'unscheduled'}
                        .
                      </p>
                    </div>
                  )}
                </div>

                <div className="flex justify-end">
                  <Button type="submit" size="sm" loading={savingPolicy}>
                    Save Policy
                  </Button>
                </div>
              </form>
            </section>

            <section className="space-y-3 border-t border-[var(--tc-border)] pt-5">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--tc-text-subtle)]">
                  Key Versions
                </h3>
                <span className="text-xs text-[var(--tc-text-muted)]">
                  {versions.length} total
                </span>
              </div>
              {versionsForbidden ? (
                <Alert variant="warning">
                  Permission denied (403) when loading key version metadata.
                </Alert>
              ) : versionsQuery.isError ? (
                <Alert variant="error">
                  {versionsQuery.error instanceof Error
                    ? versionsQuery.error.message
                    : 'Unable to load key versions.'}
                </Alert>
              ) : versionsQuery.isLoading ? (
                <div className="flex items-center gap-2 py-6 text-xs text-[var(--tc-text-muted)]">
                  <Spinner size="sm" />
                  <span>Loading versions…</span>
                </div>
              ) : versions.length === 0 ? (
                <p className="text-xs text-[var(--tc-text-muted)]">No versions reported.</p>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-[var(--tc-border)]">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 font-medium uppercase tracking-wider text-[var(--tc-text-subtle)]">
                        <th className="px-4 py-2.5">Version</th>
                        <th className="px-4 py-2.5">State</th>
                        <th className="px-4 py-2.5">Created</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--tc-border)]">
                      {versions.map((ver) => (
                        <tr key={ver.version}>
                          <td className="px-4 py-2.5 font-mono font-medium text-[var(--tc-text)]">
                            v{ver.version}
                          </td>
                          <td className="px-4 py-2.5">
                            <Badge variant={versionStateBadge(ver.state)}>
                              {ver.state}
                            </Badge>
                          </td>
                          <td className="px-4 py-2.5 text-[var(--tc-text-muted)]">
                            {formatDate(ver.created_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </div>
      </div>

      <ConfirmModal
        open={deleteModalOpen}
        onClose={() => {
          if (!schedulingDelete) setDeleteModalOpen(false);
        }}
        onConfirm={() => void handleScheduleDelete()}
        title={`Schedule deletion for "${keySpec.name}"`}
        description="This marks the key spec as PendingDeletion. After the grace period elapses, its wrapped key material will become eligible for permanent removal."
        confirmLabel="Schedule Deletion"
        variant="danger"
        loading={schedulingDelete}
        requireText={keySpec.name}
        error={deleteError}
      >
        <div className="space-y-1.5">
          <label
            htmlFor={gracePeriodId}
            className="block text-xs font-medium text-[var(--tc-text-muted)]"
          >
            Grace period (seconds)
          </label>
          <input
            id={gracePeriodId}
            type="number"
            min={MIN_GRACE_PERIOD_SECS}
            max={MAX_GRACE_PERIOD_SECS}
            value={gracePeriodInput}
            onChange={(e) => setGracePeriodInput(e.target.value)}
            className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
          />
          <p className="text-[11px] text-[var(--tc-text-subtle)]">
            Allowed range: {MIN_GRACE_PERIOD_SECS}s (24h) to {MAX_GRACE_PERIOD_SECS}s (90d).
          </p>
        </div>
      </ConfirmModal>

      <ConfirmModal
        open={purgeModalOpen}
        onClose={() => {
          if (!purging) setPurgeModalOpen(false);
        }}
        onConfirm={() => void handlePurgeVersions()}
        title={`Purge old versions of "${keySpec.name}"`}
        description={
          <>
            Permanently destroys wrapped DEKs strictly below minimum decryption version{' '}
            <strong className="text-[var(--tc-text)]">
              v{keySpec.min_decryption_version}
            </strong>
            . Any ciphertexts encrypted under destroyed versions will no longer be decryptable.
          </>
        }
        confirmLabel="Purge Old Versions"
        variant="danger"
        loading={purging}
        error={purgeError}
      />
    </>
  );
}

export function KeysPage() {
  const queryClient = useQueryClient();
  const { namespace } = useAuth();

  const [offset, setOffset] = useState(0);
  const [selectedKey, setSelectedKey] = useState<KeySpec | null>(null);
  const [pageNotice, setPageNotice] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newNameTouched, setNewNameTouched] = useState(false);
  const [newAlgorithm, setNewAlgorithm] = useState<CipherAlgorithm>('HkdfAes256Gcm');
  const [newFormat, setNewFormat] = useState('decimal');
  const isFf1 = newAlgorithm === 'FpeFf1';
  const [newAllowedOps, setNewAllowedOps] = useState<number>(KeyUsageBit.ALL);
  const [newRequireAad, setNewRequireAad] = useState(false);
  const [newMaxPayloadBytes, setNewMaxPayloadBytes] = useState(
    String(DEFAULT_MAX_PAYLOAD_BYTES),
  );
  const [newAutoRotate, setNewAutoRotate] = useState(false);
  const [newIntervalSecs, setNewIntervalSecs] = useState(
    String(DEFAULT_ROTATION_INTERVAL_SECS),
  );
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const nameId = useId();
  const algoId = useId();
  const maxPayloadId = useId();
  const intervalId = useId();

  useEffect(() => {
    setOffset(0);
    setSelectedKey(null);
    setPageNotice(null);
  }, [namespace]);

  useEffect(() => {
    if (!createOpen) {
      setNewName('');
      setNewNameTouched(false);
      setNewAlgorithm('HkdfAes256Gcm');
      setNewFormat('decimal');
      setNewAllowedOps(KeyUsageBit.ALL);
      setNewRequireAad(false);
      setNewMaxPayloadBytes(String(DEFAULT_MAX_PAYLOAD_BYTES));
      setNewAutoRotate(false);
      setNewIntervalSecs(String(DEFAULT_ROTATION_INTERVAL_SECS));
      setCreateError(null);
    }
  }, [createOpen]);

  const listQuery = useQuery({
    queryKey: ['keys', namespace, offset, PAGE_SIZE],
    queryFn: () => api.listKeySpecs(namespace, { offset, limit: PAGE_SIZE }),
    retry: false,
  });

  const isForbidden =
    listQuery.error instanceof ApiError && listQuery.error.status === 403;
  const items: KeySpec[] = !isForbidden && listQuery.data?.items ? listQuery.data.items : [];
  const total = !isForbidden ? listQuery.data?.total ?? 0 : 0;

  const slugError = validateKeySlug(newName);
  const showSlugError = newNameTouched && slugError !== null;

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setNewNameTouched(true);
    setCreateError(null);

    if (slugError) return;

    const maxBytes = Number.parseInt(newMaxPayloadBytes, 10);
    if (!Number.isFinite(maxBytes) || maxBytes < 1) {
      setCreateError('Max payload bytes must be a positive integer.');
      return;
    }

    let parsedInterval: number | null = null;
    if (newAutoRotate) {
      parsedInterval = Number.parseInt(newIntervalSecs, 10);
      if (!Number.isFinite(parsedInterval) || parsedInterval < MIN_ROTATION_INTERVAL_SECS) {
        setCreateError(
          `Rotation interval must be at least ${MIN_ROTATION_INTERVAL_SECS} seconds when auto-rotate is enabled.`,
        );
        return;
      }
    }

    setCreating(true);
    try {
      const created = await api.createKeySpec(namespace, {
        name: newName,
        algorithm: newAlgorithm,
        ...(isFf1 ? { ff1_format: newFormat } : {}),
        allowed_ops: isFf1 ? newAllowedOps & ~KeyUsageBit.ENVELOPE : newAllowedOps,
        require_aad: isFf1 || newRequireAad,
        max_payload_bytes: maxBytes,
        rotation_policy: {
          auto_rotate: newAutoRotate,
          interval_secs: newAutoRotate ? parsedInterval : null,
          next_rotation_at: null,
        },
      });
      await queryClient.invalidateQueries({ queryKey: ['keys', namespace] });
      setCreateOpen(false);
      setPageNotice(`Created key spec "${created.name}".`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setCreateError('Permission denied (403): your token lacks KeyCreate rights.');
      } else {
        setCreateError(
          err instanceof Error ? err.message : 'Failed to create key spec.',
        );
      }
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--tc-text)]">
            Key Specs
          </h1>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            Manage named encryption keys, rotation policies, and version lifecycles in{' '}
            <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--tc-text)]">
              {namespace}
            </code>
            .
          </p>
        </div>
        <Button
          onClick={() => setCreateOpen(true)}
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
        >
          Create Key Spec
        </Button>
      </div>

      {pageNotice && (
        <Alert variant="success" onDismiss={() => setPageNotice(null)}>
          {pageNotice}
        </Alert>
      )}

      {isForbidden ? (
        <div className="space-y-4">
          <Alert variant="warning" title="Permission denied">
            Your current token received 403 Forbidden when listing key specs in{' '}
            <code className="font-mono">{namespace}</code>.
          </Alert>
          <EmptyState
            icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
            title="Key specs restricted"
            description="Request KeyRead permission for this namespace to inspect key specifications."
          />
        </div>
      ) : listQuery.isError ? (
        <Alert variant="error" title="Failed to load key specs">
          {listQuery.error instanceof Error
            ? listQuery.error.message
            : 'Unable to retrieve key specs.'}
        </Alert>
      ) : (
        <Card>
          <CardContent className="p-0">
            {listQuery.isLoading ? (
              <div className="flex items-center justify-center gap-2 py-12 text-sm text-[var(--tc-text-muted)]">
                <Spinner size="md" />
                <span>Loading key specs…</span>
              </div>
            ) : items.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={<KeyRound className="h-5 w-5" aria-hidden="true" />}
                  title="No key specs in this namespace"
                  description="Create a named key spec to begin encrypting payloads or generating data keys."
                  action={
                    <Button
                      size="sm"
                      onClick={() => setCreateOpen(true)}
                      leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Create Key Spec
                    </Button>
                  }
                />
              </div>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 text-xs font-medium uppercase tracking-wider text-[var(--tc-text-subtle)]">
                        <th className="px-5 py-3">Name</th>
                        <th className="px-5 py-3">Algorithm</th>
                        <th className="px-5 py-3">Version</th>
                        <th className="px-5 py-3">State</th>
                        <th className="px-5 py-3">Auto-Rotate</th>
                        <th className="px-5 py-3">Created</th>
                        <th className="px-5 py-3 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--tc-border)]">
                      {items.map((spec) => {
                        const badge = keyStateBadge(spec.state);
                        const ops = formatUsageSummary(spec.allowed_ops);
                        return (
                          <tr
                            key={spec.id}
                            className="transition-colors hover:bg-[var(--tc-surface-hover)]/50"
                          >
                            <td className="px-5 py-3">
                              <button
                                type="button"
                                onClick={() => setSelectedKey(spec)}
                                className="font-mono text-xs font-semibold text-[var(--tc-accent)] hover:text-[var(--tc-accent-hover)] hover:underline cursor-pointer"
                              >
                                {spec.name}
                              </button>
                              <div className="mt-0.5 text-[11px] text-[var(--tc-text-subtle)]">
                                {ops.length > 0 ? ops.join(', ') : 'No ops'}
                                {spec.require_aad ? ' · AAD required' : ''}
                              </div>
                            </td>
                            <td className="px-5 py-3">
                              <Badge variant="info">{spec.algorithm}</Badge>
                            </td>
                            <td className="px-5 py-3 font-mono text-xs text-[var(--tc-text)]">
                              v{spec.current_version}
                            </td>
                            <td className="px-5 py-3">
                              <Badge variant={badge.variant} dot>
                                {badge.label}
                              </Badge>
                              {isPendingDeletion(spec.state) && (
                                <div className="mt-0.5 text-[11px] text-[var(--tc-text-subtle)]">
                                  After {formatDate(spec.state.PendingDeletion.delete_after)}
                                </div>
                              )}
                            </td>
                            <td className="px-5 py-3 text-xs text-[var(--tc-text-muted)]">
                              {spec.rotation_policy.auto_rotate
                                ? `Every ${formatDuration(spec.rotation_policy.interval_secs)}`
                                : 'Manual'}
                            </td>
                            <td className="px-5 py-3 text-xs text-[var(--tc-text-muted)]">
                              {formatDate(spec.created_at)}
                            </td>
                            <td className="px-5 py-3 text-right">
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => setSelectedKey(spec)}
                              >
                                Inspect
                              </Button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <div className="border-t border-[var(--tc-border)] px-5 pb-4">
                  <Pagination
                    offset={offset}
                    limit={PAGE_SIZE}
                    total={total}
                    onPageChange={setOffset}
                    disabled={listQuery.isFetching}
                  />
                </div>
              </>
            )}
          </CardContent>
        </Card>
      )}

      <Modal
        open={createOpen}
        onClose={() => {
          if (!creating) setCreateOpen(false);
        }}
        title="Create Key Spec"
        description={`Define a new logical key specification in namespace "${namespace}".`}
        size="lg"
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => setCreateOpen(false)}
              disabled={creating}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-key-form"
              loading={creating}
              disabled={slugError !== null}
            >
              Create Key Spec
            </Button>
          </>
        }
      >
        <form id="create-key-form" onSubmit={handleCreate} className="space-y-4">
          {createError && <Alert variant="error">{createError}</Alert>}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor={nameId}
                className="block text-xs font-medium text-[var(--tc-text-muted)]"
              >
                Key spec name
              </label>
              <input
                id={nameId}
                type="text"
                value={newName}
                onChange={(e) => {
                  setNewName(e.target.value);
                  if (!newNameTouched) setNewNameTouched(true);
                }}
                onBlur={() => setNewNameTouched(true)}
                placeholder="payments-primary"
                autoComplete="off"
                spellCheck={false}
                aria-invalid={showSlugError}
                className={`w-full rounded-lg border bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:outline-none focus:ring-2 ${
                  showSlugError
                    ? 'border-[var(--tc-danger)] focus:border-[var(--tc-danger)] focus:ring-[var(--tc-danger)]/30'
                    : 'border-[var(--tc-border-strong)] focus:border-[var(--tc-accent)] focus:ring-[var(--tc-accent)]/30'
                }`}
              />
              {showSlugError ? (
                <p role="alert" className="text-xs text-[var(--tc-danger)]">
                  {slugError}
                </p>
              ) : (
                <p className="text-[11px] text-[var(--tc-text-subtle)]">
                  Lowercase letters, digits, hyphens, and underscores (1–128 chars).
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor={algoId}
                className="block text-xs font-medium text-[var(--tc-text-muted)]"
              >
                Algorithm
              </label>
              <select
                id={algoId}
                value={newAlgorithm}
                onChange={(e) => setNewAlgorithm(e.target.value as CipherAlgorithm)}
                className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
              >
                {ALGORITHMS.map((alg) => (
                  <option key={alg} value={alg}>
                    {alg}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {isFf1 && (
            <label className="block text-sm">
              FF1 format
              <input list="ff1-formats" required value={newFormat} onChange={e => setNewFormat(e.target.value)}
                className="my-2 block w-full rounded border bg-[var(--tc-bg)] p-2" />
              <datalist id="ff1-formats">
                {['decimal', 'pan', 'ssn', 'iban'].map(f => <option key={f} value={f} />)}
              </datalist>
              Choose a preset or enter custom: followed by a unique ASCII alphabet.
            </label>
          )}
          <fieldset className="space-y-2">
            <legend className="text-xs font-medium text-[var(--tc-text-muted)]">
              Allowed Operations (bitmask)
            </legend>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {USAGE_OPTIONS.filter(opt => !isFf1 || opt.bit !== KeyUsageBit.ENVELOPE).map((opt) => (
                <label
                  key={opt.bit}
                  className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] px-3 py-2 text-xs text-[var(--tc-text)]"
                >
                  <input
                    type="checkbox"
                    checked={(newAllowedOps & opt.bit) !== 0}
                    onChange={() => setNewAllowedOps((prev) => prev ^ opt.bit)}
                    className="mt-0.5 h-3.5 w-3.5 rounded accent-[var(--tc-accent)]"
                  />
                  <span>
                    <span className="font-medium">{opt.label}</span>
                    <span className="block text-[11px] text-[var(--tc-text-subtle)]">
                      {opt.description}
                    </span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor={maxPayloadId}
                className="block text-xs font-medium text-[var(--tc-text-muted)]"
              >
                Max payload bytes
              </label>
              <input
                id={maxPayloadId}
                type="number"
                min={1}
                value={newMaxPayloadBytes}
                onChange={(e) => setNewMaxPayloadBytes(e.target.value)}
                className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
              />
            </div>

            <div className="flex items-end pb-2">
              <label className="flex cursor-pointer items-center gap-2 text-sm text-[var(--tc-text)]">
                <input
                  type="checkbox"
                  checked={isFf1 || newRequireAad} disabled={isFf1}
                  onChange={(e) => setNewRequireAad(e.target.checked)}
                  className="h-4 w-4 rounded accent-[var(--tc-accent)]"
                />
                Require AAD on operations
              </label>
            </div>
          </div>

          <div className="space-y-3 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3.5">
            <label className="flex cursor-pointer items-center gap-2 text-sm text-[var(--tc-text)]">
              <input
                type="checkbox"
                checked={newAutoRotate}
                onChange={(e) => setNewAutoRotate(e.target.checked)}
                className="h-4 w-4 rounded accent-[var(--tc-accent)]"
              />
              Enable automatic rotation
            </label>
            {newAutoRotate && (
              <div className="space-y-1.5">
                <label
                  htmlFor={intervalId}
                  className="block text-xs font-medium text-[var(--tc-text-muted)]"
                >
                  Rotation interval (seconds)
                </label>
                <input
                  id={intervalId}
                  type="number"
                  min={MIN_ROTATION_INTERVAL_SECS}
                  value={newIntervalSecs}
                  onChange={(e) => setNewIntervalSecs(e.target.value)}
                  className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-surface)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                />
                <p className="text-[11px] text-[var(--tc-text-subtle)]">
                  Minimum {MIN_ROTATION_INTERVAL_SECS}s (1 hour).
                </p>
              </div>
            )}
          </div>
        </form>
      </Modal>

      {selectedKey && (
        <KeyDetailDrawer
          namespace={namespace}
          keySpec={selectedKey}
          onClose={() => setSelectedKey(null)}
          onUpdated={(updated) => setSelectedKey(updated)}
        />
      )}
    </div>
  );
}
