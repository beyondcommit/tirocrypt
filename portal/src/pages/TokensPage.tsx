import { useEffect, useId, useMemo, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, ShieldAlert, Ticket, Trash2 } from 'lucide-react';
import { ApiError, api } from '../api/client';
import type { Policy, ServiceTokenMetadata } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { getPortalConfig } from '../config/brand';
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
  SecretReveal,
  Spinner,
  type BadgeVariant,
} from '../components/ui';

const PAGE_SIZE = 20;
const DEFAULT_TTL_SECS = 3600;
const DEFAULT_MAX_TTL_SECS = 86400;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const TTL_PRESETS: readonly { label: string; secs: number }[] = [
  { label: '1h', secs: 3600 },
  { label: '8h', secs: 28800 },
  { label: '24h', secs: 86400 },
];

interface EphemeralMintedToken {
  token: string;
  name: string;
  id: string;
  namespace: string;
  expiresAt: string;
}

function getTokenStatus(
  token: ServiceTokenMetadata,
): { variant: BadgeVariant; label: string; isInactive: boolean } {
  if (token.revoked_at) {
    return { variant: 'danger', label: 'Revoked', isInactive: true };
  }
  const expiresMs = Date.parse(token.expires_at);
  if (!Number.isNaN(expiresMs) && expiresMs <= Date.now()) {
    return { variant: 'warning', label: 'Expired', isInactive: true };
  }
  return { variant: 'success', label: 'Active', isInactive: false };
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

function shortId(id: string): string {
  return id.length > 13 ? `${id.slice(0, 8)}…` : id;
}

export function TokensPage() {
  const config = getPortalConfig();
  const queryClient = useQueryClient();
  const { namespace } = useAuth();

  const [offset, setOffset] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);

  const [mintOpen, setMintOpen] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [ttlSecs, setTtlSecs] = useState(String(DEFAULT_TTL_SECS));
  const [selectedPolicyIds, setSelectedPolicyIds] = useState<string[]>([]);
  const [manualPolicyIds, setManualPolicyIds] = useState('');
  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);

  // Kept strictly in React state; cleared on dialog close, namespace change, and unmount.
  const [mintedToken, setMintedToken] = useState<EphemeralMintedToken | null>(null);

  const [revokingToken, setRevokingToken] = useState<ServiceTokenMetadata | null>(
    null,
  );
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const nameId = useId();
  const ttlId = useId();
  const manualPoliciesId = useId();

  useEffect(() => {
    return () => {
      setMintedToken(null);
    };
  }, []);

  useEffect(() => {
    setOffset(0);
    setMintOpen(false);
    setMintedToken(null);
    setRevokingToken(null);
    setNotice(null);
  }, [namespace]);

  useEffect(() => {
    if (!mintOpen) {
      setTokenName('');
      setTtlSecs(String(DEFAULT_TTL_SECS));
      setSelectedPolicyIds([]);
      setManualPolicyIds('');
      setMintError(null);
    }
  }, [mintOpen]);

  const listQuery = useQuery({
    queryKey: ['tokens', namespace, offset, PAGE_SIZE],
    queryFn: () => api.listTokens(namespace, { offset, limit: PAGE_SIZE }),
    retry: false,
  });

  const policiesQuery = useQuery({
    queryKey: ['policies', namespace, 'token-picker'],
    queryFn: () => api.listPolicies(namespace, { limit: 100 }),
    retry: false,
  });

  const isForbidden =
    listQuery.error instanceof ApiError && listQuery.error.status === 403;
  const items: ServiceTokenMetadata[] =
    !isForbidden && listQuery.data?.items ? listQuery.data.items : [];
  const total = !isForbidden ? listQuery.data?.total ?? 0 : 0;

  const policiesForbidden =
    policiesQuery.error instanceof ApiError && policiesQuery.error.status === 403;
  const availablePolicies: Policy[] =
    !policiesForbidden && policiesQuery.data?.items
      ? policiesQuery.data.items
      : [];

  const policyNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of availablePolicies) {
      map.set(p.id, p.name);
    }
    return map;
  }, [availablePolicies]);

  const togglePolicyId = (id: string) => {
    setSelectedPolicyIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleMint = async (event: FormEvent) => {
    event.preventDefault();
    setMintError(null);

    const cleanedName = tokenName.trim();
    if (!cleanedName) {
      setMintError('Token name is required.');
      return;
    }

    const parsedTtl = Number.parseInt(ttlSecs, 10);
    if (!Number.isFinite(parsedTtl) || parsedTtl < 1) {
      setMintError('TTL must be a positive number of seconds.');
      return;
    }

    let policyIds: string[];
    if (policiesForbidden) {
      const tokens = manualPolicyIds
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const invalid = tokens.find((s) => !UUID_RE.test(s));
      if (invalid) {
        setMintError(`Invalid policy UUID: "${invalid}".`);
        return;
      }
      policyIds = Array.from(new Set(tokens));
    } else {
      policyIds = selectedPolicyIds;
    }

    if (policyIds.length === 0) {
      setMintError('Select or enter at least one policy ID.');
      return;
    }

    const targetNamespace = namespace;
    setMinting(true);
    try {
      // Call api.createToken directly so raw token material never enters TanStack Query cache.
      const created = await api.createToken(targetNamespace, {
        name: cleanedName,
        policy_ids: policyIds,
        ttl_secs: parsedTtl,
      });
      await queryClient.invalidateQueries({ queryKey: ['tokens', targetNamespace] });
      setMintOpen(false);
      setMintedToken({
        token: created.token,
        name: created.metadata.name,
        id: created.metadata.id,
        namespace: targetNamespace,
        expiresAt: created.metadata.expires_at,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setMintError(
          'Permission denied (403): your token lacks TokenAdmin rights.',
        );
      } else {
        setMintError(
          err instanceof Error ? err.message : 'Failed to mint scoped token.',
        );
      }
    } finally {
      setMinting(false);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokingToken) return;
    setRevokeError(null);
    setRevoking(true);
    try {
      await api.revokeToken(namespace, revokingToken.id);
      await queryClient.invalidateQueries({ queryKey: ['tokens', namespace] });
      setNotice(`Revoked token "${revokingToken.name}".`);
      setRevokingToken(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setRevokeError(
          'Permission denied (403): your token lacks TokenAdmin rights.',
        );
      } else {
        setRevokeError(
          err instanceof Error ? err.message : 'Failed to revoke token.',
        );
      }
    } finally {
      setRevoking(false);
    }
  };

  const handleDismissMinted = () => {
    const mintedName = mintedToken?.name;
    const mintedNamespace = mintedToken?.namespace;
    setMintedToken(null);
    if (mintedName) {
      setNotice(
        `Token "${mintedName}" in namespace "${mintedNamespace}" minted and cleared from browser memory.`,
      );
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--tc-text)]">
            Scoped Tokens
          </h1>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            Mint short-lived {config.brandName} service tokens and revoke compromised credentials in{' '}
            <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--tc-text)]">
              {namespace}
            </code>
            . Raw token hashes are never exposed.
          </p>
        </div>
        <Button
          onClick={() => setMintOpen(true)}
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
        >
          Mint Scoped Token
        </Button>
      </div>

      {notice && (
        <Alert variant="success" onDismiss={() => setNotice(null)}>
          {notice}
        </Alert>
      )}

      {isForbidden ? (
        <div className="space-y-4">
          <Alert variant="warning" title="Permission denied">
            Your current token received 403 Forbidden when listing tokens in{' '}
            <code className="font-mono">{namespace}</code>.
          </Alert>
          <EmptyState
            icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
            title="Token management restricted"
            description="Request TokenAdmin permission for this namespace to list, mint, or revoke scoped tokens."
          />
        </div>
      ) : listQuery.isError ? (
        <Alert variant="error" title="Failed to load tokens">
          {listQuery.error instanceof Error
            ? listQuery.error.message
            : 'Unable to retrieve service token metadata.'}
        </Alert>
      ) : (
        <Card>
          <CardContent className="p-0">
            {listQuery.isLoading ? (
              <div className="flex items-center justify-center gap-2 py-12 text-sm text-[var(--tc-text-muted)]">
                <Spinner size="md" />
                <span>Loading tokens…</span>
              </div>
            ) : items.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={<Ticket className="h-5 w-5" aria-hidden="true" />}
                  title="No service tokens in this namespace"
                  description="Mint a policy-scoped token for workloads or operators."
                  action={
                    <Button
                      size="sm"
                      onClick={() => setMintOpen(true)}
                      leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Mint Scoped Token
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
                        <th className="px-5 py-3">Policies</th>
                        <th className="px-5 py-3">Created By</th>
                        <th className="px-5 py-3">Expires</th>
                        <th className="px-5 py-3">Status</th>
                        <th className="px-5 py-3 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--tc-border)]">
                      {items.map((tok) => {
                        const status = getTokenStatus(tok);
                        return (
                          <tr
                            key={tok.id}
                            className="transition-colors hover:bg-[var(--tc-surface-hover)]/50"
                          >
                            <td className="px-5 py-3">
                              <div className="font-mono text-xs font-semibold text-[var(--tc-text)]">
                                {tok.name}
                              </div>
                              <div className="mt-0.5 font-mono text-[11px] text-[var(--tc-text-subtle)]">
                                {tok.id}
                              </div>
                            </td>
                            <td className="px-5 py-3">
                              <div className="flex flex-wrap gap-1">
                                {tok.policy_ids.map((pid) => (
                                  <Badge key={pid} variant="neutral">
                                    <span className="font-mono">
                                      {policyNameMap.get(pid) ?? shortId(pid)}
                                    </span>
                                  </Badge>
                                ))}
                              </div>
                            </td>
                            <td className="px-5 py-3 font-mono text-xs text-[var(--tc-text-muted)]">
                              {tok.created_by}
                            </td>
                            <td className="px-5 py-3 text-xs text-[var(--tc-text-muted)]">
                              {formatDate(tok.expires_at)}
                            </td>
                            <td className="px-5 py-3">
                              <Badge variant={status.variant} dot>
                                {status.label}
                              </Badge>
                            </td>
                            <td className="px-5 py-3 text-right">
                              <Button
                                variant="danger"
                                size="sm"
                                disabled={Boolean(tok.revoked_at)}
                                aria-label={`Revoke token ${tok.name}`}
                                onClick={() => {
                                  setRevokeError(null);
                                  setRevokingToken(tok);
                                }}
                                leftIcon={
                                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                }
                              >
                                Revoke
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
        open={mintOpen}
        onClose={() => {
          if (!minting) setMintOpen(false);
        }}
        title="Mint Scoped Token"
        description={`Create a bearer token (${config.tokenPrefix}…) scoped to selected policies in "${namespace}".`}
        size="lg"
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => setMintOpen(false)}
              disabled={minting}
            >
              Cancel
            </Button>
            <Button type="submit" form="mint-token-form" loading={minting}>
              Mint Token
            </Button>
          </>
        }
      >
        <form id="mint-token-form" onSubmit={handleMint} className="space-y-4">
          {mintError && <Alert variant="error">{mintError}</Alert>}

          <div className="space-y-1.5">
            <label
              htmlFor={nameId}
              className="block text-xs font-medium text-[var(--tc-text-muted)]"
            >
              Token name / description
            </label>
            <input
              id={nameId}
              type="text"
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
              placeholder="checkout-api-worker"
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor={ttlId}
              className="block text-xs font-medium text-[var(--tc-text-muted)]"
            >
              TTL (seconds)
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <input
                id={ttlId}
                type="number"
                min={1}
                value={ttlSecs}
                onChange={(e) => setTtlSecs(e.target.value)}
                className="w-40 rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
              />
              {TTL_PRESETS.map((preset) => (
                <Button
                  key={preset.secs}
                  variant="secondary"
                  size="sm"
                  onClick={() => setTtlSecs(String(preset.secs))}
                >
                  {preset.label}
                </Button>
              ))}
            </div>
            <p className="text-[11px] text-[var(--tc-text-subtle)]">
              Server default maximum TTL is {DEFAULT_MAX_TTL_SECS}s (24h).
            </p>
          </div>

          {policiesForbidden ? (
            <div className="space-y-2">
              <Alert variant="warning">
                Unable to list policies (403 Forbidden). Enter comma-separated policy UUIDs manually.
              </Alert>
              <label
                htmlFor={manualPoliciesId}
                className="block text-xs font-medium text-[var(--tc-text-muted)]"
              >
                Policy UUIDs (comma-separated)
              </label>
              <textarea
                id={manualPoliciesId}
                rows={3}
                value={manualPolicyIds}
                onChange={(e) => setManualPolicyIds(e.target.value)}
                placeholder="00000000-0000-0000-0000-000000000001, 00000000-0000-0000-0000-000000000002"
                spellCheck={false}
                className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
              />
            </div>
          ) : (
            <fieldset className="space-y-2">
              <legend className="text-xs font-medium text-[var(--tc-text-muted)]">
                Attached Policies
              </legend>
              {policiesQuery.isLoading ? (
                <div className="flex items-center gap-2 py-3 text-xs text-[var(--tc-text-muted)]">
                  <Spinner size="sm" />
                  <span>Loading policies…</span>
                </div>
              ) : policiesQuery.isError ? (
                <Alert variant="error">
                  {policiesQuery.error instanceof Error
                    ? policiesQuery.error.message
                    : 'Unable to load policies.'}
                </Alert>
              ) : availablePolicies.length === 0 ? (
                <Alert variant="info">
                  No policies exist in namespace &quot;{namespace}&quot;. Create a policy first.
                </Alert>
              ) : (
                <div className="max-h-52 space-y-1.5 overflow-y-auto rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-2.5">
                  {availablePolicies.map((policy) => (
                    <label
                      key={policy.id}
                      className="flex cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-2 text-xs hover:bg-[var(--tc-surface-hover)]/60"
                    >
                      <span className="flex items-center gap-2.5">
                        <input
                          type="checkbox"
                          checked={selectedPolicyIds.includes(policy.id)}
                          onChange={() => togglePolicyId(policy.id)}
                          className="h-3.5 w-3.5 rounded accent-[var(--tc-accent)]"
                        />
                        <span className="font-mono font-medium text-[var(--tc-text)]">
                          {policy.name}
                        </span>
                      </span>
                      <span className="font-mono text-[11px] text-[var(--tc-text-subtle)]">
                        {shortId(policy.id)}
                      </span>
                    </label>
                  ))}
                </div>
              )}
            </fieldset>
          )}
        </form>
      </Modal>

      <SecretReveal
        open={mintedToken !== null}
        title="Scoped token minted"
        description={
          mintedToken
            ? `Token "${mintedToken.name}" in namespace "${mintedToken.namespace}" expires at ${formatDate(
                mintedToken.expiresAt,
              )}. Copy it now — it will never be displayed again.`
            : undefined
        }
        secrets={
          mintedToken
            ? [
                {
                  label: 'Scoped Token',
                  hint: `Prefix: ${config.tokenPrefix}`,
                  value: mintedToken.token,
                },
              ]
            : []
        }
        acknowledgmentLabel="I have securely copied this token and understand it will be wiped from memory when this dialog closes."
        onDone={handleDismissMinted}
      />

      <ConfirmModal
        open={revokingToken !== null}
        onClose={() => {
          if (!revoking) setRevokingToken(null);
        }}
        onConfirm={() => void handleConfirmRevoke()}
        title={
          revokingToken ? `Revoke token "${revokingToken.name}"` : 'Revoke token'
        }
        description="Revoking this token immediately prevents it from authenticating future requests. This action cannot be undone."
        confirmLabel="Revoke Token"
        variant="danger"
        loading={revoking}
        error={revokeError}
      />
    </div>
  );
}
