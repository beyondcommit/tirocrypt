import { useEffect, useId, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRightLeft, Layers, Plus, ShieldAlert } from 'lucide-react';
import { ApiError, api } from '../api/client';
import type { Namespace } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  EmptyState,
  Modal,
  Pagination,
  Spinner,
} from '../components/ui';

const PAGE_SIZE = 20;
const NAMESPACE_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

function validateNamespaceSlug(raw: string): string | null {
  if (raw.length === 0) {
    return 'Namespace name is required.';
  }
  if (raw.length > 63) {
    return 'Namespace name must be 63 characters or fewer.';
  }
  if (!/^[a-z0-9]/.test(raw)) {
    return 'Namespace name must start with a lowercase letter (a-z) or digit (0-9).';
  }
  if (!NAMESPACE_SLUG_RE.test(raw)) {
    return 'Namespace name may only contain lowercase letters, digits, and hyphens (-).';
  }
  return null;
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

export function NamespacesPage() {
  const queryClient = useQueryClient();
  const { namespace: activeNamespace, setNamespace } = useAuth();

  const [offset, setOffset] = useState(0);
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{
    message: string;
    switchTo?: string;
  } | null>(null);

  const nameInputId = useId();
  const nameHintId = useId();
  const nameErrorId = useId();

  useEffect(() => {
    if (!createOpen) {
      setNewName('');
      setNameTouched(false);
      setCreateError(null);
    }
  }, [createOpen]);

  const listQuery = useQuery({
    queryKey: ['namespaces', 'list', offset, PAGE_SIZE],
    queryFn: () => api.listNamespaces({ offset, limit: PAGE_SIZE }),
    retry: false,
  });

  const isForbidden =
    listQuery.error instanceof ApiError && listQuery.error.status === 403;
  const items: Namespace[] = !isForbidden && listQuery.data?.items ? listQuery.data.items : [];
  const total = !isForbidden ? listQuery.data?.total ?? 0 : 0;

  const slugError = validateNamespaceSlug(newName);
  const showSlugError = nameTouched && slugError !== null;

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setNameTouched(true);
    setCreateError(null);

    const validationError = validateNamespaceSlug(newName);
    if (validationError) return;

    setCreating(true);
    try {
      const created = await api.createNamespace({ name: newName });
      await queryClient.invalidateQueries({ queryKey: ['namespaces'] });
      setCreateOpen(false);
      setNotice({
        message: `Created namespace "${created.name}".`,
        switchTo: created.name,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setCreateError('Permission denied: your token lacks NamespaceAdmin rights.');
      } else {
        setCreateError(
          err instanceof Error ? err.message : 'Failed to create namespace.',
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
            Namespaces
          </h1>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            Tenant isolation boundaries with dedicated key-encryption-key derivation.
            Active namespace:{' '}
            <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--tc-text)]">
              {activeNamespace}
            </code>
          </p>
        </div>
        <Button
          onClick={() => setCreateOpen(true)}
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
        >
          Create Namespace
        </Button>
      </div>

      {notice && (
        <Alert
          variant="success"
          onDismiss={() => setNotice(null)}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>{notice.message}</span>
            {notice.switchTo && notice.switchTo !== activeNamespace && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setNamespace(notice.switchTo!);
                  setNotice({ message: `Switched active namespace to "${notice.switchTo}".` });
                }}
              >
                Switch to {notice.switchTo}
              </Button>
            )}
          </div>
        </Alert>
      )}

      {isForbidden ? (
        <div className="space-y-4">
          <Alert variant="warning" title="Permission denied">
            Your current credentials received 403 Forbidden when listing namespaces.
            You can still target a known namespace using the namespace selector in the top bar.
          </Alert>
          <EmptyState
            icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
            title="Namespace listing restricted"
            description="Request NamespaceAdmin permission to browse or create tenant namespaces."
          />
        </div>
      ) : listQuery.isError ? (
        <Alert variant="error" title="Failed to load namespaces">
          {listQuery.error instanceof Error
            ? listQuery.error.message
            : 'Unable to retrieve namespaces.'}
        </Alert>
      ) : (
        <Card>
          <CardContent className="p-0">
            {listQuery.isLoading ? (
              <div className="flex items-center justify-center gap-2 py-12 text-sm text-[var(--tc-text-muted)]">
                <Spinner size="md" />
                <span>Loading namespaces…</span>
              </div>
            ) : items.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={<Layers className="h-5 w-5" aria-hidden="true" />}
                  title="No namespaces found"
                  description="Create your first namespace to isolate tenant keys, policies, and tokens."
                  action={
                    <Button
                      size="sm"
                      onClick={() => setCreateOpen(true)}
                      leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Create Namespace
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
                        <th className="px-5 py-3">ID</th>
                        <th className="px-5 py-3">Status</th>
                        <th className="px-5 py-3">Created</th>
                        <th className="px-5 py-3 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--tc-border)]">
                      {items.map((ns) => {
                        const isActive = ns.name === activeNamespace;
                        const isDeleted = ns.deleted_at !== null;
                        return (
                          <tr
                            key={ns.id}
                            className="transition-colors hover:bg-[var(--tc-surface-hover)]/50"
                          >
                            <td className="px-5 py-3 font-mono text-xs font-medium text-[var(--tc-text)]">
                              <div className="flex items-center gap-2">
                                <span>{ns.name}</span>
                                {isActive && (
                                  <Badge variant="info" dot>
                                    Current
                                  </Badge>
                                )}
                              </div>
                            </td>
                            <td className="px-5 py-3 font-mono text-xs text-[var(--tc-text-muted)]">
                              {ns.id}
                            </td>
                            <td className="px-5 py-3">
                              {isDeleted ? (
                                <Badge variant="danger">Deleted</Badge>
                              ) : (
                                <Badge variant="success">Active</Badge>
                              )}
                            </td>
                            <td className="px-5 py-3 text-xs text-[var(--tc-text-muted)]">
                              {formatDate(ns.created_at)}
                            </td>
                            <td className="px-5 py-3 text-right">
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={isActive || isDeleted}
                                onClick={() => {
                                  setNamespace(ns.name);
                                  setNotice({
                                    message: `Switched active namespace to "${ns.name}".`,
                                  });
                                }}
                                leftIcon={
                                  <ArrowRightLeft
                                    className="h-3.5 w-3.5"
                                    aria-hidden="true"
                                  />
                                }
                              >
                                Switch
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
        title="Create Namespace"
        description="Provision a new isolated tenant boundary with its own derived namespace KEK."
        size="md"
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
              form="create-namespace-form"
              loading={creating}
              disabled={slugError !== null}
            >
              Create Namespace
            </Button>
          </>
        }
      >
        <form id="create-namespace-form" onSubmit={handleCreate} className="space-y-4">
          {createError && <Alert variant="error">{createError}</Alert>}
          <div className="space-y-1.5">
            <label
              htmlFor={nameInputId}
              className="block text-xs font-medium text-[var(--tc-text-muted)]"
            >
              Namespace slug
            </label>
            <input
              id={nameInputId}
              type="text"
              value={newName}
              onChange={(e) => {
                setNewName(e.target.value);
                if (!nameTouched) setNameTouched(true);
              }}
              onBlur={() => setNameTouched(true)}
              placeholder="payments-prod"
              autoComplete="off"
              spellCheck={false}
              aria-invalid={showSlugError}
              aria-describedby={showSlugError ? `${nameHintId} ${nameErrorId}` : nameHintId}
              className={`w-full rounded-lg border bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:outline-none focus:ring-2 ${
                showSlugError
                  ? 'border-[var(--tc-danger)] focus:border-[var(--tc-danger)] focus:ring-[var(--tc-danger)]/30'
                  : 'border-[var(--tc-border-strong)] focus:border-[var(--tc-accent)] focus:ring-[var(--tc-accent)]/30'
              }`}
            />
            <p id={nameHintId} className="text-xs text-[var(--tc-text-subtle)]">
              Must match <code>^[a-z0-9][a-z0-9-]&#123;0,62&#125;$</code> (1–63 lowercase alphanumeric characters or hyphens).
            </p>
            {showSlugError && (
              <p
                id={nameErrorId}
                role="alert"
                className="text-xs font-medium text-[var(--tc-danger)]"
              >
                {slugError}
              </p>
            )}
          </div>
        </form>
      </Modal>
    </div>
  );
}
