import { useEffect, useId, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Link2,
  Pencil,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import {
  ALL_ACTIONS,
  type Action,
  type Effect,
  type Policy,
  type PolicyBinding,
  type PolicyRule,
  type SubjectType,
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
} from '../components/ui';

const PAGE_SIZE = 20;
const VALID_ACTIONS_SET = new Set<string>(ALL_ACTIONS);

const ACTION_GROUPS: readonly { title: string; actions: readonly Action[] }[] = [
  {
    title: 'Data Plane',
    actions: [
      'Encrypt',
      'Decrypt',
      'Rewrap',
      'GenerateDataKey',
      'DecryptDataKey',
      'RewrapDataKey',
    ],
  },
  {
    title: 'Key Management',
    actions: ['KeyRead', 'KeyCreate', 'KeyUpdate', 'KeyRotate', 'KeyDelete'],
  },
  {
    title: 'Administration',
    actions: [
      'PolicyAdmin',
      'TokenAdmin',
      'AuditRead',
      'NamespaceAdmin',
      'SystemAdmin',
    ],
  },
];

function createDefaultRule(): PolicyRule {
  return {
    effect: 'Allow',
    key_spec_pattern: '*',
    actions: ['Encrypt', 'Decrypt'],
  };
}

function validateRules(value: unknown): { rules?: PolicyRule[]; error?: string } {
  if (!Array.isArray(value)) {
    return { error: 'Rules JSON must be an array of rule objects.' };
  }
  const normalized: PolicyRule[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      return { error: `Rule #${i + 1} must be a JSON object.` };
    }
    const rec = item as Record<string, unknown>;
    if (rec.effect !== 'Allow' && rec.effect !== 'Deny') {
      return {
        error: `Rule #${i + 1} must have effect "Allow" or "Deny".`,
      };
    }
    if (
      typeof rec.key_spec_pattern !== 'string' ||
      rec.key_spec_pattern.trim().length === 0
    ) {
      return {
        error: `Rule #${i + 1} must have a non-empty string key_spec_pattern.`,
      };
    }
    if (!Array.isArray(rec.actions)) {
      return { error: `Rule #${i + 1} must have an actions array.` };
    }
    const seen = new Set<Action>();
    for (const act of rec.actions) {
      if (typeof act !== 'string' || !VALID_ACTIONS_SET.has(act)) {
        return {
          error: `Rule #${i + 1} contains unknown action "${String(act)}".`,
        };
      }
      seen.add(act as Action);
    }
    normalized.push({
      effect: rec.effect,
      key_spec_pattern: rec.key_spec_pattern.trim(),
      actions: Array.from(seen),
    });
  }
  return { rules: normalized };
}

function parseRulesJson(raw: string): { rules?: PolicyRule[]; error?: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch (err) {
    return {
      error:
        err instanceof Error
          ? `Invalid JSON: ${err.message}`
          : 'Invalid JSON syntax.',
    };
  }
  return validateRules(parsed);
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

interface PolicyEditorModalProps {
  open: boolean;
  namespace: string;
  editingPolicy: Policy | null;
  onClose: () => void;
  onSaved: (policy: Policy, isEdit: boolean) => void;
}

function PolicyEditorModal({
  open,
  namespace,
  editingPolicy,
  onClose,
  onSaved,
}: PolicyEditorModalProps) {
  const isEdit = editingPolicy !== null;
  const [name, setName] = useState('');
  const [tab, setTab] = useState<'visual' | 'json'>('visual');
  const [rules, setRules] = useState<PolicyRule[]>([createDefaultRule()]);
  const [rawJson, setRawJson] = useState(() =>
    JSON.stringify([createDefaultRule()], null, 2),
  );
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const nameId = useId();
  const jsonTextareaId = useId();

  useEffect(() => {
    if (!open) return;
    const initialRules = editingPolicy
      ? editingPolicy.rules.map((r) => ({ ...r, actions: [...r.actions] }))
      : [createDefaultRule()];
    setName(editingPolicy?.name ?? '');
    setRules(initialRules);
    setRawJson(JSON.stringify(initialRules, null, 2));
    setTab('visual');
    setJsonError(null);
    setSubmitError(null);
  }, [open, editingPolicy]);

  const switchToTab = (next: 'visual' | 'json') => {
    if (next === tab) return;
    setSubmitError(null);
    if (next === 'json') {
      setRawJson(JSON.stringify(rules, null, 2));
      setJsonError(null);
      setTab('json');
      return;
    }
    const parsed = parseRulesJson(rawJson);
    if (parsed.error || !parsed.rules) {
      setJsonError(parsed.error ?? 'Invalid rules JSON.');
      return;
    }
    setRules(parsed.rules);
    setJsonError(null);
    setTab('visual');
  };

  const updateRule = (idx: number, patch: Partial<PolicyRule>) => {
    setRules((prev) =>
      prev.map((rule, i) => (i === idx ? { ...rule, ...patch } : rule)),
    );
  };

  const toggleAction = (idx: number, action: Action) => {
    setRules((prev) =>
      prev.map((rule, i) => {
        if (i !== idx) return rule;
        const exists = rule.actions.includes(action);
        return {
          ...rule,
          actions: exists
            ? rule.actions.filter((a) => a !== action)
            : [...rule.actions, action],
        };
      }),
    );
  };

  const toggleGroup = (idx: number, actions: readonly Action[]) => {
    setRules((prev) =>
      prev.map((rule, i) => {
        if (i !== idx) return rule;
        const allSelected = actions.every((a) => rule.actions.includes(a));
        if (allSelected) {
          const drop = new Set(actions);
          return { ...rule, actions: rule.actions.filter((a) => !drop.has(a)) };
        }
        const merged = new Set<Action>([...rule.actions, ...actions]);
        return { ...rule, actions: Array.from(merged) };
      }),
    );
  };

  const addRule = () => {
    setRules((prev) => [...prev, createDefaultRule()]);
  };

  const removeRule = (idx: number) => {
    setRules((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitError(null);
    setJsonError(null);

    const trimmedName = name.trim();
    if (!isEdit && !trimmedName) {
      setSubmitError('Policy name is required.');
      return;
    }

    let finalRules: PolicyRule[];
    if (tab === 'json') {
      const parsed = parseRulesJson(rawJson);
      if (parsed.error || !parsed.rules) {
        setJsonError(parsed.error ?? 'Invalid rules JSON.');
        return;
      }
      finalRules = parsed.rules;
      setRules(finalRules);
    } else {
      const check = validateRules(rules);
      if (check.error || !check.rules) {
        setSubmitError(check.error ?? 'Please fix invalid rules.');
        return;
      }
      finalRules = check.rules;
      setRawJson(JSON.stringify(finalRules, null, 2));
    }

    setSaving(true);
    try {
      const saved = isEdit
        ? await api.updatePolicy(namespace, editingPolicy.name, {
            rules: finalRules,
          })
        : await api.createPolicy(namespace, {
            name: trimmedName,
            rules: finalRules,
          });
      onSaved(saved, isEdit);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setSubmitError(
          'Permission denied (403): your token lacks PolicyAdmin rights.',
        );
      } else {
        setSubmitError(
          err instanceof Error ? err.message : 'Failed to save policy.',
        );
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => {
        if (!saving) onClose();
      }}
      title={isEdit ? `Edit Policy: ${editingPolicy.name}` : 'Create Policy'}
      description={
        isEdit
          ? 'Updates rules in place (PUT) with zero downtime while preserving existing bindings.'
          : `Create a new RBAC policy in namespace "${namespace}".`
      }
      size="xl"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={saving}>
            Cancel
          </Button>
          <Button type="submit" form="policy-editor-form" loading={saving}>
            {isEdit ? 'Save Changes' : 'Create Policy'}
          </Button>
        </>
      }
    >
      <form id="policy-editor-form" onSubmit={handleSubmit} className="space-y-4">
        {submitError && <Alert variant="error">{submitError}</Alert>}

        <div className="space-y-1.5">
          <label
            htmlFor={nameId}
            className="block text-xs font-medium text-[var(--tc-text-muted)]"
          >
            Policy name
          </label>
          <input
            id={nameId}
            type="text"
            value={name}
            disabled={isEdit}
            onChange={(e) => setName(e.target.value)}
            placeholder="payments-encrypt-only"
            autoComplete="off"
            spellCheck={false}
            className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] disabled:opacity-60 focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
          />
        </div>

        <div
          role="tablist"
          aria-label="Policy editor mode"
          className="inline-flex rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'visual'}
            onClick={() => switchToTab('visual')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              tab === 'visual'
                ? 'bg-[var(--tc-surface-elevated)] text-[var(--tc-text)] shadow-xs'
                : 'text-[var(--tc-text-muted)] hover:text-[var(--tc-text)]'
            }`}
          >
            Visual Builder
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'json'}
            onClick={() => switchToTab('json')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              tab === 'json'
                ? 'bg-[var(--tc-surface-elevated)] text-[var(--tc-text)] shadow-xs'
                : 'text-[var(--tc-text-muted)] hover:text-[var(--tc-text)]'
            }`}
          >
            Raw JSON
          </button>
        </div>

        {jsonError && <Alert variant="error">{jsonError}</Alert>}

        {tab === 'visual' ? (
          <div className="space-y-4">
            {rules.length === 0 ? (
              <EmptyState
                title="No rules defined"
                description="Add a rule to grant or deny actions on matching key specs."
              />
            ) : (
              rules.map((rule, idx) => (
                <div
                  key={idx}
                  className="space-y-3 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wider text-[var(--tc-text-subtle)]">
                      Rule #{idx + 1}
                    </span>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => removeRule(idx)}
                      aria-label={`Remove rule ${idx + 1}`}
                      leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Remove
                    </Button>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div className="space-y-1">
                      <label
                        htmlFor={`rule-effect-${idx}`}
                        className="block text-xs font-medium text-[var(--tc-text-muted)]"
                      >
                        Effect
                      </label>
                      <select
                        id={`rule-effect-${idx}`}
                        value={rule.effect}
                        onChange={(e) =>
                          updateRule(idx, { effect: e.target.value as Effect })
                        }
                        className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-surface)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                      >
                        <option value="Allow">Allow</option>
                        <option value="Deny">Deny</option>
                      </select>
                    </div>
                    <div className="space-y-1 sm:col-span-2">
                      <label
                        htmlFor={`rule-pattern-${idx}`}
                        className="block text-xs font-medium text-[var(--tc-text-muted)]"
                      >
                        Key spec pattern
                      </label>
                      <input
                        id={`rule-pattern-${idx}`}
                        type="text"
                        value={rule.key_spec_pattern}
                        onChange={(e) =>
                          updateRule(idx, { key_spec_pattern: e.target.value })
                        }
                        placeholder="payments-*"
                        autoComplete="off"
                        spellCheck={false}
                        className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-surface)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                    {ACTION_GROUPS.map((group) => {
                      const allInGroup = group.actions.every((a) =>
                        rule.actions.includes(a),
                      );
                      return (
                        <fieldset
                          key={group.title}
                          className="space-y-2 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] p-3"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <legend className="text-[11px] font-semibold uppercase tracking-wider text-[var(--tc-text-subtle)]">
                              {group.title}
                            </legend>
                            <button
                              type="button"
                              onClick={() => toggleGroup(idx, group.actions)}
                              className="text-[11px] font-medium text-[var(--tc-accent)] hover:underline cursor-pointer"
                            >
                              {allInGroup ? 'Clear' : 'All'}
                            </button>
                          </div>
                          <div className="space-y-1.5">
                            {group.actions.map((action) => (
                              <label
                                key={action}
                                className="flex cursor-pointer items-center gap-2 text-xs text-[var(--tc-text)]"
                              >
                                <input
                                  type="checkbox"
                                  checked={rule.actions.includes(action)}
                                  onChange={() => toggleAction(idx, action)}
                                  className="h-3.5 w-3.5 rounded accent-[var(--tc-accent)]"
                                />
                                <span className="font-mono">{action}</span>
                              </label>
                            ))}
                          </div>
                        </fieldset>
                      );
                    })}
                  </div>
                </div>
              ))
            )}

            <Button
              variant="secondary"
              size="sm"
              onClick={addRule}
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Add Rule
            </Button>
          </div>
        ) : (
          <div className="space-y-1.5">
            <label
              htmlFor={jsonTextareaId}
              className="block text-xs font-medium text-[var(--tc-text-muted)]"
            >
              Rules JSON array
            </label>
            <textarea
              id={jsonTextareaId}
              value={rawJson}
              onChange={(e) => {
                setRawJson(e.target.value);
                if (jsonError) setJsonError(null);
              }}
              rows={14}
              spellCheck={false}
              className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
            />
            <p className="text-[11px] text-[var(--tc-text-subtle)]">
              Each rule requires <code>effect</code> (<code>Allow</code> | <code>Deny</code>),{' '}
              <code>key_spec_pattern</code>, and an <code>actions</code> array.
            </p>
          </div>
        )}
      </form>
    </Modal>
  );
}

interface BindingsDrawerProps {
  namespace: string;
  policy: Policy;
  onClose: () => void;
}

function BindingsDrawer({ namespace, policy, onClose }: BindingsDrawerProps) {
  const queryClient = useQueryClient();
  const [subjectType, setSubjectType] = useState<SubjectType>('Principal');
  const [subjectId, setSubjectId] = useState('');
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [removingBinding, setRemovingBinding] = useState<PolicyBinding | null>(null);
  const [removing, setRemoving] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);

  const subjectTypeId = useId();
  const subjectInputId = useId();

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !removingBinding) onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [onClose, removingBinding]);

  const bindingsQuery = useQuery({
    queryKey: ['policy-bindings', namespace, policy.name],
    queryFn: () => api.listPolicyBindings(namespace, policy.name),
    retry: false,
  });

  const forbidden =
    bindingsQuery.error instanceof ApiError && bindingsQuery.error.status === 403;
  const bindings: PolicyBinding[] =
    !forbidden && bindingsQuery.data ? bindingsQuery.data : [];

  const handleBind = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setNotice(null);

    const cleanedId = subjectId.trim();
    if (!cleanedId) {
      setError('Subject ID is required.');
      return;
    }

    setAdding(true);
    try {
      await api.bindPolicy(namespace, policy.name, {
        subject_type: subjectType,
        subject_id: cleanedId,
      });
      await queryClient.invalidateQueries({
        queryKey: ['policy-bindings', namespace, policy.name],
      });
      setSubjectId('');
      setNotice(`Bound ${subjectType} "${cleanedId}" to "${policy.name}".`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setError('Permission denied (403): your token lacks PolicyAdmin rights.');
      } else {
        setError(err instanceof Error ? err.message : 'Failed to bind policy.');
      }
    } finally {
      setAdding(false);
    }
  };

  const handleUnbind = async () => {
    if (!removingBinding) return;
    setRemoveError(null);
    setRemoving(true);
    try {
      await api.unbindPolicy(namespace, policy.name, removingBinding.id);
      await queryClient.invalidateQueries({
        queryKey: ['policy-bindings', namespace, policy.name],
      });
      setNotice(
        `Removed binding for ${removingBinding.subject_type} "${removingBinding.subject_id}".`,
      );
      setRemovingBinding(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setRemoveError('Permission denied (403): your token lacks PolicyAdmin rights.');
      } else {
        setRemoveError(
          err instanceof Error ? err.message : 'Failed to remove binding.',
        );
      }
    } finally {
      setRemoving(false);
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
          aria-label={`Bindings for policy ${policy.name}`}
          className="flex h-full w-full max-w-xl flex-col border-l border-[var(--tc-border-strong)] bg-[var(--tc-surface)] shadow-[var(--tc-shadow)]"
        >
          <div className="flex items-start justify-between gap-4 border-b border-[var(--tc-border)] px-6 py-4">
            <div>
              <h2 className="text-lg font-semibold text-[var(--tc-text)]">
                Policy Bindings
              </h2>
              <p className="mt-0.5 text-xs text-[var(--tc-text-muted)]">
                Attach principals or roles to{' '}
                <code className="font-mono text-[var(--tc-text)]">{policy.name}</code>{' '}
                in <code className="font-mono">{namespace}</code>.
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close bindings drawer"
              className="rounded-md p-1.5 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
            {notice && (
              <Alert variant="success" onDismiss={() => setNotice(null)}>
                {notice}
              </Alert>
            )}
            {error && (
              <Alert variant="error" onDismiss={() => setError(null)}>
                {error}
              </Alert>
            )}

            <form
              onSubmit={handleBind}
              className="space-y-3 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-4"
            >
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--tc-text-subtle)]">
                Add Binding
              </h3>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="space-y-1">
                  <label
                    htmlFor={subjectTypeId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    Subject type
                  </label>
                  <select
                    id={subjectTypeId}
                    value={subjectType}
                    onChange={(e) => setSubjectType(e.target.value as SubjectType)}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-surface)] px-3 py-2 text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  >
                    <option value="Principal">Principal</option>
                    <option value="Role">Role</option>
                  </select>
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <label
                    htmlFor={subjectInputId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    Subject ID
                  </label>
                  <input
                    id={subjectInputId}
                    type="text"
                    value={subjectId}
                    onChange={(e) => setSubjectId(e.target.value)}
                    placeholder={
                      subjectType === 'Role' ? 'payments-service' : 'alice@example.com'
                    }
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-surface)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <Button
                  type="submit"
                  size="sm"
                  loading={adding}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Add Binding
                </Button>
              </div>
            </form>

            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--tc-text-subtle)]">
                Current Bindings ({bindings.length})
              </h3>
              {forbidden ? (
                <Alert variant="warning">
                  Permission denied (403) when listing bindings for this policy.
                </Alert>
              ) : bindingsQuery.isError ? (
                <Alert variant="error">
                  {bindingsQuery.error instanceof Error
                    ? bindingsQuery.error.message
                    : 'Unable to load bindings.'}
                </Alert>
              ) : bindingsQuery.isLoading ? (
                <div className="flex items-center gap-2 py-6 text-xs text-[var(--tc-text-muted)]">
                  <Spinner size="sm" />
                  <span>Loading bindings…</span>
                </div>
              ) : bindings.length === 0 ? (
                <EmptyState
                  icon={<Link2 className="h-5 w-5" aria-hidden="true" />}
                  title="No bindings yet"
                  description="Bind a Principal or Role above to grant this policy."
                />
              ) : (
                <div className="overflow-x-auto rounded-lg border border-[var(--tc-border)]">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 font-medium uppercase tracking-wider text-[var(--tc-text-subtle)]">
                        <th className="px-4 py-2.5">Type</th>
                        <th className="px-4 py-2.5">Subject ID</th>
                        <th className="px-4 py-2.5">Created</th>
                        <th className="px-4 py-2.5 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--tc-border)]">
                      {bindings.map((binding) => (
                        <tr key={binding.id}>
                          <td className="px-4 py-2.5">
                            <Badge
                              variant={
                                binding.subject_type === 'Role' ? 'info' : 'neutral'
                              }
                            >
                              {binding.subject_type}
                            </Badge>
                          </td>
                          <td className="px-4 py-2.5 font-mono text-[var(--tc-text)]">
                            {binding.subject_id}
                          </td>
                          <td className="px-4 py-2.5 text-[var(--tc-text-muted)]">
                            {formatDate(binding.created_at)}
                          </td>
                          <td className="px-4 py-2.5 text-right">
                            <Button
                              variant="ghost"
                              size="sm"
                              aria-label={`Remove binding ${binding.subject_id}`}
                              onClick={() => {
                                setRemoveError(null);
                                setRemovingBinding(binding);
                              }}
                              leftIcon={
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              }
                            >
                              Remove
                            </Button>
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
        open={removingBinding !== null}
        onClose={() => {
          if (!removing) setRemovingBinding(null);
        }}
        onConfirm={() => void handleUnbind()}
        title="Remove policy binding"
        description={
          removingBinding ? (
            <>
              Detach {removingBinding.subject_type}{' '}
              <code className="font-mono text-[var(--tc-text)]">
                {removingBinding.subject_id}
              </code>{' '}
              from policy{' '}
              <code className="font-mono text-[var(--tc-text)]">{policy.name}</code>?
            </>
          ) : null
        }
        confirmLabel="Remove Binding"
        variant="danger"
        loading={removing}
        error={removeError}
      />
    </>
  );
}

export function PoliciesPage() {
  const queryClient = useQueryClient();
  const { namespace } = useAuth();

  const [offset, setOffset] = useState(0);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<Policy | null>(null);
  const [bindingsPolicy, setBindingsPolicy] = useState<Policy | null>(null);
  const [deletingPolicy, setDeletingPolicy] = useState<Policy | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    setOffset(0);
    setEditorOpen(false);
    setEditingPolicy(null);
    setBindingsPolicy(null);
    setDeletingPolicy(null);
    setNotice(null);
  }, [namespace]);

  const listQuery = useQuery({
    queryKey: ['policies', namespace, offset, PAGE_SIZE],
    queryFn: () => api.listPolicies(namespace, { offset, limit: PAGE_SIZE }),
    retry: false,
  });

  const isForbidden =
    listQuery.error instanceof ApiError && listQuery.error.status === 403;
  const items: Policy[] = !isForbidden && listQuery.data?.items ? listQuery.data.items : [];
  const total = !isForbidden ? listQuery.data?.total ?? 0 : 0;

  const handleConfirmDelete = async () => {
    if (!deletingPolicy) return;
    setDeleteError(null);
    setDeleting(true);
    try {
      await api.deletePolicy(namespace, deletingPolicy.name);
      await queryClient.invalidateQueries({ queryKey: ['policies', namespace] });
      setNotice(`Deleted policy "${deletingPolicy.name}".`);
      setDeletingPolicy(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setDeleteError(
          'Permission denied (403): your token lacks PolicyAdmin rights.',
        );
      } else {
        setDeleteError(
          err instanceof Error ? err.message : 'Failed to delete policy.',
        );
      }
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--tc-text)]">
            Policies
          </h1>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            Manage RBAC rule sets and principal/role bindings in{' '}
            <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--tc-text)]">
              {namespace}
            </code>
            .
          </p>
        </div>
        <Button
          onClick={() => {
            setEditingPolicy(null);
            setEditorOpen(true);
          }}
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
        >
          Create Policy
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
            Your current token received 403 Forbidden when listing policies in{' '}
            <code className="font-mono">{namespace}</code>.
          </Alert>
          <EmptyState
            icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
            title="Policies restricted"
            description="Request PolicyAdmin permission for this namespace to manage RBAC policies and bindings."
          />
        </div>
      ) : listQuery.isError ? (
        <Alert variant="error" title="Failed to load policies">
          {listQuery.error instanceof Error
            ? listQuery.error.message
            : 'Unable to retrieve policies.'}
        </Alert>
      ) : (
        <Card>
          <CardContent className="p-0">
            {listQuery.isLoading ? (
              <div className="flex items-center justify-center gap-2 py-12 text-sm text-[var(--tc-text-muted)]">
                <Spinner size="md" />
                <span>Loading policies…</span>
              </div>
            ) : items.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={<ShieldCheck className="h-5 w-5" aria-hidden="true" />}
                  title="No policies in this namespace"
                  description="Create an RBAC policy with Allow/Deny rules to govern access to key specs."
                  action={
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditingPolicy(null);
                        setEditorOpen(true);
                      }}
                      leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Create Policy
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
                        <th className="px-5 py-3">Rules</th>
                        <th className="px-5 py-3">Updated</th>
                        <th className="px-5 py-3 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--tc-border)]">
                      {items.map((policy) => {
                        const allowCount = policy.rules.filter(
                          (r) => r.effect === 'Allow',
                        ).length;
                        const denyCount = policy.rules.filter(
                          (r) => r.effect === 'Deny',
                        ).length;
                        return (
                          <tr
                            key={policy.id}
                            className="transition-colors hover:bg-[var(--tc-surface-hover)]/50"
                          >
                            <td className="px-5 py-3">
                              <div className="font-mono text-xs font-semibold text-[var(--tc-text)]">
                                {policy.name}
                              </div>
                              <div className="mt-0.5 font-mono text-[11px] text-[var(--tc-text-subtle)]">
                                {policy.id}
                              </div>
                            </td>
                            <td className="px-5 py-3">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Badge variant="neutral">
                                  {policy.rules.length}{' '}
                                  {policy.rules.length === 1 ? 'rule' : 'rules'}
                                </Badge>
                                {allowCount > 0 && (
                                  <Badge variant="success">{allowCount} Allow</Badge>
                                )}
                                {denyCount > 0 && (
                                  <Badge variant="danger">{denyCount} Deny</Badge>
                                )}
                              </div>
                            </td>
                            <td className="px-5 py-3 text-xs text-[var(--tc-text-muted)]">
                              {formatDate(policy.updated_at)}
                            </td>
                            <td className="px-5 py-3">
                              <div className="flex items-center justify-end gap-1.5">
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  onClick={() => setBindingsPolicy(policy)}
                                  leftIcon={
                                    <Link2
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                  }
                                >
                                  Bindings
                                </Button>
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  onClick={() => {
                                    setEditingPolicy(policy);
                                    setEditorOpen(true);
                                  }}
                                  leftIcon={
                                    <Pencil
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                  }
                                >
                                  Edit
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  aria-label={`Delete policy ${policy.name}`}
                                  onClick={() => {
                                    setDeleteError(null);
                                    setDeletingPolicy(policy);
                                  }}
                                  leftIcon={
                                    <Trash2
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                  }
                                >
                                  Delete
                                </Button>
                              </div>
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

      <PolicyEditorModal
        open={editorOpen}
        namespace={namespace}
        editingPolicy={editingPolicy}
        onClose={() => setEditorOpen(false)}
        onSaved={(saved, isEdit) => {
          setEditorOpen(false);
          void queryClient.invalidateQueries({ queryKey: ['policies', namespace] });
          setNotice(
            isEdit
              ? `Updated policy "${saved.name}" in place.`
              : `Created policy "${saved.name}".`,
          );
        }}
      />

      {bindingsPolicy && (
        <BindingsDrawer
          namespace={namespace}
          policy={bindingsPolicy}
          onClose={() => setBindingsPolicy(null)}
        />
      )}

      <ConfirmModal
        open={deletingPolicy !== null}
        onClose={() => {
          if (!deleting) setDeletingPolicy(null);
        }}
        onConfirm={() => void handleConfirmDelete()}
        title={
          deletingPolicy ? `Delete policy "${deletingPolicy.name}"` : 'Delete policy'
        }
        description="Deleting this policy removes its rules and may immediately revoke access for tokens or bound principals relying on it."
        confirmLabel="Delete Policy"
        variant="danger"
        loading={deleting}
        error={deleteError}
      />
    </div>
  );
}
