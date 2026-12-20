import {
  Fragment,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileText,
  Filter,
  KeyRound,
  RefreshCw,
  RotateCcw,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Upload,
  X,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import type { AuditEvent, AuditOutcome, ChainStatus } from '../api/types';
import {
  isEd25519Supported,
  verifyAuditJsonl,
  type AuditVerificationResult,
} from '../audit/verifyChain';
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
  EmptyState,
  Pagination,
  Spinner,
  type BadgeVariant,
} from '../components/ui';

type AuditTab = 'explorer' | 'verifier';

interface ExplorerFilters {
  action: string;
  keySpec: string;
  from: string;
  to: string;
}

interface LoadedAuditFile {
  name: string;
  size: number;
  text: string;
}

const EMPTY_FILTERS: ExplorerFilters = {
  action: '',
  keySpec: '',
  from: '',
  to: '',
};

const PAGE_SIZE = 25;

const RFC3339_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/i;
const LOCAL_DATETIME_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;

function normalizeTimestampFilter(
  raw: string,
  fieldLabel: string,
): { value?: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (RFC3339_RE.test(trimmed)) {
    const ms = Date.parse(trimmed);
    if (Number.isNaN(ms)) {
      return { error: `Invalid ${fieldLabel} timestamp.` };
    }
    return {
      value: trimmed.endsWith('z') ? `${trimmed.slice(0, -1)}Z` : trimmed,
    };
  }
  if (LOCAL_DATETIME_RE.test(trimmed)) {
    const parsed = new Date(trimmed);
    if (Number.isNaN(parsed.getTime())) {
      return { error: `Invalid ${fieldLabel} timestamp.` };
    }
    return { value: parsed.toISOString() };
  }
  return {
    error: `${fieldLabel} must be an RFC3339 timestamp (e.g. 2026-12-20T15:00:00Z).`,
  };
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
    second: '2-digit',
  });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function outcomeBadgeVariant(outcome: AuditOutcome): BadgeVariant {
  switch (outcome) {
    case 'Success':
      return 'success';
    case 'Denied':
      return 'warning';
    case 'Error':
      return 'danger';
  }
}

function chainBadgeVariant(status: ChainStatus): BadgeVariant {
  return status === 'Signed' ? 'info' : 'warning';
}

async function readFileAsText(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () =>
      reject(reader.error ?? new Error('Unable to read selected file.'));
    reader.readAsText(file);
  });
}

function formatExpandedEventJson(event: AuditEvent): string {
  return JSON.stringify(
    {
      details: event.details ?? null,
      aad_sha256: event.aad_sha256,
      prev_hash: event.prev_hash,
      event_hash: event.event_hash,
      signature: event.signature,
    },
    null,
    2,
  );
}

export function AuditPage() {
  const config = getPortalConfig();
  const { namespace } = useAuth();
  const [activeTab, setActiveTab] = useState<AuditTab>('explorer');

  // Online Explorer state
  const [draftFilters, setDraftFilters] = useState<ExplorerFilters>(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState<ExplorerFilters>(EMPTY_FILTERS);
  const [filterError, setFilterError] = useState<string | null>(null);
  const [offset, setOffset] = useState(0);
  const [expandedEventIds, setExpandedEventIds] = useState<Set<string>>(
    () => new Set(),
  );

  // Offline Verifier state (kept strictly in memory)
  const [ed25519Supported, setEd25519Supported] = useState<boolean | null>(null);
  const [pubkeyInput, setPubkeyInput] = useState('');
  const [pubkeyTouched, setPubkeyTouched] = useState(false);
  const [loadedFile, setLoadedFile] = useState<LoadedAuditFile | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verificationResult, setVerificationResult] =
    useState<AuditVerificationResult | null>(null);
  const verifyRunIdRef = useRef(0);

  const actionFilterId = useId();
  const keySpecFilterId = useId();
  const fromFilterId = useId();
  const toFilterId = useId();
  const pubkeyInputId = useId();
  const fileInputId = useId();
  const explorerTabId = useId();
  const verifierTabId = useId();
  const explorerPanelId = useId();
  const verifierPanelId = useId();

  useEffect(() => {
    setOffset(0);
    setExpandedEventIds(new Set());
  }, [namespace]);

  useEffect(() => {
    let active = true;
    void isEd25519Supported().then((supported) => {
      if (active) setEd25519Supported(supported);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    return () => {
      setLoadedFile(null);
      setVerificationResult(null);
    };
  }, []);

  const auditQuery = useQuery({
    queryKey: [
      'audit',
      namespace,
      appliedFilters.action,
      appliedFilters.keySpec,
      appliedFilters.from,
      appliedFilters.to,
      offset,
      PAGE_SIZE,
    ],
    queryFn: () =>
      api.queryAudit(namespace, {
        action: appliedFilters.action || undefined,
        key_spec: appliedFilters.keySpec || undefined,
        from: appliedFilters.from || undefined,
        to: appliedFilters.to || undefined,
        offset,
        limit: PAGE_SIZE,
      }),
    enabled: activeTab === 'explorer',
    retry: false,
  });

  const pubkeyQuery = useQuery({
    queryKey: ['audit-pubkey'],
    queryFn: () => api.getAuditPubkey(),
    enabled: activeTab === 'verifier',
    retry: false,
    staleTime: 60000,
  });

  useEffect(() => {
    if (pubkeyQuery.data?.public_key && !pubkeyTouched && !pubkeyInput) {
      setPubkeyInput(pubkeyQuery.data.public_key);
    }
  }, [pubkeyQuery.data, pubkeyTouched, pubkeyInput]);

  const handleApplyFilters = (event: FormEvent) => {
    event.preventDefault();
    setFilterError(null);

    const parsedFrom = normalizeTimestampFilter(draftFilters.from, 'From');
    if (parsedFrom.error) {
      setFilterError(parsedFrom.error);
      return;
    }

    const parsedTo = normalizeTimestampFilter(draftFilters.to, 'To');
    if (parsedTo.error) {
      setFilterError(parsedTo.error);
      return;
    }

    if (
      parsedFrom.value &&
      parsedTo.value &&
      Date.parse(parsedFrom.value) > Date.parse(parsedTo.value)
    ) {
      setFilterError('"From" timestamp must be earlier than or equal to "To".');
      return;
    }

    setOffset(0);
    setExpandedEventIds(new Set());
    setAppliedFilters({
      action: draftFilters.action.trim(),
      keySpec: draftFilters.keySpec.trim(),
      from: parsedFrom.value ?? '',
      to: parsedTo.value ?? '',
    });
  };

  const handleResetFilters = () => {
    setFilterError(null);
    setDraftFilters(EMPTY_FILTERS);
    setAppliedFilters(EMPTY_FILTERS);
    setOffset(0);
    setExpandedEventIds(new Set());
  };

  const toggleRowExpanded = (eventId: string) => {
    setExpandedEventIds((prev) => {
      const next = new Set(prev);
      if (next.has(eventId)) {
        next.delete(eventId);
      } else {
        next.add(eventId);
      }
      return next;
    });
  };

  const runVerification = useCallback(
    async (text: string, pubkey: string) => {
      const runId = ++verifyRunIdRef.current;
      setVerifying(true);
      try {
        const result = await verifyAuditJsonl(text, pubkey, {
          cliName: config.cliName,
        });
        if (verifyRunIdRef.current !== runId) return;
        setVerificationResult(result);
        if (result.status === 'unsupported') {
          setEd25519Supported(false);
        }
      } finally {
        if (verifyRunIdRef.current === runId) {
          setVerifying(false);
        }
      }
    },
    [config.cliName],
  );

  const handleSelectedFile = async (file: File | undefined | null) => {
    if (!file) return;
    setFileError(null);
    setVerificationResult(null);
    try {
      const text = await readFileAsText(file);
      const nextFile: LoadedAuditFile = {
        name: file.name,
        size: file.size,
        text,
      };
      setLoadedFile(nextFile);
      if (pubkeyInput.trim()) {
        await runVerification(text, pubkeyInput);
      }
    } catch (err) {
      setFileError(
        err instanceof Error ? err.message : 'Unable to read audit JSONL file.',
      );
    }
  };

  const handleFileInputChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    void handleSelectedFile(file);
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragActive(false);
    const file = event.dataTransfer?.files?.[0];
    void handleSelectedFile(file);
  };

  const handleFetchServerPubkey = async () => {
    setPubkeyTouched(false);
    const res = await pubkeyQuery.refetch();
    if (res.data?.public_key) {
      setPubkeyInput(res.data.public_key);
      if (loadedFile) {
        await runVerification(loadedFile.text, res.data.public_key);
      }
    }
  };

  const isForbidden =
    auditQuery.error instanceof ApiError && auditQuery.error.status === 403;
  const isNonQueryableSink =
    auditQuery.error instanceof ApiError && auditQuery.error.status === 400;

  const events =
    !isForbidden && !isNonQueryableSink && auditQuery.data?.events
      ? auditQuery.data.events
      : [];
  const total =
    !isForbidden && !isNonQueryableSink ? auditQuery.data?.total ?? 0 : 0;

  const showUnsupportedBanner =
    ed25519Supported === false || verificationResult?.status === 'unsupported';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--tc-text)]">
            Audit Logs & Verification
          </h1>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            Explore online audit events in{' '}
            <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--tc-text)]">
              {namespace}
            </code>{' '}
            or cryptographically verify exported JSONL logs in-browser with Ed25519.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Audit views"
          className="inline-flex rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] p-1"
        >
          <button
            id={explorerTabId}
            type="button"
            role="tab"
            aria-selected={activeTab === 'explorer'}
            aria-controls={explorerPanelId}
            onClick={() => setActiveTab('explorer')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              activeTab === 'explorer'
                ? 'bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]'
                : 'text-[var(--tc-text-muted)] hover:text-[var(--tc-text)]'
            }`}
          >
            <ScrollText className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Online Explorer</span>
          </button>
          <button
            id={verifierTabId}
            type="button"
            role="tab"
            aria-selected={activeTab === 'verifier'}
            aria-controls={verifierPanelId}
            onClick={() => setActiveTab('verifier')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              activeTab === 'verifier'
                ? 'bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]'
                : 'text-[var(--tc-text-muted)] hover:text-[var(--tc-text)]'
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Offline Verifier</span>
          </button>
        </div>
      </div>

      {activeTab === 'explorer' ? (
        <div
          id={explorerPanelId}
          role="tabpanel"
          aria-labelledby={explorerTabId}
          className="space-y-4"
        >
          <Card>
            <CardHeader>
              <CardTitle>Query Filters</CardTitle>
              <CardDescription>
                Filter audit records by action, key spec, or RFC3339 time window.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form
                onSubmit={handleApplyFilters}
                className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5"
              >
                <div className="space-y-1">
                  <label
                    htmlFor={actionFilterId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    Action
                  </label>
                  <input
                    id={actionFilterId}
                    type="text"
                    value={draftFilters.action}
                    onChange={(e) =>
                      setDraftFilters((prev) => ({
                        ...prev,
                        action: e.target.value,
                      }))
                    }
                    placeholder="e.g. encrypt"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor={keySpecFilterId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    Key Spec
                  </label>
                  <input
                    id={keySpecFilterId}
                    type="text"
                    value={draftFilters.keySpec}
                    onChange={(e) =>
                      setDraftFilters((prev) => ({
                        ...prev,
                        keySpec: e.target.value,
                      }))
                    }
                    placeholder="e.g. payments-key"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor={fromFilterId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    From (RFC3339)
                  </label>
                  <input
                    id={fromFilterId}
                    type="text"
                    value={draftFilters.from}
                    onChange={(e) =>
                      setDraftFilters((prev) => ({
                        ...prev,
                        from: e.target.value,
                      }))
                    }
                    placeholder="2026-12-20T00:00:00Z"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor={toFilterId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    To (RFC3339)
                  </label>
                  <input
                    id={toFilterId}
                    type="text"
                    value={draftFilters.to}
                    onChange={(e) =>
                      setDraftFilters((prev) => ({
                        ...prev,
                        to: e.target.value,
                      }))
                    }
                    placeholder="2026-12-20T23:59:59Z"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <div className="flex items-end gap-2">
                  <Button
                    type="submit"
                    size="md"
                    leftIcon={<Filter className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Apply Filters
                  </Button>
                  <Button
                    variant="secondary"
                    size="md"
                    onClick={handleResetFilters}
                    leftIcon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Reset
                  </Button>
                </div>
              </form>

              {filterError && (
                <Alert
                  variant="warning"
                  className="mt-3"
                  onDismiss={() => setFilterError(null)}
                >
                  {filterError}
                </Alert>
              )}
            </CardContent>
          </Card>

          {isNonQueryableSink ? (
            <Alert variant="info" title="Online audit querying is not enabled on this sink">
              <div className="space-y-2">
                <p>
                  {auditQuery.error instanceof ApiError && auditQuery.error.message
                    ? auditQuery.error.message
                    : 'The server returned 400 because the configured audit sink is non-queryable (e.g. file, stdout, or noop sink).'}
                </p>
                <p className="text-xs">
                  Exported <code>.jsonl</code> audit logs can still be verified offline using
                  the Ed25519 verifier.
                </p>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setActiveTab('verifier')}
                  leftIcon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Open Offline Verifier
                </Button>
              </div>
            </Alert>
          ) : isForbidden ? (
            <div className="space-y-4">
              <Alert variant="warning" title="Permission denied">
                Your current token received 403 Forbidden when querying audit logs in{' '}
                <code className="font-mono">{namespace}</code>.
              </Alert>
              <EmptyState
                icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
                title="Audit access restricted"
                description="Request AuditRead permission for this namespace to explore online audit events."
              />
            </div>
          ) : auditQuery.isError ? (
            <Alert variant="error" title="Failed to load audit events">
              {auditQuery.error instanceof Error
                ? auditQuery.error.message
                : 'Unable to retrieve audit log events.'}
            </Alert>
          ) : (
            <Card>
              <CardContent className="p-0">
                {auditQuery.isLoading ? (
                  <div className="flex items-center justify-center gap-2 py-12 text-sm text-[var(--tc-text-muted)]">
                    <Spinner size="md" />
                    <span>Querying audit events…</span>
                  </div>
                ) : events.length === 0 ? (
                  <div className="p-6">
                    <EmptyState
                      icon={<ScrollText className="h-5 w-5" aria-hidden="true" />}
                      title="No audit events match the current filters"
                      description="Adjust your action, key spec, or time range filters to broaden the query."
                    />
                  </div>
                ) : (
                  <>
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 text-xs font-medium uppercase tracking-wider text-[var(--tc-text-subtle)]">
                            <th className="w-10 px-3 py-3">
                              <span className="sr-only">Expand</span>
                            </th>
                            <th className="px-4 py-3">Timestamp</th>
                            <th className="px-4 py-3">Action</th>
                            <th className="px-4 py-3">Key Spec</th>
                            <th className="px-4 py-3">Outcome</th>
                            <th className="px-4 py-3">Principal</th>
                            <th className="px-4 py-3">Chain</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--tc-border)]">
                          {events.map((ev) => {
                            const isExpanded = expandedEventIds.has(ev.event_id);
                            return (
                              <Fragment key={ev.event_id}>
                                <tr className="transition-colors hover:bg-[var(--tc-surface-hover)]/50">
                                  <td className="px-3 py-3">
                                    <button
                                      type="button"
                                      aria-expanded={isExpanded}
                                      aria-label={`Toggle details for event ${ev.event_id}`}
                                      onClick={() => toggleRowExpanded(ev.event_id)}
                                      className="rounded p-1 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] cursor-pointer"
                                    >
                                      {isExpanded ? (
                                        <ChevronDown
                                          className="h-4 w-4"
                                          aria-hidden="true"
                                        />
                                      ) : (
                                        <ChevronRight
                                          className="h-4 w-4"
                                          aria-hidden="true"
                                        />
                                      )}
                                    </button>
                                  </td>
                                  <td
                                    className="px-4 py-3 text-xs text-[var(--tc-text-muted)] whitespace-nowrap"
                                    title={ev.timestamp}
                                  >
                                    {formatDate(ev.timestamp)}
                                  </td>
                                  <td className="px-4 py-3">
                                    <code className="font-mono text-xs font-semibold text-[var(--tc-text)]">
                                      {ev.action}
                                    </code>
                                  </td>
                                  <td className="px-4 py-3 font-mono text-xs text-[var(--tc-text-muted)]">
                                    {ev.resource_key_spec ? (
                                      <span>
                                        {ev.resource_key_spec}
                                        {ev.resource_key_version !== null && (
                                          <span className="ml-1 text-[var(--tc-text-subtle)]">
                                            v{ev.resource_key_version}
                                          </span>
                                        )}
                                      </span>
                                    ) : (
                                      '—'
                                    )}
                                  </td>
                                  <td className="px-4 py-3">
                                    <Badge
                                      variant={outcomeBadgeVariant(ev.outcome)}
                                      dot
                                    >
                                      {ev.outcome}
                                    </Badge>
                                  </td>
                                  <td className="px-4 py-3">
                                    <div className="font-mono text-xs text-[var(--tc-text)]">
                                      {ev.principal_id ?? '—'}
                                    </div>
                                    {ev.auth_method && (
                                      <div className="text-[11px] text-[var(--tc-text-subtle)]">
                                        {ev.auth_method}
                                      </div>
                                    )}
                                  </td>
                                  <td className="px-4 py-3">
                                    <Badge variant={chainBadgeVariant(ev.chain_status)}>
                                      {ev.chain_status}
                                    </Badge>
                                  </td>
                                </tr>
                                {isExpanded && (
                                  <tr className="bg-[var(--tc-surface-elevated)]/40">
                                    <td colSpan={7} className="px-5 py-4">
                                      <div className="space-y-3">
                                        <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-[var(--tc-text-muted)]">
                                          <span>
                                            Event ID:{' '}
                                            <code className="font-mono text-[var(--tc-text)]">
                                              {ev.event_id}
                                            </code>
                                          </span>
                                          <span>
                                            Seq:{' '}
                                            <code className="font-mono text-[var(--tc-text)]">
                                              {ev.seq}
                                            </code>
                                          </span>
                                          <span>
                                            Node:{' '}
                                            <code className="font-mono text-[var(--tc-text)]">
                                              {ev.node_id}
                                            </code>
                                          </span>
                                          {ev.client_addr && (
                                            <span>
                                              Client:{' '}
                                              <code className="font-mono text-[var(--tc-text)]">
                                                {ev.client_addr}
                                              </code>
                                            </span>
                                          )}
                                          {ev.error_code && (
                                            <span>
                                              Error Code:{' '}
                                              <code className="font-mono text-[var(--tc-danger)]">
                                                {ev.error_code}
                                              </code>
                                            </span>
                                          )}
                                        </div>
                                        <pre className="overflow-x-auto rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)]">
                                          {formatExpandedEventJson(ev)}
                                        </pre>
                                      </div>
                                    </td>
                                  </tr>
                                )}
                              </Fragment>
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
                        onPageChange={(nextOffset) => {
                          setOffset(nextOffset);
                          setExpandedEventIds(new Set());
                        }}
                        disabled={auditQuery.isFetching}
                      />
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      ) : (
        <div
          id={verifierPanelId}
          role="tabpanel"
          aria-labelledby={verifierTabId}
          className="space-y-4"
        >
          {showUnsupportedBanner && (
            <Alert
              variant="warning"
              title="Browser lacks native Web Crypto Ed25519 support"
            >
              This browser cannot verify Ed25519 signatures natively in Web Crypto.
              Please run offline verification using the CLI:{' '}
              <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-xs">
                {config.cliName} audit verify
              </code>
              .
            </Alert>
          )}

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle>1. Audit Signing Public Key (Ed25519)</CardTitle>
                  <CardDescription>
                    Auto-fetched from <code>GET /v1/sys/audit-pubkey</code> when online,
                    or paste your cluster&apos;s base64 Ed25519 public key for air-gapped verification.
                  </CardDescription>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  loading={pubkeyQuery.isFetching}
                  onClick={() => void handleFetchServerPubkey()}
                  leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Fetch Server Key
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-2.5">
              <label
                htmlFor={pubkeyInputId}
                className="block text-xs font-medium text-[var(--tc-text-muted)]"
              >
                Ed25519 Public Key (Standard Base64)
              </label>
              <textarea
                id={pubkeyInputId}
                rows={2}
                value={pubkeyInput}
                onChange={(e) => {
                  setPubkeyTouched(true);
                  setPubkeyInput(e.target.value);
                  setVerificationResult(null);
                }}
                placeholder="Paste 32-byte Ed25519 public key in standard base64…"
                spellCheck={false}
                className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
              />
              {pubkeyQuery.data && !pubkeyTouched && (
                <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--tc-text-muted)]">
                  <KeyRound className="h-3.5 w-3.5 text-[var(--tc-accent)]" aria-hidden="true" />
                  <span>Loaded server key ({pubkeyQuery.data.algorithm})</span>
                  {pubkeyQuery.data.public_key_hex && (
                    <code className="font-mono text-[11px] text-[var(--tc-text-subtle)]">
                      {pubkeyQuery.data.public_key_hex.slice(0, 16)}…
                    </code>
                  )}
                </div>
              )}
              {pubkeyQuery.isError && (
                <p className="text-xs text-[var(--tc-text-subtle)]">
                  Unable to auto-fetch server public key; paste the base64 Ed25519 public key manually.
                </p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>2. Audit JSONL Log File</CardTitle>
              <CardDescription>
                Drop or select a <code>.jsonl</code> audit export. Verification runs locally in
                your browser — log files are never uploaded.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {fileError && (
                <Alert variant="error" onDismiss={() => setFileError(null)}>
                  {fileError}
                </Alert>
              )}

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={handleDrop}
                className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors ${
                  dragActive
                    ? 'border-[var(--tc-accent)] bg-[var(--tc-accent-muted)]'
                    : 'border-[var(--tc-border-strong)] bg-[var(--tc-bg)]/50'
                }`}
              >
                <Upload
                  className="mb-2 h-6 w-6 text-[var(--tc-text-muted)]"
                  aria-hidden="true"
                />
                <p className="text-sm font-medium text-[var(--tc-text)]">
                  Drag and drop an audit <code>.jsonl</code> file here
                </p>
                <p className="mt-1 text-xs text-[var(--tc-text-muted)]">
                  or select a file from disk
                </p>
                <div className="mt-4">
                  <label
                    htmlFor={fileInputId}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[var(--tc-border-strong)] bg-[var(--tc-surface-elevated)] px-3 text-xs font-medium text-[var(--tc-text)] hover:bg-[var(--tc-surface-hover)] cursor-pointer"
                  >
                    <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Select .jsonl File</span>
                  </label>
                  <input
                    id={fileInputId}
                    type="file"
                    accept=".jsonl,.log,.txt,application/x-ndjson,text/plain"
                    onChange={handleFileInputChange}
                    className="sr-only"
                    aria-label="Audit JSONL file"
                  />
                </div>
              </div>

              {loadedFile && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 px-4 py-2.5 text-xs">
                  <div className="flex items-center gap-2">
                    <FileText className="h-4 w-4 text-[var(--tc-accent)]" aria-hidden="true" />
                    <span className="font-mono font-medium text-[var(--tc-text)]">
                      {loadedFile.name}
                    </span>
                    <span className="text-[var(--tc-text-subtle)]">
                      ({formatBytes(loadedFile.size)})
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      loading={verifying}
                      disabled={!pubkeyInput.trim() || verifying}
                      onClick={() =>
                        void runVerification(loadedFile.text, pubkeyInput)
                      }
                      leftIcon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Verify Chain
                    </Button>
                    <button
                      type="button"
                      aria-label="Clear loaded audit file"
                      onClick={() => {
                        verifyRunIdRef.current += 1;
                        setVerifying(false);
                        setLoadedFile(null);
                        setVerificationResult(null);
                      }}
                      className="rounded p-1 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] cursor-pointer"
                    >
                      <X className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              )}

              {verifying && (
                <div className="flex items-center gap-2 text-sm text-[var(--tc-text-muted)]">
                  <Spinner size="sm" />
                  <span>Verifying SHA-256 chain and Ed25519 signatures…</span>
                </div>
              )}

              {verificationResult && verificationResult.status === 'valid' && (
                <Alert variant="success" title="Audit chain verified">
                  <div className="space-y-3">
                    <div className="flex items-center gap-1.5 text-xs text-[var(--tc-text)]">
                      <CheckCircle2
                        className="h-4 w-4 text-[var(--tc-success)]"
                        aria-hidden="true"
                      />
                      <span>
                        All signed events passed SHA-256 hash-chain and Ed25519 signature checks.
                      </span>
                    </div>
                    <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                      <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] px-3 py-2">
                        <dt className="text-[11px] text-[var(--tc-text-subtle)]">
                          Total Lines
                        </dt>
                        <dd className="font-mono text-sm font-semibold text-[var(--tc-text)]">
                          {verificationResult.totalLines}
                        </dd>
                      </div>
                      <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] px-3 py-2">
                        <dt className="text-[11px] text-[var(--tc-text-subtle)]">
                          Signed Verified
                        </dt>
                        <dd className="font-mono text-sm font-semibold text-[var(--tc-success)]">
                          {verificationResult.verifiedCount}
                        </dd>
                      </div>
                      <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] px-3 py-2">
                        <dt className="text-[11px] text-[var(--tc-text-subtle)]">
                          UnsealedPending
                        </dt>
                        <dd className="font-mono text-sm font-semibold text-[var(--tc-text)]">
                          {verificationResult.unsealedPendingCount}
                        </dd>
                      </div>
                      <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] px-3 py-2">
                        <dt className="text-[11px] text-[var(--tc-text-subtle)]">
                          Cross-Boot Links
                        </dt>
                        <dd className="font-mono text-sm font-semibold text-[var(--tc-text)]">
                          {verificationResult.crossBootContinuations}
                        </dd>
                      </div>
                      <div className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] px-3 py-2">
                        <dt className="text-[11px] text-[var(--tc-text-subtle)]">
                          Nodes Verified
                        </dt>
                        <dd className="font-mono text-sm font-semibold text-[var(--tc-text)]">
                          {verificationResult.nodesVerified}
                        </dd>
                      </div>
                    </dl>
                  </div>
                </Alert>
              )}

              {verificationResult && verificationResult.status === 'invalid' && (
                <Alert variant="error" title="Audit verification failed">
                  <div className="space-y-2 text-xs">
                    <div className="flex items-center gap-1.5 font-semibold text-[var(--tc-text)]">
                      <ShieldX
                        className="h-4 w-4 text-[var(--tc-danger)]"
                        aria-hidden="true"
                      />
                      <span>
                        {verificationResult.error && verificationResult.error.line > 0
                          ? `Line ${verificationResult.error.line}`
                          : 'Verification error'}
                        {verificationResult.error?.eventId
                          ? ` (${verificationResult.error.eventId})`
                          : ''}
                      </span>
                    </div>
                    <p className="text-[var(--tc-text)]">
                      {verificationResult.error?.reason ??
                        'Audit chain verification failed.'}
                    </p>
                    <p className="text-[var(--tc-text-muted)]">
                      Verified {verificationResult.verifiedCount} signed event(s) and{' '}
                      {verificationResult.unsealedPendingCount} UnsealedPending event(s) before failure.
                    </p>
                  </div>
                </Alert>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
