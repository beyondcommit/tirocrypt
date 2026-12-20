import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Check,
  FlaskConical,
  KeyRound,
  Layers,
  LogOut,
  Menu,
  Moon,
  Pencil,
  ScrollText,
  Server,
  Shield,
  ShieldCheck,
  Sun,
  Ticket,
  X,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import type { SealState } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { getPortalConfig, isPlaygroundEnabled } from '../config/brand';
import { Badge, Button, type BadgeVariant } from './ui';

export interface LayoutProps {
  children?: ReactNode;
}

interface NavItem {
  to: string;
  label: string;
  icon: typeof Server;
  end?: boolean;
}

const SEAL_BADGE_MAP: Record<SealState, { variant: BadgeVariant; label: string }> = {
  Unsealed: { variant: 'success', label: 'Unsealed' },
  Sealed: { variant: 'warning', label: 'Sealed' },
  Uninitialized: { variant: 'info', label: 'Uninitialized' },
};

function getInitialTheme(): 'dark' | 'light' {
  if (typeof document !== 'undefined') {
    return document.documentElement.getAttribute('data-theme') === 'light'
      ? 'light'
      : 'dark';
  }
  return 'dark';
}

export function Layout({ children }: LayoutProps) {
  const config = getPortalConfig();
  const playgroundEnabled = isPlaygroundEnabled();
  const { isAuthenticated, namespace, setNamespace, signOut } = useAuth();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [theme, setTheme] = useState<'dark' | 'light'>(getInitialTheme);
  const [editingCustomNs, setEditingCustomNs] = useState(false);
  const [customNsInput, setCustomNsInput] = useState(namespace);

  useEffect(() => {
    setCustomNsInput(namespace);
  }, [namespace]);

  useEffect(() => {
    if (!mobileOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileOpen(false);
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen]);

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    document.documentElement.setAttribute('data-theme', next);
  };

  const sealQuery = useQuery({
    queryKey: ['seal-status'],
    queryFn: () => api.getSealStatus(),
    refetchInterval: 15000,
    retry: false,
  });

  const namespacesQuery = useQuery({
    queryKey: ['namespaces', 'nav'],
    queryFn: () => api.listNamespaces({ limit: 100 }),
    enabled: isAuthenticated && sealQuery.data?.state !== 'Sealed' && sealQuery.data?.state !== 'Uninitialized',
    retry: false,
    staleTime: 30000,
  });

  const nsForbidden =
    namespacesQuery.error instanceof ApiError &&
    namespacesQuery.error.status === 403;
  const listedNamespaces =
    !nsForbidden && namespacesQuery.data?.items ? namespacesQuery.data.items : [];
  const hasNsList = listedNamespaces.length > 0;
  const namespaceOptions = Array.from(
    new Set([namespace, ...listedNamespaces.map((ns) => ns.name)]),
  );

  const navItems: NavItem[] = [
    { to: '/', label: 'Cluster', icon: Server, end: true },
    { to: '/namespaces', label: 'Namespaces', icon: Layers },
    { to: '/keys', label: 'Key Specs', icon: KeyRound },
    { to: '/policies', label: 'Policies', icon: ShieldCheck },
    { to: '/tokens', label: 'Tokens', icon: Ticket },
    { to: '/audit', label: 'Audit', icon: ScrollText },
    ...(playgroundEnabled
      ? [{ to: '/playground', label: 'Playground', icon: FlaskConical }]
      : []),
  ];

  const handleApplyCustomNamespace = (event: FormEvent) => {
    event.preventDefault();
    const cleaned = customNsInput.trim();
    if (cleaned) {
      setNamespace(cleaned);
    } else {
      setCustomNsInput(namespace);
    }
    setEditingCustomNs(false);
  };

  const sealState = sealQuery.data?.state;
  const sealBadge = sealState ? SEAL_BADGE_MAP[sealState] : null;
  const generation = sealQuery.data?.generation;

  const renderNavLinks = (onNavigate?: () => void) => (
    <nav aria-label="Primary navigation" className="flex-1 space-y-1 px-3 py-4">
      {navItems.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            onClick={onNavigate}
            className={({ isActive }) =>
              `flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--tc-accent)] ${
                isActive
                  ? 'bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]'
                  : 'text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)]'
              }`
            }
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{item.label}</span>
          </NavLink>
        );
      })}
    </nav>
  );

  const brandBlock = (
    <div className="flex items-center gap-2.5 px-4 py-4">
      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]">
        <Shield className="h-4 w-4" aria-hidden="true" />
      </div>
      <div className="min-w-0">
        <p className="truncate text-sm font-semibold tracking-tight text-[var(--tc-text)]">
          {config.brandName}
        </p>
        <p className="truncate text-[11px] text-[var(--tc-text-subtle)]">
          {config.brandTagline}
        </p>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[var(--tc-bg)] text-[var(--tc-text)]">
      {/* Desktop sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-[var(--tc-border)] bg-[var(--tc-surface)] lg:flex">
        <div className="border-b border-[var(--tc-border)]">{brandBlock}</div>
        {renderNavLinks()}
        <div className="border-t border-[var(--tc-border)] px-4 py-3 text-[11px] text-[var(--tc-text-subtle)]">
          In-memory session only
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
        >
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-50 flex w-64 max-w-[85vw] flex-col border-r border-[var(--tc-border-strong)] bg-[var(--tc-surface)] shadow-[var(--tc-shadow)]">
            <div className="flex items-center justify-between border-b border-[var(--tc-border)] pr-2">
              {brandBlock}
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileOpen(false)}
                className="rounded-md p-1.5 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            {renderNavLinks(() => setMobileOpen(false))}
          </aside>
        </div>
      )}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-1.5 border-b border-[var(--tc-border)] bg-[var(--tc-surface)]/95 px-3 backdrop-blur-sm sm:gap-3 sm:px-4 lg:px-6">
          <div className="flex min-w-0 shrink-0 items-center gap-2 sm:gap-3">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] lg:hidden cursor-pointer"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>

            <span className="hidden truncate text-sm font-semibold text-[var(--tc-text)] sm:inline lg:hidden">
              {config.brandName}
            </span>

            {sealBadge ? (
              <Badge variant={sealBadge.variant} dot className="shrink-0">
                <span>{sealBadge.label}</span>
                {typeof generation === 'number' && generation > 0 && (
                  <span className="hidden font-mono opacity-80 sm:inline">
                    Gen {generation}
                  </span>
                )}
              </Badge>
            ) : sealQuery.isError ? (
              <Badge variant="danger" dot className="shrink-0">
                Unreachable
              </Badge>
            ) : (
              <Badge variant="neutral" className="shrink-0">
                Checking…
              </Badge>
            )}
          </div>

          <div className="flex min-w-0 items-center gap-1.5 sm:gap-2">
            {/* Namespace selector: fetched dropdown + always-available custom slug input */}
            {hasNsList && !editingCustomNs ? (
              <div className="flex min-w-0 items-center gap-1">
                <label htmlFor="layout-namespace-select" className="sr-only">
                  Active namespace
                </label>
                <span className="hidden text-xs text-[var(--tc-text-subtle)] sm:inline">
                  ns:
                </span>
                <select
                  id="layout-namespace-select"
                  value={namespace}
                  onChange={(e) => {
                    if (e.target.value === '__custom__') {
                      setEditingCustomNs(true);
                    } else {
                      setNamespace(e.target.value);
                    }
                  }}
                  className="h-8 min-w-0 max-w-[7.25rem] truncate rounded-md border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-2 font-mono text-xs text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30 sm:max-w-[10rem]"
                >
                  {namespaceOptions.map((ns) => (
                    <option key={ns} value={ns}>
                      {ns}
                    </option>
                  ))}
                  <option value="__custom__">Custom…</option>
                </select>
                <button
                  type="button"
                  aria-label="Enter custom namespace"
                  title="Enter custom namespace"
                  onClick={() => setEditingCustomNs(true)}
                  className="rounded-md p-1.5 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] cursor-pointer"
                >
                  <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ) : (
              <form
                onSubmit={handleApplyCustomNamespace}
                className="flex min-w-0 items-center gap-1"
              >
                <label htmlFor="layout-namespace-input" className="sr-only">
                  Namespace slug
                </label>
                <span className="hidden text-xs text-[var(--tc-text-subtle)] sm:inline">
                  ns:
                </span>
                <input
                  id="layout-namespace-input"
                  type="text"
                  value={customNsInput}
                  onChange={(e) => setCustomNsInput(e.target.value)}
                  placeholder="default"
                  autoComplete="off"
                  spellCheck={false}
                  title={
                    nsForbidden
                      ? 'Namespace listing forbidden — type your namespace slug directly'
                      : 'Enter namespace slug'
                  }
                  className="h-8 min-w-0 max-w-[6.5rem] rounded-md border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30 sm:max-w-[10rem] sm:w-36"
                />
                <Button
                  type="submit"
                  variant="secondary"
                  size="sm"
                  aria-label="Apply namespace"
                  className="px-2"
                >
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                {hasNsList && (
                  <button
                    type="button"
                    aria-label="Cancel custom namespace"
                    onClick={() => {
                      setCustomNsInput(namespace);
                      setEditingCustomNs(false);
                    }}
                    className="rounded-md p-1 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
              </form>
            )}

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={
                theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'
              }
              title={
                theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'
              }
              className="rounded-lg border border-[var(--tc-border)] p-1.5 text-[var(--tc-text-muted)] transition-colors hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--tc-accent)] cursor-pointer"
            >
              {theme === 'dark' ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>

            <Button
              variant="ghost"
              size="sm"
              onClick={() => signOut()}
              leftIcon={<LogOut className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              <span className="hidden sm:inline">Sign Out</span>
            </Button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 lg:px-6">
          {children ?? <Outlet />}
        </main>
      </div>
    </div>
  );
}
