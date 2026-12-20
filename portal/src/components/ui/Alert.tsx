import type { ReactNode } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  X,
  XCircle,
} from 'lucide-react';

export type AlertVariant = 'info' | 'success' | 'warning' | 'error';

export interface AlertProps {
  variant?: AlertVariant;
  title?: string;
  children: ReactNode;
  onDismiss?: () => void;
  className?: string;
}

const VARIANT_CLASSES: Record<AlertVariant, string> = {
  info: 'bg-[var(--tc-accent-muted)] border-[var(--tc-accent)]/35 text-[var(--tc-text)]',
  success:
    'bg-[var(--tc-success-muted)] border-[var(--tc-success)]/35 text-[var(--tc-text)]',
  warning:
    'bg-[var(--tc-warning-muted)] border-[var(--tc-warning)]/40 text-[var(--tc-text)]',
  error:
    'bg-[var(--tc-danger-muted)] border-[var(--tc-danger)]/40 text-[var(--tc-text)]',
};

const ICON_CLASSES: Record<AlertVariant, string> = {
  info: 'text-[var(--tc-accent)]',
  success: 'text-[var(--tc-success)]',
  warning: 'text-[var(--tc-warning)]',
  error: 'text-[var(--tc-danger)]',
};

const ICONS: Record<AlertVariant, typeof Info> = {
  info: Info,
  success: CheckCircle2,
  warning: AlertTriangle,
  error: XCircle,
};

export function Alert({
  variant = 'info',
  title,
  children,
  onDismiss,
  className = '',
}: AlertProps) {
  const Icon = ICONS[variant];
  const role = variant === 'error' || variant === 'warning' ? 'alert' : 'status';

  return (
    <div
      role={role}
      className={`flex items-start gap-3 rounded-lg border px-4 py-3 text-sm ${VARIANT_CLASSES[variant]} ${className}`}
    >
      <Icon
        aria-hidden="true"
        className={`mt-0.5 h-4 w-4 shrink-0 ${ICON_CLASSES[variant]}`}
      />
      <div className="min-w-0 flex-1 space-y-1">
        {title && <p className="font-semibold text-[var(--tc-text)]">{title}</p>}
        <div className="text-[var(--tc-text-muted)] break-words">{children}</div>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="rounded p-0.5 text-[var(--tc-text-muted)] hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--tc-accent)] cursor-pointer"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
