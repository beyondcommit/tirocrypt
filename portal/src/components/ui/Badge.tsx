import type { HTMLAttributes } from 'react';

export type BadgeVariant = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
  dot?: boolean;
}

const VARIANT_CLASSES: Record<BadgeVariant, string> = {
  neutral:
    'bg-[var(--tc-surface-elevated)] text-[var(--tc-text-muted)] border-[var(--tc-border)]',
  success:
    'bg-[var(--tc-success-muted)] text-[var(--tc-success)] border-[var(--tc-success)]/30',
  warning:
    'bg-[var(--tc-warning-muted)] text-[var(--tc-warning)] border-[var(--tc-warning)]/30',
  danger:
    'bg-[var(--tc-danger-muted)] text-[var(--tc-danger)] border-[var(--tc-danger)]/30',
  info:
    'bg-[var(--tc-info-muted)] text-[var(--tc-info)] border-[var(--tc-info)]/30',
};

const DOT_CLASSES: Record<BadgeVariant, string> = {
  neutral: 'bg-[var(--tc-text-subtle)]',
  success: 'bg-[var(--tc-success)]',
  warning: 'bg-[var(--tc-warning)]',
  danger: 'bg-[var(--tc-danger)]',
  info: 'bg-[var(--tc-info)]',
};

export function Badge({
  variant = 'neutral',
  dot = false,
  className = '',
  children,
  ...rest
}: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap ${VARIANT_CLASSES[variant]} ${className}`}
      {...rest}
    >
      {dot && (
        <span
          aria-hidden="true"
          className={`h-1.5 w-1.5 rounded-full ${DOT_CLASSES[variant]}`}
        />
      )}
      {children}
    </span>
  );
}
