import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { Spinner } from './Spinner';

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost';
export type ButtonSize = 'sm' | 'md';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  leftIcon?: ReactNode;
  rightIcon?: ReactNode;
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'bg-[var(--tc-accent)] text-[var(--tc-accent-fg)] font-semibold hover:bg-[var(--tc-accent-hover)] border border-transparent shadow-sm',
  secondary:
    'bg-[var(--tc-surface-elevated)] text-[var(--tc-text)] border border-[var(--tc-border-strong)] hover:bg-[var(--tc-surface-hover)]',
  danger:
    'bg-[var(--tc-danger)] text-[var(--tc-danger-fg)] font-semibold hover:bg-[var(--tc-danger-hover)] border border-transparent shadow-sm',
  ghost:
    'bg-transparent text-[var(--tc-text-muted)] border border-transparent hover:bg-[var(--tc-surface-hover)] hover:text-[var(--tc-text)]',
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  sm: 'h-8 px-3 text-xs gap-1.5 rounded-md',
  md: 'h-9.5 px-4 text-sm gap-2 rounded-lg',
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    variant = 'primary',
    size = 'md',
    loading = false,
    leftIcon,
    rightIcon,
    disabled,
    type = 'button',
    className = '',
    children,
    ...rest
  },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={`inline-flex items-center justify-center whitespace-nowrap transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--tc-accent)] focus-visible:ring-offset-2 focus-visible:ring-offset-[var(--tc-bg)] ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`}
      {...rest}
    >
      {loading ? <Spinner size="sm" label="Working…" /> : leftIcon}
      {children}
      {!loading && rightIcon}
    </button>
  );
});
