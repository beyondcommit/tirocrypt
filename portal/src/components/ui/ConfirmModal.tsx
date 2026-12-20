import { useEffect, useId, useState, type ReactNode } from 'react';
import { Alert } from './Alert';
import { Button } from './Button';
import { Modal } from './Modal';

export interface ConfirmModalProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  description: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'primary';
  loading?: boolean;
  requireText?: string;
  error?: string | null;
  children?: ReactNode;
}

export function ConfirmModal({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  variant = 'danger',
  loading = false,
  requireText,
  error,
  children,
}: ConfirmModalProps) {
  const [typed, setTyped] = useState('');
  const inputId = useId();

  useEffect(() => {
    if (!open) {
      setTyped('');
    }
  }, [open]);

  const matchesRequired = !requireText || typed === requireText;

  return (
    <Modal
      open={open}
      onClose={() => {
        if (!loading) onClose();
      }}
      title={title}
      size="md"
      closeOnBackdrop={!loading}
      closeOnEscape={!loading}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={loading}>
            {cancelLabel}
          </Button>
          <Button
            variant={variant}
            onClick={onConfirm}
            loading={loading}
            disabled={!matchesRequired}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="text-sm text-[var(--tc-text-muted)]">{description}</div>

        {children}

        {requireText && (
          <div className="space-y-1.5">
            <label
              htmlFor={inputId}
              className="block text-xs font-medium text-[var(--tc-text-muted)]"
            >
              Type{' '}
              <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-[var(--tc-text)]">
                {requireText}
              </code>{' '}
              to confirm
            </label>
            <input
              id={inputId}
              type="text"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              placeholder={requireText}
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
            />
          </div>
        )}

        {error && <Alert variant="error">{error}</Alert>}
      </div>
    </Modal>
  );
}
