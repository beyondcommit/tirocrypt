import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Check, Copy, Download, Eye, EyeOff, ShieldAlert } from 'lucide-react';
import { Alert } from './Alert';
import { Button } from './Button';
import { Modal } from './Modal';

export interface SecretItem {
  label: string;
  value: string;
  hint?: string;
}

export interface SecretRevealProps {
  open: boolean;
  title: string;
  description?: string;
  secrets: SecretItem[];
  acknowledgmentLabel?: string;
  doneLabel?: string;
  warningBanner?: ReactNode;
  downloadFilename?: string;
  downloadPayload?: unknown;
  onDone: () => void;
}

function maskPlaceholder(length: number): string {
  const count = Math.min(Math.max(length, 16), 32);
  return '•'.repeat(count);
}

/**
 * Copy-once secret disclosure dialog. Keeps plaintext secret values out of the
 * rendered DOM until explicitly revealed, never persists secrets to storage,
 * and requires an explicit save acknowledgment before allowing dismissal.
 */
export function SecretReveal({
  open,
  title,
  description = 'Store these values securely now. They will never be displayed again once this dialog is closed.',
  secrets,
  acknowledgmentLabel = 'I have securely saved these secrets in an offline location and understand they cannot be retrieved again.',
  doneLabel,
  warningBanner,
  downloadFilename,
  downloadPayload,
  onDone,
}: SecretRevealProps) {
  const ackId = useId();
  const [acknowledged, setAcknowledged] = useState(false);
  const [revealed, setRevealed] = useState<Record<number, boolean>>({});
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (!open) {
      setAcknowledged(false);
      setRevealed({});
      setCopiedIndex(null);
      setCopyError(null);
    }
  }, [open]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const allRevealed =
    secrets.length > 0 && secrets.every((_, idx) => Boolean(revealed[idx]));

  const toggleItem = (idx: number) => {
    setRevealed((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const toggleAll = () => {
    if (allRevealed) {
      setRevealed({});
    } else {
      const next: Record<number, boolean> = {};
      secrets.forEach((_, idx) => {
        next[idx] = true;
      });
      setRevealed(next);
    }
  };

  const handleCopy = async (idx: number, value: string) => {
    setCopyError(null);
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard API unavailable in this browser context.');
      }
      await navigator.clipboard.writeText(value);
      setCopiedIndex(idx);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedIndex(null);
      }, 2000);
    } catch {
      setCopyError('Unable to copy automatically. Reveal the value and copy it manually.');
    }
  };

  const handleDownloadJson = () => {
    if (!downloadFilename || downloadPayload === undefined) return;
    const blob = new Blob([JSON.stringify(downloadPayload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    try {
      const link = document.createElement('a');
      link.href = url;
      link.download = downloadFilename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    } finally {
      URL.revokeObjectURL(url);
    }
  };

  const handleDone = () => {
    if (!acknowledged) return;
    setAcknowledged(false);
    setRevealed({});
    setCopiedIndex(null);
    setCopyError(null);
    onDone();
  };

  const resolvedDoneLabel =
    doneLabel ??
    (secrets.length === 1
      ? "I've saved this — clear & close"
      : "I've saved these — clear & close");

  return (
    <Modal
      open={open}
      onClose={handleDone}
      title={title}
      description={description}
      size="lg"
      closeOnBackdrop={false}
      closeOnEscape={false}
      showCloseButton={false}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-3">
          <div>
            {downloadFilename && downloadPayload !== undefined && (
              <Button
                variant="secondary"
                size="sm"
                onClick={handleDownloadJson}
                leftIcon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Download JSON
              </Button>
            )}
          </div>
          <Button
            variant="primary"
            disabled={!acknowledged}
            onClick={handleDone}
          >
            {resolvedDoneLabel}
          </Button>
        </div>
      }
    >
      <div className="space-y-4">
        <Alert variant="warning" title="One-time secret disclosure">
          <span className="inline-flex items-center gap-1.5">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            Do not store these secrets in screenshots, chat messages, or browser storage.
          </span>
        </Alert>

        {warningBanner}

        {copyError && <Alert variant="error">{copyError}</Alert>}

        {secrets.length > 1 && (
          <div className="flex justify-end">
            <Button
              variant="ghost"
              size="sm"
              onClick={toggleAll}
              leftIcon={
                allRevealed ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )
              }
            >
              {allRevealed ? 'Hide all' : 'Reveal all'}
            </Button>
          </div>
        )}

        <ul className="space-y-2.5">
          {secrets.map((secret, idx) => {
            const isRevealed = Boolean(revealed[idx]);
            const isCopied = copiedIndex === idx;
            return (
              <li
                key={`${secret.label}-${idx}`}
                className="rounded-lg border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3"
              >
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <div>
                    <span className="text-xs font-semibold text-[var(--tc-text)]">
                      {secret.label}
                    </span>
                    {secret.hint && (
                      <span className="ml-2 text-xs text-[var(--tc-text-subtle)]">
                        {secret.hint}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      variant="ghost"
                      size="sm"
                      aria-label={
                        isRevealed
                          ? `Hide ${secret.label}`
                          : `Reveal ${secret.label}`
                      }
                      onClick={() => toggleItem(idx)}
                      leftIcon={
                        isRevealed ? (
                          <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                        )
                      }
                    >
                      {isRevealed ? 'Hide' : 'Reveal'}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      aria-label={`Copy ${secret.label}`}
                      onClick={() => void handleCopy(idx, secret.value)}
                      leftIcon={
                        isCopied ? (
                          <Check className="h-3.5 w-3.5 text-[var(--tc-success)]" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        )
                      }
                    >
                      {isCopied ? 'Copied' : 'Copy'}
                    </Button>
                  </div>
                </div>
                <div className="break-all rounded-md border border-[var(--tc-border)] bg-[var(--tc-surface)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] select-all">
                  {isRevealed ? secret.value : maskPlaceholder(secret.value.length)}
                </div>
              </li>
            );
          })}
        </ul>

        <label
          htmlFor={ackId}
          className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-surface-elevated)] p-3 text-sm text-[var(--tc-text)]"
        >
          <input
            id={ackId}
            type="checkbox"
            checked={acknowledged}
            onChange={(e) => setAcknowledged(e.target.checked)}
            className="mt-0.5 h-4 w-4 shrink-0 rounded accent-[var(--tc-accent)]"
          />
          <span>{acknowledgmentLabel}</span>
        </label>
      </div>
    </Modal>
  );
}
