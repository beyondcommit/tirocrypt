import { ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from './Button';

export interface PaginationProps {
  offset: number;
  limit: number;
  total: number;
  onPageChange: (nextOffset: number) => void;
  disabled?: boolean;
  className?: string;
}

export function Pagination({
  offset,
  limit,
  total,
  onPageChange,
  disabled = false,
  className = '',
}: PaginationProps) {
  const safeLimit = Math.max(1, limit);
  const start = total === 0 ? 0 : offset + 1;
  const end = Math.min(offset + safeLimit, total);
  const hasPrev = offset > 0;
  const hasNext = offset + safeLimit < total;

  return (
    <nav
      aria-label="Pagination"
      className={`flex flex-wrap items-center justify-between gap-3 pt-3 text-xs text-[var(--tc-text-muted)] ${className}`}
    >
      <span>
        {total === 0 ? (
          'No results'
        ) : (
          <>
            Showing <strong className="font-semibold text-[var(--tc-text)]">{start}</strong>–
            <strong className="font-semibold text-[var(--tc-text)]">{end}</strong> of{' '}
            <strong className="font-semibold text-[var(--tc-text)]">{total}</strong>
          </>
        )}
      </span>
      <div className="flex items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          disabled={disabled || !hasPrev}
          onClick={() => onPageChange(Math.max(0, offset - safeLimit))}
          leftIcon={<ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />}
        >
          Previous
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={disabled || !hasNext}
          onClick={() => onPageChange(offset + safeLimit)}
          rightIcon={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
        >
          Next
        </Button>
      </div>
    </nav>
  );
}
