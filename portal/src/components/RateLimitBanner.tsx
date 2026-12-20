import { useEffect, useState } from 'react';
import { useAuth } from '../auth/AuthContext';
import { Alert } from './ui';

function computeRemainingSecs(expiresAt: number | null): number | null {
  if (expiresAt === null) return null;
  return Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
}

export function RateLimitBanner() {
  const { rateLimit, clearRateLimit } = useAuth();
  const [remainingSecs, setRemainingSecs] = useState<number | null>(() =>
    rateLimit ? computeRemainingSecs(rateLimit.expiresAt) : null,
  );

  useEffect(() => {
    if (!rateLimit) {
      setRemainingSecs(null);
      return;
    }

    const next = computeRemainingSecs(rateLimit.expiresAt);
    setRemainingSecs(next);

    if (rateLimit.expiresAt === null) {
      return;
    }
    if (next === 0) {
      clearRateLimit();
      return;
    }

    const timerId = window.setInterval(() => {
      const secsLeft = computeRemainingSecs(rateLimit.expiresAt);
      setRemainingSecs(secsLeft);
      if (secsLeft !== null && secsLeft <= 0) {
        window.clearInterval(timerId);
        clearRateLimit();
      }
    }, 1000);

    return () => {
      window.clearInterval(timerId);
    };
  }, [rateLimit, clearRateLimit]);

  if (!rateLimit) {
    return null;
  }

  return (
    <div className="sticky top-0 z-50 bg-[var(--tc-bg)]/95 px-4 pt-3 backdrop-blur-sm lg:px-6">
      <div className="mx-auto max-w-6xl">
        <Alert variant="warning" onDismiss={clearRateLimit}>
          {remainingSecs !== null ? (
            <span>Rate limited — retry in {remainingSecs}s</span>
          ) : (
            <span>{rateLimit.message || 'Rate limited — please wait before retrying.'}</span>
          )}
        </Alert>
      </div>
    </div>
  );
}
