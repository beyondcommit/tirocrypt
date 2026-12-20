import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import { shouldRetryQuery } from '../App';

describe('shouldRetryQuery', () => {
  it.each([400, 401, 403, 404, 409, 412, 422, 429])(
    'does not retry deterministic HTTP %i ApiError responses',
    (status) => {
      const err = new ApiError({
        status,
        code: 'CLIENT_ERROR',
        message: `HTTP ${status}`,
      });
      expect(shouldRetryQuery(0, err)).toBe(false);
    },
  );

  it('retries transient 5xx and network errors once', () => {
    const serverErr = new ApiError({
      status: 500,
      code: 'INTERNAL',
      message: 'server error',
    });
    expect(shouldRetryQuery(0, serverErr)).toBe(true);
    expect(shouldRetryQuery(1, serverErr)).toBe(false);

    const netErr = new TypeError('Failed to fetch');
    expect(shouldRetryQuery(0, netErr)).toBe(true);
    expect(shouldRetryQuery(1, netErr)).toBe(false);
  });
});
