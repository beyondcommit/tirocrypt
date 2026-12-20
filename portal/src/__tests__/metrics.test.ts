import { describe, expect, it } from 'vitest';
import { parseMetricsSummary, parsePrometheusMetrics } from '../api/metrics';

const SAMPLE_EXPOSITION = `
# HELP tirocrypt_seal_state Current lifecycle state of the node seal.
# TYPE tirocrypt_seal_state gauge
tirocrypt_seal_state{state="uninitialized"} 0
tirocrypt_seal_state{state="sealed"} 0
tirocrypt_seal_state{state="unsealed"} 1
# HELP tirocrypt_requests_total Total requests handled by operation and outcome.
# TYPE tirocrypt_requests_total counter
tirocrypt_requests_total{op="encrypt",outcome="ok"} 12
tirocrypt_requests_total{op="decrypt",outcome="ok"} 8
tirocrypt_requests_total{op="key_list",outcome="denied"} 2
tirocrypt_requests_total{op="encrypt",outcome="error"} 1
# HELP tirocrypt_request_duration_seconds Request latency histogram by operation.
# TYPE tirocrypt_request_duration_seconds histogram
tirocrypt_request_duration_seconds_bucket{op="encrypt",le="0.001"} 10
tirocrypt_request_duration_seconds_bucket{op="encrypt",le="+Inf"} 13
tirocrypt_request_duration_seconds_sum{op="encrypt"} 0.026000
tirocrypt_request_duration_seconds_count{op="encrypt"} 13
tirocrypt_request_duration_seconds_bucket{op="decrypt",le="0.005"} 8
tirocrypt_request_duration_seconds_bucket{op="decrypt",le="+Inf"} 8
tirocrypt_request_duration_seconds_sum{op="decrypt"} 0.016000
tirocrypt_request_duration_seconds_count{op="decrypt"} 8
# HELP tirocrypt_auth_failures_total Total failed authentication attempts by method.
# TYPE tirocrypt_auth_failures_total counter
tirocrypt_auth_failures_total{method="token"} 3
tirocrypt_auth_failures_total{method="oidc"} 1
tirocrypt_auth_failures_total{method="mtls"} 0
tirocrypt_auth_failures_total{method="unknown"} 2
tirocrypt_cache_hits_total 75
tirocrypt_cache_misses_total 25
tirocrypt_rotations_total{outcome="ok"} 4
tirocrypt_rotations_total{outcome="error"} 1
tirocrypt_rate_limited_total{tier="general"} 5
tirocrypt_rate_limited_total{tier="unseal"} 2
tirocrypt_tls_reloads_total{outcome="ok"} 3
tirocrypt_tls_reloads_total{outcome="error"} 0
`;

describe('Prometheus metrics parser', () => {
  it('parses tirocrypt_* counters, gauges, and histograms accurately', () => {
    const summary = parseMetricsSummary(SAMPLE_EXPOSITION);
    expect(summary.sealState).toBe('unsealed');
    expect(summary.requestsTotal).toBe(23);
    expect(summary.requestsByOutcome).toEqual({ ok: 20, denied: 2, error: 1 });
    expect(summary.requestsByOp).toEqual({ encrypt: 13, decrypt: 8, key_list: 2 });
    expect(summary.requestDurationCount).toBe(21);
    expect(summary.requestDurationSum).toBeCloseTo(0.042, 6);
    expect(summary.avgLatencyMs).toBeCloseTo(2.0, 5);
    expect(summary.histograms.encrypt.buckets).toEqual([
      { le: '0.001', count: 10 },
      { le: '+Inf', count: 13 },
    ]);
    expect(summary.authFailuresTotal).toBe(6);
    expect(summary.authFailuresByMethod).toEqual({
      token: 3,
      oidc: 1,
      mtls: 0,
      unknown: 2,
    });
    expect(summary.cacheHitsTotal).toBe(75);
    expect(summary.cacheMissesTotal).toBe(25);
    expect(summary.cacheHitRate).toBeCloseTo(0.75, 6);
    expect(summary.rotationsOk).toBe(4);
    expect(summary.rotationsError).toBe(1);
    expect(summary.rateLimitedGeneral).toBe(5);
    expect(summary.rateLimitedUnseal).toBe(2);
    expect(summary.tlsReloadsOk).toBe(3);
    expect(summary.tlsReloadsError).toBe(0);
  });

  it('supports custom metric prefixes and escaped label values', () => {
    const raw =
      'custom_requests_total{op="a\\"b\\\\c\\nd",outcome="ok"} 7\n' +
      'custom_seal_state{state="sealed"} 1\n';
    const samples = parsePrometheusMetrics(raw);
    expect(samples[0]).toEqual({
      name: 'custom_requests_total',
      labels: { op: 'a"b\\c\nd', outcome: 'ok' },
      value: 7,
    });
    const summary = parseMetricsSummary(raw, 'custom');
    expect(summary.requestsTotal).toBe(7);
    expect(summary.sealState).toBe('sealed');
  });

  it('handles empty, comment-only, and invalid lines gracefully', () => {
    const empty = parseMetricsSummary('');
    expect(empty.sealState).toBeNull();
    expect(empty.requestsTotal).toBe(0);
    expect(empty.avgLatencyMs).toBeNull();
    expect(empty.cacheHitRate).toBeNull();

    const noisy = parsePrometheusMetrics(
      '# comment\n\nnot a metric\nfoo{bar="baz" 12\nvalid_metric 1.5e2\n',
    );
    expect(noisy).toEqual([{ name: 'valid_metric', labels: {}, value: 150 }]);
  });
});
