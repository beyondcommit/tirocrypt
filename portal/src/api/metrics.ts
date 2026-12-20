export interface PrometheusSample {
  name: string;
  labels: Record<string, string>;
  value: number;
}

export interface DurationHistogramSummary {
  count: number;
  sum: number;
  buckets: Array<{ le: string; count: number }>;
}

export interface MetricsSummary {
  sealState: 'uninitialized' | 'sealed' | 'unsealed' | null;
  requestsTotal: number;
  requestsByOutcome: Record<string, number>;
  requestsByOp: Record<string, number>;
  requestDurationCount: number;
  requestDurationSum: number;
  avgLatencyMs: number | null;
  authFailuresTotal: number;
  authFailuresByMethod: Record<string, number>;
  cacheHitsTotal: number;
  cacheMissesTotal: number;
  cacheHitRate: number | null;
  rotationsOk: number;
  rotationsError: number;
  rateLimitedGeneral: number;
  rateLimitedUnseal: number;
  tlsReloadsOk: number;
  tlsReloadsError: number;
  histograms: Record<string, DurationHistogramSummary>;
}

const SAMPLE_LINE_RE =
  /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|NaN|[+-]?Inf)(?:\s+\d+)?$/;

function parseLabels(raw: string | undefined): Record<string, string> {
  const labels: Record<string, string> = {};
  if (!raw || !raw.trim()) return labels;

  let i = 0;
  const len = raw.length;
  while (i < len) {
    while (i < len && (raw[i] === ' ' || raw[i] === '\t' || raw[i] === ',')) {
      i++;
    }
    if (i >= len) break;

    const keyStart = i;
    while (i < len && raw[i] !== '=' && raw[i] !== ' ' && raw[i] !== '\t') {
      i++;
    }
    const key = raw.slice(keyStart, i);
    while (i < len && (raw[i] === ' ' || raw[i] === '\t')) i++;
    if (!key || raw[i] !== '=') break;
    i++; // skip '='
    while (i < len && (raw[i] === ' ' || raw[i] === '\t')) i++;
    if (raw[i] !== '"') break;
    i++; // skip opening '"'

    let value = '';
    while (i < len && raw[i] !== '"') {
      if (raw[i] === '\\' && i + 1 < len) {
        const next = raw[i + 1];
        if (next === 'n') value += '\n';
        else if (next === '"') value += '"';
        else if (next === '\\') value += '\\';
        else value += next;
        i += 2;
      } else {
        value += raw[i];
        i++;
      }
    }
    if (raw[i] === '"') i++; // skip closing '"'
    labels[key] = value;
  }

  return labels;
}

function parsePrometheusValue(raw: string): number | null {
  if (raw === 'NaN') return Number.NaN;
  if (raw === '+Inf' || raw === 'Inf') return Number.POSITIVE_INFINITY;
  if (raw === '-Inf') return Number.NEGATIVE_INFINITY;
  const num = Number(raw);
  return Number.isNaN(num) ? null : num;
}

/**
 * Parses Prometheus exposition text format (0.0.4) into structured samples.
 * Comment lines (`# HELP`, `# TYPE`), blank lines, and malformed lines are ignored.
 */
export function parsePrometheusMetrics(text: string): PrometheusSample[] {
  const samples: PrometheusSample[] = [];
  if (!text) return samples;

  const lines = text.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = SAMPLE_LINE_RE.exec(line);
    if (!match) continue;
    const value = parsePrometheusValue(match[3]);
    if (value === null) continue;
    samples.push({
      name: match[1],
      labels: parseLabels(match[2]),
      value,
    });
  }
  return samples;
}

/**
 * Extracts key vault metrics emitted by `crates/vault-service/src/metrics.rs`,
 * parameterized by `prefix` (defaults to `"tirocrypt"`).
 */
export function parseMetricsSummary(
  text: string,
  prefix = 'tirocrypt',
): MetricsSummary {
  const samples = parsePrometheusMetrics(text);

  const summary: MetricsSummary = {
    sealState: null,
    requestsTotal: 0,
    requestsByOutcome: {},
    requestsByOp: {},
    requestDurationCount: 0,
    requestDurationSum: 0,
    avgLatencyMs: null,
    authFailuresTotal: 0,
    authFailuresByMethod: {},
    cacheHitsTotal: 0,
    cacheMissesTotal: 0,
    cacheHitRate: null,
    rotationsOk: 0,
    rotationsError: 0,
    rateLimitedGeneral: 0,
    rateLimitedUnseal: 0,
    tlsReloadsOk: 0,
    tlsReloadsError: 0,
    histograms: {},
  };

  const ensureHist = (op: string): DurationHistogramSummary => {
    if (!summary.histograms[op]) {
      summary.histograms[op] = { count: 0, sum: 0, buckets: [] };
    }
    return summary.histograms[op];
  };

  for (const s of samples) {
    if (!Number.isFinite(s.value)) continue;

    switch (s.name) {
      case `${prefix}_seal_state`: {
        const st = s.labels.state;
        if (
          s.value === 1 &&
          (st === 'uninitialized' || st === 'sealed' || st === 'unsealed')
        ) {
          summary.sealState = st;
        }
        break;
      }
      case `${prefix}_requests_total`: {
        summary.requestsTotal += s.value;
        const outcome = s.labels.outcome || 'unknown';
        const op = s.labels.op || 'unknown';
        summary.requestsByOutcome[outcome] =
          (summary.requestsByOutcome[outcome] ?? 0) + s.value;
        summary.requestsByOp[op] = (summary.requestsByOp[op] ?? 0) + s.value;
        break;
      }
      case `${prefix}_request_duration_seconds_bucket`: {
        const op = s.labels.op || 'unknown';
        const le = s.labels.le || '+Inf';
        ensureHist(op).buckets.push({ le, count: s.value });
        break;
      }
      case `${prefix}_request_duration_seconds_sum`: {
        const op = s.labels.op || 'unknown';
        ensureHist(op).sum = s.value;
        summary.requestDurationSum += s.value;
        break;
      }
      case `${prefix}_request_duration_seconds_count`: {
        const op = s.labels.op || 'unknown';
        ensureHist(op).count = s.value;
        summary.requestDurationCount += s.value;
        break;
      }
      case `${prefix}_auth_failures_total`: {
        const method = s.labels.method || 'unknown';
        summary.authFailuresTotal += s.value;
        summary.authFailuresByMethod[method] =
          (summary.authFailuresByMethod[method] ?? 0) + s.value;
        break;
      }
      case `${prefix}_cache_hits_total`: {
        summary.cacheHitsTotal += s.value;
        break;
      }
      case `${prefix}_cache_misses_total`: {
        summary.cacheMissesTotal += s.value;
        break;
      }
      case `${prefix}_rotations_total`: {
        if (s.labels.outcome === 'ok') summary.rotationsOk += s.value;
        else if (s.labels.outcome === 'error') summary.rotationsError += s.value;
        break;
      }
      case `${prefix}_rate_limited_total`: {
        if (s.labels.tier === 'general') summary.rateLimitedGeneral += s.value;
        else if (s.labels.tier === 'unseal') summary.rateLimitedUnseal += s.value;
        break;
      }
      case `${prefix}_tls_reloads_total`: {
        if (s.labels.outcome === 'ok') summary.tlsReloadsOk += s.value;
        else if (s.labels.outcome === 'error') summary.tlsReloadsError += s.value;
        break;
      }
      default:
        break;
    }
  }

  if (summary.requestDurationCount > 0) {
    summary.avgLatencyMs =
      (summary.requestDurationSum / summary.requestDurationCount) * 1000;
  }

  const totalCache = summary.cacheHitsTotal + summary.cacheMissesTotal;
  if (totalCache > 0) {
    summary.cacheHitRate = summary.cacheHitsTotal / totalCache;
  }

  return summary;
}
