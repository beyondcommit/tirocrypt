//! Pure-Rust Prometheus text (`0.0.4`) metrics registry with bounded label cardinality.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use strongbox_core::SealState;

const DURATION_BUCKETS: [f64; 13] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

#[derive(Default)]
struct DurationHistogram {
    bucket_counts: [u64; DURATION_BUCKETS.len()],
    count: u64,
    sum: f64,
}

impl DurationHistogram {
    fn observe(&mut self, duration_secs: f64) {
        let clamped = if duration_secs.is_finite() && duration_secs >= 0.0 {
            duration_secs
        } else {
            0.0
        };
        for (idx, &bound) in DURATION_BUCKETS.iter().enumerate() {
            if clamped <= bound {
                self.bucket_counts[idx] = self.bucket_counts[idx].saturating_add(1);
            }
        }
        self.count = self.count.saturating_add(1);
        self.sum += clamped;
    }
}

fn normalize_outcome(outcome: &str) -> &'static str {
    match outcome {
        "ok" => "ok",
        "denied" => "denied",
        _ => "error",
    }
}

fn escape_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Thread-safe in-memory metrics collector rendered in Prometheus text format `0.0.4`.
///
/// Only low-cardinality labels (`state`, `op`, `outcome`, `method`, `tier`) are exported;
/// namespaces, key spec names, tokens, and IP addresses are never placed in labels.
pub struct VaultMetrics {
    requests: Mutex<BTreeMap<(String, &'static str), u64>>,
    durations: Mutex<BTreeMap<String, DurationHistogram>>,
    auth_fail_token: AtomicU64,
    auth_fail_oidc: AtomicU64,
    auth_fail_mtls: AtomicU64,
    auth_fail_unknown: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    rotations_ok: AtomicU64,
    rotations_error: AtomicU64,
    rate_limited_general: AtomicU64,
    rate_limited_unseal: AtomicU64,
    tls_reloads_ok: AtomicU64,
    tls_reloads_error: AtomicU64,
}

impl Default for VaultMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultMetrics {
    /// Creates a new zeroed metrics registry.
    pub fn new() -> Self {
        Self {
            requests: Mutex::new(BTreeMap::new()),
            durations: Mutex::new(BTreeMap::new()),
            auth_fail_token: AtomicU64::new(0),
            auth_fail_oidc: AtomicU64::new(0),
            auth_fail_mtls: AtomicU64::new(0),
            auth_fail_unknown: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            rotations_ok: AtomicU64::new(0),
            rotations_error: AtomicU64::new(0),
            rate_limited_general: AtomicU64::new(0),
            rate_limited_unseal: AtomicU64::new(0),
            tls_reloads_ok: AtomicU64::new(0),
            tls_reloads_error: AtomicU64::new(0),
        }
    }

    /// Records a request counter increment and latency histogram observation.
    pub fn record_request(&self, op: &str, outcome: &str, duration_secs: f64) {
        let norm_outcome = normalize_outcome(outcome);
        {
            let mut reqs = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            let entry = reqs.entry((op.to_string(), norm_outcome)).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        {
            let mut durs = self.durations.lock().unwrap_or_else(|e| e.into_inner());
            durs.entry(op.to_string())
                .or_default()
                .observe(duration_secs);
        }
    }

    /// Records an authentication failure bucketed into `token`, `oidc`, `mtls`, or `unknown`.
    pub fn record_auth_failure(&self, method: &str) {
        let counter = match method {
            "token" => &self.auth_fail_token,
            "oidc" => &self.auth_fail_oidc,
            "mtls" => &self.auth_fail_mtls,
            _ => &self.auth_fail_unknown,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a cache hit.
    pub fn record_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a cache miss.
    pub fn record_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a scheduled key rotation outcome.
    pub fn record_rotation(&self, ok: bool) {
        if ok {
            self.rotations_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.rotations_error.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a rate-limited request bucketed into `general` or `unseal`.
    pub fn record_rate_limited(&self, tier: &str) {
        match tier {
            "unseal" => self.rate_limited_unseal.fetch_add(1, Ordering::Relaxed),
            _ => self.rate_limited_general.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Records a TLS certificate reload outcome.
    pub fn record_tls_reload(&self, ok: bool) {
        if ok {
            self.tls_reloads_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.tls_reloads_error.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Renders all metrics in Prometheus exposition text format `0.0.4`.
    pub fn render_prometheus(&self, seal_state: SealState) -> String {
        let mut out = String::with_capacity(2048);

        let (uninit, sealed, unsealed) = match seal_state {
            SealState::Uninitialized => (1, 0, 0),
            SealState::Sealed => (0, 1, 0),
            SealState::Unsealed => (0, 0, 1),
        };
        let _ = writeln!(
            out,
            "# HELP strongbox_seal_state Current lifecycle state of the node seal."
        );
        let _ = writeln!(out, "# TYPE strongbox_seal_state gauge");
        let _ = writeln!(
            out,
            "strongbox_seal_state{{state=\"uninitialized\"}} {uninit}"
        );
        let _ = writeln!(out, "strongbox_seal_state{{state=\"sealed\"}} {sealed}");
        let _ = writeln!(out, "strongbox_seal_state{{state=\"unsealed\"}} {unsealed}");

        let _ = writeln!(
            out,
            "# HELP strongbox_requests_total Total requests handled by operation and outcome."
        );
        let _ = writeln!(out, "# TYPE strongbox_requests_total counter");
        {
            let reqs = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            for ((op, outcome), count) in reqs.iter() {
                let escaped_op = escape_label_value(op);
                let _ = writeln!(
                    out,
                    "strongbox_requests_total{{op=\"{escaped_op}\",outcome=\"{outcome}\"}} {count}"
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP strongbox_request_duration_seconds Request latency histogram by operation."
        );
        let _ = writeln!(
            out,
            "# TYPE strongbox_request_duration_seconds histogram"
        );
        {
            let durs = self.durations.lock().unwrap_or_else(|e| e.into_inner());
            for (op, hist) in durs.iter() {
                let escaped_op = escape_label_value(op);
                for (bound, count) in DURATION_BUCKETS.iter().zip(hist.bucket_counts.iter()) {
                    let _ = writeln!(
                        out,
                        "strongbox_request_duration_seconds_bucket{{op=\"{escaped_op}\",le=\"{bound}\"}} {count}"
                    );
                }
                let _ = writeln!(
                    out,
                    "strongbox_request_duration_seconds_bucket{{op=\"{escaped_op}\",le=\"+Inf\"}} {}",
                    hist.count
                );
                let _ = writeln!(
                    out,
                    "strongbox_request_duration_seconds_sum{{op=\"{escaped_op}\"}} {:.6}",
                    hist.sum
                );
                let _ = writeln!(
                    out,
                    "strongbox_request_duration_seconds_count{{op=\"{escaped_op}\"}} {}",
                    hist.count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP strongbox_auth_failures_total Total failed authentication attempts by method."
        );
        let _ = writeln!(out, "# TYPE strongbox_auth_failures_total counter");
        let _ = writeln!(
            out,
            "strongbox_auth_failures_total{{method=\"token\"}} {}",
            self.auth_fail_token.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "strongbox_auth_failures_total{{method=\"oidc\"}} {}",
            self.auth_fail_oidc.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "strongbox_auth_failures_total{{method=\"mtls\"}} {}",
            self.auth_fail_mtls.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "strongbox_auth_failures_total{{method=\"unknown\"}} {}",
            self.auth_fail_unknown.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP strongbox_cache_hits_total Total metadata and key cache hits."
        );
        let _ = writeln!(out, "# TYPE strongbox_cache_hits_total counter");
        let _ = writeln!(
            out,
            "strongbox_cache_hits_total {}",
            self.cache_hits.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP strongbox_cache_misses_total Total metadata and key cache misses."
        );
        let _ = writeln!(out, "# TYPE strongbox_cache_misses_total counter");
        let _ = writeln!(
            out,
            "strongbox_cache_misses_total {}",
            self.cache_misses.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP strongbox_rotations_total Total scheduled key rotation outcomes."
        );
        let _ = writeln!(out, "# TYPE strongbox_rotations_total counter");
        let _ = writeln!(
            out,
            "strongbox_rotations_total{{outcome=\"ok\"}} {}",
            self.rotations_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "strongbox_rotations_total{{outcome=\"error\"}} {}",
            self.rotations_error.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP strongbox_rate_limited_total Total requests rejected by rate limiting."
        );
        let _ = writeln!(out, "# TYPE strongbox_rate_limited_total counter");
        let _ = writeln!(
            out,
            "strongbox_rate_limited_total{{tier=\"general\"}} {}",
            self.rate_limited_general.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "strongbox_rate_limited_total{{tier=\"unseal\"}} {}",
            self.rate_limited_unseal.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP strongbox_tls_reloads_total Total TLS certificate hot-reload attempts."
        );
        let _ = writeln!(out, "# TYPE strongbox_tls_reloads_total counter");
        let _ = writeln!(
            out,
            "strongbox_tls_reloads_total{{outcome=\"ok\"}} {}",
            self.tls_reloads_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "strongbox_tls_reloads_total{{outcome=\"error\"}} {}",
            self.tls_reloads_error.load(Ordering::Relaxed)
        );

        out
    }
}
