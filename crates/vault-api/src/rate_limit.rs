//! Pure-Rust bounded per-IP token-bucket rate limiter with two tiers.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Default general-tier sustained requests per second per IP.
pub const DEFAULT_REQUESTS_PER_SEC: u32 = 500;
/// Default general-tier burst capacity per IP.
pub const DEFAULT_BURST: u32 = 1000;
/// Default unseal/init/rekey-update sustained requests per second per IP.
pub const DEFAULT_UNSEAL_REQUESTS_PER_SEC: u32 = 2;
/// Default unseal/init/rekey-update burst capacity per IP.
pub const DEFAULT_UNSEAL_BURST: u32 = 10;
/// Default cap on simultaneously tracked client IPs.
pub const DEFAULT_MAX_TRACKED_IPS: usize = 16_384;

/// Per-IP token-bucket rate limiter configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub requests_per_sec: u32,
    pub burst: u32,
    pub unseal_requests_per_sec: u32,
    pub unseal_burst: u32,
    pub max_tracked_ips: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_sec: DEFAULT_REQUESTS_PER_SEC,
            burst: DEFAULT_BURST,
            unseal_requests_per_sec: DEFAULT_UNSEAL_REQUESTS_PER_SEC,
            unseal_burst: DEFAULT_UNSEAL_BURST,
            max_tracked_ips: DEFAULT_MAX_TRACKED_IPS,
        }
    }
}

/// Rate-limiting tier separating general API traffic from sensitive seal/rekey endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateTier {
    General,
    Unseal,
}

impl RateTier {
    /// Returns the low-cardinality Prometheus label value for this tier.
    pub fn as_label(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Unseal => "unseal",
        }
    }
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(burst),
            last_refill: now,
        }
    }

    fn take(&mut self, rate_per_sec: u32, burst: u32, now: Instant) -> Result<(), u64> {
        let rate = f64::from(rate_per_sec);
        let cap = f64::from(burst);
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if rate > 0.0 {
            self.tokens = (self.tokens + elapsed * rate).min(cap);
        }
        self.last_refill = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else if rate > 0.0 {
            let needed = 1.0 - self.tokens;
            let wait_secs = (needed / rate).ceil() as u64;
            Err(wait_secs.max(1))
        } else {
            Err(1)
        }
    }
}

#[derive(Debug)]
struct Bucket {
    general: TokenBucket,
    unseal: TokenBucket,
    last_seen_seq: u64,
}

#[derive(Debug)]
struct LimiterState {
    next_seq: u64,
    buckets: HashMap<IpAddr, Bucket>,
}

/// Thread-safe bounded per-IP rate limiter enforcing general and unseal tiers.
#[derive(Debug)]
pub struct RateLimiter {
    config: RateLimitConfig,
    state: Mutex<LimiterState>,
}

impl RateLimiter {
    /// Creates a new [`RateLimiter`] from `config`.
    ///
    /// `max_tracked_ips` is clamped to at least `1` when enabled to ensure memory
    /// stays strictly bounded.
    pub fn new(mut config: RateLimitConfig) -> Self {
        if config.enabled && config.max_tracked_ips == 0 {
            config.max_tracked_ips = 1;
        }
        Self {
            config,
            state: Mutex::new(LimiterState {
                next_seq: 0,
                buckets: HashMap::new(),
            }),
        }
    }

    /// Consumes one token for `ip` in `tier`, or returns `Err(retry_after_secs)`.
    pub fn check(&self, ip: IpAddr, tier: RateTier) -> Result<(), u64> {
        self.check_at(ip, tier, Instant::now())
    }

    /// Consumes one token at an explicit timestamp (used by deterministic unit tests).
    pub(crate) fn check_at(&self, ip: IpAddr, tier: RateTier, now: Instant) -> Result<(), u64> {
        if !self.config.enabled {
            return Ok(());
        }

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.buckets.contains_key(&ip) && state.buckets.len() >= self.config.max_tracked_ips {
            if let Some((&oldest_ip, _)) = state
                .buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.last_seen_seq)
            {
                state.buckets.remove(&oldest_ip);
            }
        }

        state.next_seq = state.next_seq.wrapping_add(1);
        let seq = state.next_seq;
        let general_burst = self.config.burst;
        let unseal_burst = self.config.unseal_burst;

        let bucket = state.buckets.entry(ip).or_insert_with(|| Bucket {
            general: TokenBucket::new(general_burst, now),
            unseal: TokenBucket::new(unseal_burst, now),
            last_seen_seq: seq,
        });
        bucket.last_seen_seq = seq;

        match tier {
            RateTier::General => bucket
                .general
                .take(self.config.requests_per_sec, self.config.burst, now),
            RateTier::Unseal => bucket.unseal.take(
                self.config.unseal_requests_per_sec,
                self.config.unseal_burst,
                now,
            ),
        }
    }

    /// Returns the number of currently tracked IP entries.
    pub fn tracked_ip_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buckets
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    fn ip(last_octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet))
    }

    #[test]
    fn disabled_limiter_always_allows() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: false,
            requests_per_sec: 1,
            burst: 1,
            unseal_requests_per_sec: 1,
            unseal_burst: 1,
            max_tracked_ips: 1,
        });
        let now = Instant::now();
        for _ in 0..20 {
            assert_eq!(limiter.check_at(ip(1), RateTier::General, now), Ok(()));
            assert_eq!(limiter.check_at(ip(1), RateTier::Unseal, now), Ok(()));
        }
        assert_eq!(limiter.tracked_ip_count(), 0);
    }

    #[test]
    fn burst_exhaustion_returns_retry_after_and_refills_over_time() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_sec: 2,
            burst: 3,
            unseal_requests_per_sec: 1,
            unseal_burst: 1,
            max_tracked_ips: 16,
        });
        let t0 = Instant::now();

        assert_eq!(limiter.check_at(ip(1), RateTier::General, t0), Ok(()));
        assert_eq!(limiter.check_at(ip(1), RateTier::General, t0), Ok(()));
        assert_eq!(limiter.check_at(ip(1), RateTier::General, t0), Ok(()));

        let retry = limiter
            .check_at(ip(1), RateTier::General, t0)
            .expect_err("4th request in burst should be rate limited");
        assert!(retry >= 1, "retry_after_secs must be at least 1");

        // After 500ms at 2 req/s, exactly 1 token has refilled.
        let t1 = t0 + Duration::from_millis(500);
        assert_eq!(limiter.check_at(ip(1), RateTier::General, t1), Ok(()));
        assert!(limiter.check_at(ip(1), RateTier::General, t1).is_err());

        // Refill is capped at burst capacity (3).
        let t2 = t1 + Duration::from_secs(60);
        assert_eq!(limiter.check_at(ip(1), RateTier::General, t2), Ok(()));
        assert_eq!(limiter.check_at(ip(1), RateTier::General, t2), Ok(()));
        assert_eq!(limiter.check_at(ip(1), RateTier::General, t2), Ok(()));
        assert!(limiter.check_at(ip(1), RateTier::General, t2).is_err());
    }

    #[test]
    fn unseal_tier_is_strict_and_isolated_from_general_tier() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_sec: 100,
            burst: 100,
            unseal_requests_per_sec: 1,
            unseal_burst: 2,
            max_tracked_ips: 16,
        });
        let t0 = Instant::now();

        assert_eq!(limiter.check_at(ip(7), RateTier::Unseal, t0), Ok(()));
        assert_eq!(limiter.check_at(ip(7), RateTier::Unseal, t0), Ok(()));
        assert_eq!(limiter.check_at(ip(7), RateTier::Unseal, t0), Err(1));

        // Exhausting the unseal tier must not block general traffic for the same IP.
        assert_eq!(limiter.check_at(ip(7), RateTier::General, t0), Ok(()));
        // Another IP has its own independent unseal bucket.
        assert_eq!(
            limiter.check_at(IpAddr::V6(Ipv6Addr::LOCALHOST), RateTier::Unseal, t0),
            Ok(())
        );
    }

    #[test]
    fn bounded_map_evicts_oldest_entry_when_capacity_reached() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_sec: 1,
            burst: 1,
            unseal_requests_per_sec: 1,
            unseal_burst: 1,
            max_tracked_ips: 2,
        });
        let t0 = Instant::now();

        // Exhaust IP 1 and IP 2.
        assert_eq!(limiter.check_at(ip(1), RateTier::General, t0), Ok(()));
        assert!(limiter.check_at(ip(1), RateTier::General, t0).is_err());
        assert_eq!(limiter.check_at(ip(2), RateTier::General, t0), Ok(()));
        assert!(limiter.check_at(ip(2), RateTier::General, t0).is_err());
        assert_eq!(limiter.tracked_ip_count(), 2);

        // Touch IP 1 so IP 2 becomes the oldest entry.
        assert!(limiter.check_at(ip(1), RateTier::General, t0).is_err());

        // Inserting IP 3 must evict IP 2 (oldest) and keep tracked count at 2.
        assert_eq!(limiter.check_at(ip(3), RateTier::General, t0), Ok(()));
        assert_eq!(limiter.tracked_ip_count(), 2);

        // IP 1 is still rate limited (was not evicted); IP 2 was evicted so it gets a fresh bucket.
        assert!(limiter.check_at(ip(1), RateTier::General, t0).is_err());
        assert_eq!(limiter.check_at(ip(2), RateTier::General, t0), Ok(()));
        assert_eq!(limiter.tracked_ip_count(), 2);
    }
}
