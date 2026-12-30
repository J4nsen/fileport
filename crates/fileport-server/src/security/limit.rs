//! In-memory rate and concurrency limiting.
//!
//! State lives in the process: with several replicas every replica enforces
//! the limits on its own, which is acceptable for the purpose (bounding load
//! and slowing down guessing).

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maps are cleared when they grow beyond this many keys, so that an
/// attacker cycling through addresses cannot exhaust memory.
const MAX_KEYS: usize = 200_000;

/// The unit limits are applied to: a single IPv4 address or an IPv6 /64
/// (end users typically control a whole /64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientKey(IpAddr);

impl ClientKey {
    pub fn new(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => ClientKey(IpAddr::V4(v4)),
            IpAddr::V6(v6) => {
                let masked = u128::from(v6) & !0u128 << 64;
                ClientKey(IpAddr::V6(masked.into()))
            }
        }
    }
}

/// Token bucket per key.
pub struct RateLimiter<K> {
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<K, (f64, Instant)>>,
}

impl<K: Hash + Eq> RateLimiter<K> {
    pub fn new(per_second: u32, burst: u32) -> Self {
        RateLimiter {
            rate: f64::from(per_second),
            burst: f64::from(per_second + burst),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token; false if the key is over its limit.
    pub fn check(&self, key: K) -> bool {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: K, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap();
        if buckets.len() >= MAX_KEYS {
            buckets.clear();
        }
        let (tokens, last) = buckets.entry(key).or_insert((self.burst, now));
        let elapsed = now.saturating_duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * self.rate).min(self.burst);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Drops buckets that are full again.
    pub fn prune(&self) {
        let now = Instant::now();
        let (rate, burst) = (self.rate, self.burst);
        self.buckets.lock().unwrap().retain(|_, (tokens, last)| {
            *tokens + now.saturating_duration_since(*last).as_secs_f64() * rate < burst
        });
    }
}

/// Counts events per key in fixed windows, e.g. failed password attempts.
pub struct WindowCounter<K> {
    window: Duration,
    counts: Mutex<HashMap<K, (u32, Instant)>>,
}

impl<K: Hash + Eq> WindowCounter<K> {
    pub fn new(window: Duration) -> Self {
        WindowCounter {
            window,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Events recorded for `key` in the current window.
    pub fn count(&self, key: &K) -> u32 {
        self.count_at(key, Instant::now())
    }

    fn count_at(&self, key: &K, now: Instant) -> u32 {
        match self.counts.lock().unwrap().get(key) {
            Some((n, start)) if now.saturating_duration_since(*start) < self.window => *n,
            _ => 0,
        }
    }

    /// Records one event.
    pub fn hit(&self, key: K) {
        self.hit_at(key, Instant::now())
    }

    fn hit_at(&self, key: K, now: Instant) {
        let mut counts = self.counts.lock().unwrap();
        if counts.len() >= MAX_KEYS {
            // Keep the counters that matter most rather than failing open.
            let window = self.window;
            counts.retain(|_, (_, start)| now.saturating_duration_since(*start) < window);
        }
        let entry = counts.entry(key).or_insert((0, now));
        if now.saturating_duration_since(entry.1) >= self.window {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Records one event, unless `limit` of them were already recorded in
    /// the current window. Check and count are one step, so that requests
    /// arriving together cannot all pass the check first.
    pub fn try_hit(&self, key: K, limit: u32) -> bool {
        self.try_hit_at(key, limit, Instant::now())
    }

    fn try_hit_at(&self, key: K, limit: u32, now: Instant) -> bool {
        let mut counts = self.counts.lock().unwrap();
        if counts.len() >= MAX_KEYS {
            let window = self.window;
            counts.retain(|_, (_, start)| now.saturating_duration_since(*start) < window);
        }
        let entry = counts.entry(key).or_insert((0, now));
        if now.saturating_duration_since(entry.1) >= self.window {
            *entry = (0, now);
        }
        if entry.0 >= limit {
            return false;
        }
        entry.0 += 1;
        true
    }

    /// Takes back one event, for an attempt that was counted before its
    /// outcome was known and turned out fine.
    pub fn undo(&self, key: &K) {
        if let Some(entry) = self.counts.lock().unwrap().get_mut(key) {
            entry.0 = entry.0.saturating_sub(1);
        }
    }

    pub fn prune(&self) {
        let now = Instant::now();
        let window = self.window;
        self.counts
            .lock()
            .unwrap()
            .retain(|_, (_, start)| now.saturating_duration_since(*start) < window);
    }
}

/// Limits how many operations run at the same time, per key and in total.
pub struct Concurrency<K> {
    per_key: usize,
    total: usize,
    state: Mutex<ConcurrencyState<K>>,
}

struct ConcurrencyState<K> {
    total: usize,
    per_key: HashMap<K, usize>,
}

/// Releases its slot when dropped.
pub struct ConcurrencyGuard<K: Hash + Eq + Clone> {
    limiter: Arc<Concurrency<K>>,
    key: K,
}

impl<K: Hash + Eq + Clone> Concurrency<K> {
    pub fn new(per_key: usize, total: usize) -> Arc<Self> {
        Arc::new(Concurrency {
            per_key,
            total,
            state: Mutex::new(ConcurrencyState {
                total: 0,
                per_key: HashMap::new(),
            }),
        })
    }

    /// Takes a slot, or returns `None` if the key or the total is at its limit.
    pub fn try_acquire(self: &Arc<Self>, key: K) -> Option<ConcurrencyGuard<K>> {
        let mut state = self.state.lock().unwrap();
        if state.total >= self.total {
            return None;
        }
        let n = state.per_key.entry(key.clone()).or_insert(0);
        if *n >= self.per_key {
            return None;
        }
        *n += 1;
        state.total += 1;
        Some(ConcurrencyGuard {
            limiter: self.clone(),
            key,
        })
    }

    #[cfg(test)]
    fn in_use(&self) -> usize {
        self.state.lock().unwrap().total
    }
}

impl<K: Hash + Eq + Clone> Drop for ConcurrencyGuard<K> {
    fn drop(&mut self) {
        let mut state = self.limiter.state.lock().unwrap();
        state.total -= 1;
        if let Some(n) = state.per_key.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                state.per_key.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_keys_group_ipv6_by_prefix() {
        let k = |s: &str| ClientKey::new(s.parse().unwrap());
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
        assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
        assert_ne!(k("192.0.2.1"), k("192.0.2.2"));
        assert_eq!(k("::ffff:192.0.2.1"), k("192.0.2.1"));
    }

    #[test]
    fn token_bucket_refills() {
        let limiter = RateLimiter::new(2, 1);
        let t0 = Instant::now();
        assert!(limiter.check_at("a", t0));
        assert!(limiter.check_at("a", t0));
        assert!(limiter.check_at("a", t0));
        assert!(!limiter.check_at("a", t0), "burst used up");
        assert!(limiter.check_at("b", t0), "other keys unaffected");
        assert!(limiter.check_at("a", t0 + Duration::from_millis(600)));
        assert!(!limiter.check_at("a", t0 + Duration::from_millis(600)));
    }

    #[test]
    fn window_counter_resets() {
        let c = WindowCounter::new(Duration::from_secs(10));
        let t0 = Instant::now();
        c.hit_at("a", t0);
        c.hit_at("a", t0 + Duration::from_secs(5));
        assert_eq!(c.count_at(&"a", t0 + Duration::from_secs(9)), 2);
        assert_eq!(c.count_at(&"a", t0 + Duration::from_secs(10)), 0);
        c.hit_at("a", t0 + Duration::from_secs(11));
        assert_eq!(c.count_at(&"a", t0 + Duration::from_secs(12)), 1);
        assert_eq!(c.count_at(&"b", t0), 0);
    }

    #[test]
    fn window_counter_counts_attempts_up_to_a_limit() {
        let c = WindowCounter::new(Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(c.try_hit_at("a", 2, t0));
        assert!(c.try_hit_at("a", 2, t0));
        assert!(!c.try_hit_at("a", 2, t0), "the limit is reached");
        assert_eq!(c.count_at(&"a", t0), 2, "a refused attempt is not counted");
        assert!(c.try_hit_at("b", 2, t0), "other keys are unaffected");
        c.undo(&"a");
        assert!(c.try_hit_at("a", 2, t0));
        assert!(!c.try_hit_at("a", 2, t0 + Duration::from_secs(9)));
        assert!(
            c.try_hit_at("a", 2, t0 + Duration::from_secs(10)),
            "new window"
        );
        c.undo(&"never seen");
        assert_eq!(c.count_at(&"never seen", t0), 0);
    }

    #[test]
    fn concurrency_limits_per_key_and_total() {
        let c = Concurrency::new(2, 3);
        let a1 = c.try_acquire("a").unwrap();
        let _a2 = c.try_acquire("a").unwrap();
        assert!(c.try_acquire("a").is_none(), "per-key limit");
        let _b1 = c.try_acquire("b").unwrap();
        assert!(c.try_acquire("c").is_none(), "total limit");
        drop(a1);
        assert_eq!(c.in_use(), 2);
        assert!(c.try_acquire("c").is_some());
    }
}
