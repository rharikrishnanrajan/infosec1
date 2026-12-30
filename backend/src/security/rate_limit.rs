use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Simple in-memory sliding-window rate limiter behind a trait so it can later move to Redis.
pub trait RateLimiter: Send + Sync {
    /// Records an attempt for `key`. Returns `Err(retry_after_seconds)` when the limit
    /// for the window has been reached.
    fn check(&self, key: &str, limit: u32, window: Duration) -> Result<(), u64>;
}

#[derive(Default)]
pub struct InMemoryRateLimiter {
    entries: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl InMemoryRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    fn check_at(&self, key: &str, limit: u32, window: Duration, now: Instant) -> Result<(), u64> {
        let mut map = match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let queue = map.entry(key.to_string()).or_default();
        while let Some(front) = queue.front() {
            if *front <= cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= limit as usize {
            let oldest = queue.front().copied().unwrap_or(now);
            let elapsed = now.saturating_duration_since(oldest);
            let remaining = window.saturating_sub(elapsed);
            let retry = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            return Err(retry.max(1));
        }
        queue.push_back(now);
        // Bound memory: drop empty/expired keys occasionally.
        if map.len() > 10_000 {
            map.retain(|_, q| q.back().map(|t| *t > cutoff).unwrap_or(false));
        }
        Ok(())
    }
}

impl RateLimiter for InMemoryRateLimiter {
    fn check(&self, key: &str, limit: u32, window: Duration) -> Result<(), u64> {
        self.check_at(key, limit, window, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_limit_then_blocks_with_retry_after() {
        let limiter = InMemoryRateLimiter::new();
        let window = Duration::from_secs(60);
        for _ in 0..3 {
            assert!(limiter.check("k", 3, window).is_ok());
        }
        let retry = limiter.check("k", 3, window).unwrap_err();
        assert!((1..=60).contains(&retry));
    }

    #[test]
    fn keys_are_independent() {
        let limiter = InMemoryRateLimiter::new();
        let window = Duration::from_secs(60);
        assert!(limiter.check("a", 1, window).is_ok());
        assert!(limiter.check("a", 1, window).is_err());
        assert!(limiter.check("b", 1, window).is_ok());
    }

    #[test]
    fn window_expiry_allows_again() {
        let limiter = InMemoryRateLimiter::new();
        let now = Instant::now();
        let window = Duration::from_secs(10);
        assert!(limiter.check_at("k", 1, window, now).is_ok());
        assert!(limiter
            .check_at("k", 1, window, now + Duration::from_secs(5))
            .is_err());
        assert!(limiter
            .check_at("k", 1, window, now + Duration::from_secs(11))
            .is_ok());
    }
}
