//! Fixed-window rate limiting, with the retry delay a client needs.

use std::collections::HashMap;
use std::sync::Mutex;

/// A per-key fixed window limiter.
#[derive(Debug)]
pub struct RateLimiter {
    limit: u32,
    window_seconds: i64,
    entries: Mutex<HashMap<String, Window>>,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    started: i64,
    count: u32,
}

impl RateLimiter {
    /// Build a limiter that allows `limit` requests per `window_seconds` for each key.
    pub fn new(limit: u32, window_seconds: i64) -> Self {
        Self {
            limit: limit.max(1),
            window_seconds: window_seconds.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Record a request for `key`.
    ///
    /// Returns `Err(retry_after_seconds)` when the window is exhausted; the caller turns that
    /// into a `429` with `Retry-After`.
    ///
    /// # Errors
    ///
    /// Returns the number of seconds until the window resets.
    pub fn check(&self, key: &str, now: i64) -> Result<(), i64> {
        let mut entries = match self.entries.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };

        if entries.len() > 256 {
            let horizon = self.window_seconds;
            entries.retain(|_, window| now < window.started + horizon);
        }

        let window = entries.entry(key.to_string()).or_insert(Window {
            started: now,
            count: 0,
        });

        if now >= window.started + self.window_seconds {
            window.started = now;
            window.count = 0;
        }

        if window.count >= self.limit {
            return Err((window.started + self.window_seconds).saturating_sub(now));
        }

        window.count += 1;
        Ok(())
    }

    /// Forget every key, which is what a restart does.
    pub fn reset(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_allows_its_limit_then_refuses_with_a_delay() {
        let limiter = RateLimiter::new(2, 60);
        assert!(limiter.check("token", 100).is_ok());
        assert!(limiter.check("token", 101).is_ok());
        assert_eq!(limiter.check("token", 102), Err(58));
        assert_eq!(limiter.check("token", 160), Ok(()));
    }

    #[test]
    fn keys_are_independent() {
        let limiter = RateLimiter::new(1, 60);
        assert!(limiter.check("a", 0).is_ok());
        assert!(limiter.check("a", 0).is_err());
        assert!(limiter.check("b", 0).is_ok());
    }

    #[test]
    fn reset_clears_the_windows() {
        let limiter = RateLimiter::new(1, 60);
        assert!(limiter.check("a", 0).is_ok());
        limiter.reset();
        assert!(limiter.check("a", 0).is_ok());
    }
}
