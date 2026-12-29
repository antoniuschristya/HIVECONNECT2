use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Brute-force protection with exponential backoff (Blueprint Section 06).
pub struct RateLimiter {
    attempts: HashMap<String, AttemptRecord>,
    max_free_attempts: u32,
    base_backoff: Duration,
    max_backoff: Duration,
}

#[derive(Debug, Clone)]
struct AttemptRecord {
    failures: u32,
    locked_until: Option<Instant>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(3, Duration::from_secs(2), Duration::from_secs(300))
    }
}

impl RateLimiter {
    pub fn new(max_free_attempts: u32, base_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            attempts: HashMap::new(),
            max_free_attempts,
            base_backoff,
            max_backoff,
        }
    }

    /// Checks whether a caller key (IP or peer NodeId) is allowed to attempt authentication.
    pub fn check_allowed(&mut self, key: &str) -> Result<(), Duration> {
        if let Some(rec) = self.attempts.get(key) {
            if let Some(until) = rec.locked_until {
                let now = Instant::now();
                if now < until {
                    return Err(until.duration_since(now));
                }
            }
        }
        Ok(())
    }

    /// Records a failed authentication attempt and returns the new lockout duration if triggered.
    pub fn record_failure(&mut self, key: &str) -> Option<Duration> {
        let rec = self.attempts.entry(key.to_string()).or_insert(AttemptRecord {
            failures: 0,
            locked_until: None,
        });
        rec.failures += 1;
        if rec.failures >= self.max_free_attempts {
            let exp = rec.failures - self.max_free_attempts;
            let multiplier = 1u32.checked_shl(exp.min(10)).unwrap_or(1024);
            let delay = self.base_backoff.saturating_mul(multiplier).min(self.max_backoff);
            rec.locked_until = Some(Instant::now() + delay);
            Some(delay)
        } else {
            None
        }
    }

    /// Clears failure history upon successful authentication.
    pub fn record_success(&mut self, key: &str) {
        self.attempts.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_backoff_triggers_and_resets() {
        let mut rl = RateLimiter::new(2, Duration::from_millis(50), Duration::from_secs(5));
        assert!(rl.check_allowed("peer-a").is_ok());
        assert!(rl.record_failure("peer-a").is_none());
        let lockout = rl.record_failure("peer-a");
        assert!(lockout.is_some());
        assert!(rl.check_allowed("peer-a").is_err());

        rl.record_success("peer-a");
        assert!(rl.check_allowed("peer-a").is_ok());
    }
}
