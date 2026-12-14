use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::ApiError;

/// Bounded in-memory fixed-window rate limiter per key/IP.
/// Automatically prunes expired windows when bucket count exceeds 1024.
pub struct RateLimiter {
    limit_per_min: u32,
    buckets: Mutex<HashMap<String, (u32, Instant)>>,
}

impl RateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str) -> Result<(), ApiError> {
        let mut guard = self.buckets.lock().unwrap();
        let now = Instant::now();
        if guard.len() > 1024 {
            guard.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(60));
        }
        let entry = guard.entry(key.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) >= Duration::from_secs(60) {
            *entry = (1, now);
            return Ok(());
        }
        if entry.0 >= self.limit_per_min {
            return Err(ApiError::rate_limited());
        }
        entry.0 += 1;
        Ok(())
    }
}
