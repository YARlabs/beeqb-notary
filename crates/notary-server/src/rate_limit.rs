use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::ApiError;

const WINDOW: Duration = Duration::from_secs(60);

/// In-memory fixed-window rate limiter per key or client address. Expired windows are dropped
/// once a minute.
pub struct RateLimiter {
    limit_per_min: u32,
    buckets: Mutex<Buckets>,
}

struct Buckets {
    counts: HashMap<String, (u32, Instant)>,
    pruned_at: Instant,
}

impl RateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min,
            buckets: Mutex::new(Buckets {
                counts: HashMap::new(),
                pruned_at: Instant::now(),
            }),
        }
    }

    pub fn check(&self, key: &str) -> Result<(), ApiError> {
        let mut guard = self.buckets.lock().unwrap();
        let now = Instant::now();
        if now.duration_since(guard.pruned_at) >= WINDOW {
            guard
                .counts
                .retain(|_, (_, start)| now.duration_since(*start) < WINDOW);
            guard.pruned_at = now;
        }
        let entry = guard.counts.entry(key.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) >= WINDOW {
            *entry = (0, now);
        }
        if entry.0 >= self.limit_per_min {
            return Err(ApiError::rate_limited());
        }
        entry.0 += 1;
        Ok(())
    }

    /// One IPv6 client has a whole /64 to choose addresses from, so that is what counts.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), ApiError> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.check(&v4.to_string()),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                self.check(&format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]))
            }
        }
    }
}
