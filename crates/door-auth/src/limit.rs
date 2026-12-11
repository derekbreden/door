//! A small token bucket per client address for the sign-in endpoints.
//!
//! The buckets live in this machine's memory, so the limit is per machine: with two machines
//! behind one hostname a client can make up to twice as many attempts. That is fine for its
//! purpose, which is to stop a single client hammering the endpoints, not to be a global quota.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

const MAX_TRACKED: usize = 10_000;

struct Bucket {
    tokens: f64,
    at: Instant,
}

pub(crate) struct RateLimiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    capacity: f64,
    per_second: f64,
}

/// IPv6 clients usually own a whole /64, so they share one bucket per /64.
fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

impl RateLimiter {
    pub(crate) fn new(capacity: u32, per_second: f64) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            capacity: f64::from(capacity),
            per_second,
        }
    }

    /// Takes one token for `ip`; `false` means the request should be refused.
    pub(crate) fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let Ok(mut buckets) = self.buckets.lock() else {
            return true;
        };
        if buckets.len() >= MAX_TRACKED {
            let (cap, rate) = (self.capacity, self.per_second);
            buckets.retain(|_, b| {
                b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * rate < cap
            });
            if buckets.len() >= MAX_TRACKED {
                buckets.clear();
            }
        }
        let bucket = buckets.entry(key(ip)).or_insert(Bucket {
            tokens: self.capacity,
            at: now,
        });
        let elapsed = now.saturating_duration_since(bucket.at).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.per_second).min(self.capacity);
        bucket.at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bucket_empties_and_refills() {
        let rl = RateLimiter::new(3, 1.0);
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        let other: IpAddr = "192.0.2.2".parse().expect("ip");
        let t = Instant::now();
        assert!(rl.allow(ip, t));
        assert!(rl.allow(ip, t));
        assert!(rl.allow(ip, t));
        assert!(!rl.allow(ip, t));
        assert!(rl.allow(other, t));
        assert!(rl.allow(ip, t + Duration::from_millis(1100)));
        assert!(!rl.allow(ip, t + Duration::from_millis(1200)));
    }

    #[test]
    fn ipv6_shares_a_64() {
        let rl = RateLimiter::new(1, 0.0);
        let t = Instant::now();
        assert!(rl.allow("2001:db8::1".parse().expect("ip"), t));
        assert!(!rl.allow("2001:db8::2".parse().expect("ip"), t));
        assert!(rl.allow("2001:db8:0:1::1".parse().expect("ip"), t));
    }
}
