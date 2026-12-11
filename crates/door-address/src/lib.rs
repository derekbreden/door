//! What the server does with a client's full address while the connection is open, so the
//! address itself never has to be written down.
//!
//! - [`VisitorKeys`] turns the address, site and user agent into a daily stand-in that groups
//!   requests into visits. The day's key is random, shared between machines through the object
//!   store, and deleted when the day is over, so a stand-in cannot be traced back afterwards.
//! - [`Crawlers`] checks a client that names a crawler against the addresses its operator
//!   publishes, and gives a verdict to record instead of the address.
//! - [`Recent`] keeps full addresses for a short while in files on the machine itself, never
//!   in the object store, so an attacker can be traced and blocked.
#![forbid(unsafe_code)]

mod crawlers;
mod keys;
mod recent;

pub use crawlers::{CrawlerStatus, Crawlers, known_crawlers};
pub use keys::{KeyStatus, VisitorKeys, key_day};
pub use recent::{Recent, RecentEntry, RecentStatus, read_recent};

use std::time::{SystemTime, UNIX_EPOCH};

/// Unix microseconds now; zero if the clock is before 1970.
pub(crate) fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_micros()).ok())
        .unwrap_or(0)
}

/// A random `u64` from the system's secure generator, or zero if it fails.
pub(crate) fn random_u64() -> u64 {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 8];
    match ring::rand::SystemRandom::new().fill(&mut bytes) {
        Ok(()) => u64::from_le_bytes(bytes),
        Err(_) => 0,
    }
}
