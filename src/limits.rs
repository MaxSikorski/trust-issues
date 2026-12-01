//! Politeness: a per-source request budget and backoff after failures.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::time::Instant;

/// The most requests per second any source may get, whatever the config says.
pub const HARD_MAX_REQUESTS_PER_SEC: f64 = 2.0;
/// The slowest rate the bucket will run at; anything lower is clamped up to it.
pub const MIN_REQUESTS_PER_SEC: f64 = 0.01;
pub const DEFAULT_REQUESTS_PER_SEC: f64 = 1.0;
pub const DEFAULT_BURST: f64 = 5.0;
/// Below this per-source rate, Electrum lookups never use the source.
pub const ELECTRUM_MIN_REQUESTS_PER_SEC: f64 = 0.25;

/// A classic token bucket: `burst` requests at once, then `rate` per second.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    rate: f64,
    last: Instant,
    last_ticket: u64,
    dispatched: u64,
    returned: BTreeSet<u64>,
}

impl TokenBucket {
    pub fn new(rate_per_sec: f64, burst: f64, now: Instant) -> Self {
        let rate = rate_per_sec.clamp(MIN_REQUESTS_PER_SEC, HARD_MAX_REQUESTS_PER_SEC);
        let capacity = burst.max(1.0);
        Self {
            capacity,
            tokens: capacity,
            rate,
            last: now,
            last_ticket: 0,
            dispatched: 0,
            returned: BTreeSet::new(),
        }
    }

    /// Take one token. Returns how long the caller must wait before sending
    /// (zero if a token was available).
    pub fn take(&mut self, now: Instant) -> Duration {
        self.last_ticket += 1;
        self.refill(now);
        self.tokens -= 1.0;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
    }

    /// Spend one Electrum token only at capacity and at rates of at least
    /// [`ELECTRUM_MIN_REQUESTS_PER_SEC`] (a wallet lookup needs about three
    /// requests within its 10 s wait).
    /// The caller checks for outstanding ordinary reservations under the same lock.
    /// An ordinary burst of exactly `capacity` simultaneous calls arriving just
    /// after an Electrum dispatch waits at most `1 / rate` seconds for its last call.
    pub fn try_take_spare(&mut self, now: Instant) -> bool {
        if !self.has_spare(now) {
            return false;
        }
        self.tokens -= 1.0;
        true
    }

    pub(crate) fn has_spare(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.rate >= ELECTRUM_MIN_REQUESTS_PER_SEC && self.tokens >= self.capacity
    }

    /// Identifies the slot just taken, while the caller still holds the lock.
    pub fn last_ticket(&self) -> u64 {
        self.last_ticket
    }

    pub(crate) fn dispatch(&mut self, ticket: u64) {
        self.dispatched = self.dispatched.max(ticket);
        while self.returned.first().is_some_and(|&t| t <= self.dispatched) {
            self.returned.pop_first();
        }
    }

    /// Return an unused slot. Only trailing returns can shorten the schedule:
    /// an earlier hole cannot move another caller's already assigned send time.
    pub fn refund(&mut self, ticket: u64) {
        if ticket <= self.dispatched || ticket > self.last_ticket {
            return;
        }
        if ticket != self.last_ticket {
            // A hole in the middle of the queue waits until it becomes the
            // last slot. Keep at most RETURNED_MAX of them: forgetting one
            // only means not reusing a slot, which is more polite, never less.
            self.returned.insert(ticket);
            if self.returned.len() > RETURNED_MAX {
                self.returned.pop_first();
            }
            return;
        }
        loop {
            self.tokens = (self.tokens + 1.0).min(self.capacity);
            self.last_ticket -= 1;
            if !self.returned.remove(&self.last_ticket) {
                break;
            }
        }
    }
}

/// The most cancelled slots in the middle of a source's queue we remember
/// for reuse (see [`TokenBucket::refund`]).
const RETURNED_MAX: usize = 64;

pub const BACKOFF_START: Duration = Duration::from_secs(5);
pub const BACKOFF_CAP: Duration = Duration::from_secs(600);

/// Exponential backoff: 5 s, 10 s, 20 s … capped at 10 minutes, plus up to
/// 20% jitter. `jitter` is a number in [0, 1); pass a random one in production
/// and a fixed one in tests.
pub fn backoff(failures: u32, jitter: f64) -> Duration {
    let exp = failures.saturating_sub(1).min(16);
    let base = BACKOFF_START.saturating_mul(1u32 << exp).min(BACKOFF_CAP);
    let extra = base.mul_f64(0.2 * jitter.clamp(0.0, 0.999));
    (base + extra).min(BACKOFF_CAP + BACKOFF_CAP / 5)
}

/// A random number in [0, 1) for jitter, from the operating system.
#[cfg(feature = "server")]
pub fn os_jitter() -> f64 {
    let mut b = [0u8; 4];
    if getrandom::fill(&mut b).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(b)) / (f64::from(u32::MAX) + 1.0)
}
