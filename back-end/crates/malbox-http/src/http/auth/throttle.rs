//! Per-username, per-client backoff on failed password checks.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Consecutive failures that cost nothing.
const FREE_FAILURES: u32 = 5;
/// Longest refusal after a failure. A cap, not a lockout: it bounds password
/// guessing without letting an attacker lock an account indefinitely.
const MAX_DELAY: Duration = Duration::from_secs(300);
/// Entry count above which entries past `MAX_DELAY` are dropped on insert.
const PRUNE_ABOVE: usize = 10_000;
/// Longest username kept in a key; valid usernames are far shorter.
const MAX_KEY_CHARS: usize = 64;

#[derive(Debug, Clone, Copy)]
struct Failures {
    count: u32,
    last: Instant,
}

/// Failed-attempt counters, in memory, keyed by lowercased username (whether
/// or not such a user exists, so the throttle reveals nothing) and the peer
/// IP address of the connection.
///
/// Guessing from one address slows down, while the same username from another
/// address is unaffected, so nobody can lock a user out from elsewhere. Behind
/// a reverse proxy every client shares the proxy's address and the throttle is
/// effectively per username: a guesser then also delays the user's own logins
/// through that proxy, by at most `MAX_DELAY`.
#[derive(Debug, Default)]
pub(crate) struct LoginThrottle {
    failures: Mutex<HashMap<(IpAddr, String), Failures>>,
}

fn key(username: &str, peer: IpAddr) -> (IpAddr, String) {
    let name = username
        .chars()
        .take(MAX_KEY_CHARS)
        .flat_map(char::to_lowercase)
        .collect();
    (peer, name)
}

/// How long after failure number `count` the next attempt is refused.
fn delay_after(count: u32) -> Duration {
    let Some(exponent) = count.checked_sub(FREE_FAILURES) else {
        return Duration::ZERO;
    };
    1u64.checked_shl(exponent)
        .map_or(MAX_DELAY, Duration::from_secs)
        .min(MAX_DELAY)
}

impl LoginThrottle {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(IpAddr, String), Failures>> {
        self.failures.lock().expect("login throttle lock poisoned")
    }

    /// Admits a password check for `username` from `peer` at `now`, counting
    /// it as a failure until [`Self::record_success`] clears it, or returns how
    /// long the caller must still wait.
    ///
    /// Check and count happen under one lock, so concurrent attempts cannot
    /// all pass before any of them is counted.
    pub(crate) fn begin_attempt(
        &self,
        username: &str,
        peer: IpAddr,
        now: Instant,
    ) -> Result<(), Duration> {
        let mut failures = self.lock();
        let key = key(username, peer);
        if let Some(f) = failures.get(&key) {
            let wait = (f.last + delay_after(f.count)).saturating_duration_since(now);
            if !wait.is_zero() {
                return Err(wait);
            }
        } else if failures.len() > PRUNE_ABOVE {
            failures.retain(|_, f| now.saturating_duration_since(f.last) <= MAX_DELAY);
        }
        let entry = failures.entry(key).or_insert(Failures {
            count: 0,
            last: now,
        });
        entry.count = entry.count.saturating_add(1);
        entry.last = now;
        Ok(())
    }

    /// Forgets the failures of `username` from `peer` after a correct password.
    pub(crate) fn record_success(&self, username: &str, peer: IpAddr) {
        self.lock().remove(&key(username, peer));
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const HOME: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const ELSEWHERE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    fn fail(throttle: &LoginThrottle, at: Instant, times: u32) {
        for _ in 0..times {
            throttle.begin_attempt("alice", HOME, at).expect("admitted");
        }
    }

    #[test]
    fn first_failures_are_free_then_delay_doubles_up_to_the_cap() {
        let throttle = LoginThrottle::default();
        let t0 = Instant::now();
        fail(&throttle, t0, 5);
        assert_eq!(
            throttle.begin_attempt("alice", HOME, t0),
            Err(Duration::from_secs(1)),
            "5 failures are free, then the next attempt waits 1 s"
        );
        assert_eq!(
            throttle.begin_attempt("alice", HOME, t0 + Duration::from_millis(400)),
            Err(Duration::from_millis(600)),
            "a refused attempt is not counted"
        );

        let t1 = t0 + Duration::from_secs(1);
        fail(&throttle, t1, 1);
        assert_eq!(
            throttle.begin_attempt("alice", HOME, t1),
            Err(Duration::from_secs(2))
        );
        let t2 = t1 + Duration::from_secs(2);
        fail(&throttle, t2, 1);
        assert_eq!(
            throttle.begin_attempt("alice", HOME, t2),
            Err(Duration::from_secs(4))
        );

        throttle.lock().get_mut(&key("alice", HOME)).unwrap().count = 100;
        assert_eq!(
            throttle.begin_attempt("alice", HOME, t2),
            Err(MAX_DELAY),
            "capped at 5 minutes"
        );
        assert_eq!(
            throttle.begin_attempt("alice", HOME, t2 + MAX_DELAY),
            Ok(())
        );
    }

    #[test]
    fn concurrent_attempts_past_the_free_budget_admit_one() {
        let throttle = LoginThrottle::default();
        let t0 = Instant::now();
        fail(&throttle, t0, 5);
        let t1 = t0 + Duration::from_secs(1);
        let admitted = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| s.spawn(|| throttle.begin_attempt("alice", HOME, t1).is_ok()))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("attempt thread"))
                .filter(|&admitted| admitted)
                .count()
        });
        assert_eq!(
            admitted, 1,
            "every attempt in flight counts against the budget"
        );
    }

    #[test]
    fn success_clears_and_keys_are_per_username_case_insensitive_and_per_peer() {
        let throttle = LoginThrottle::default();
        let t0 = Instant::now();
        fail(&throttle, t0, 5);
        assert!(throttle.begin_attempt("ALICE", HOME, t0).is_err());
        assert_eq!(throttle.begin_attempt("bob", HOME, t0), Ok(()));
        assert_eq!(
            throttle.begin_attempt("alice", ELSEWHERE, t0),
            Ok(()),
            "another client is not locked out"
        );
        throttle.record_success("Alice", HOME);
        assert_eq!(throttle.begin_attempt("alice", HOME, t0), Ok(()));
    }

    #[test]
    fn stale_entries_are_pruned_once_the_table_is_large() {
        let throttle = LoginThrottle::default();
        let t0 = Instant::now();
        for i in 0..=PRUNE_ABOVE {
            throttle
                .begin_attempt(&format!("user{i}"), HOME, t0)
                .expect("admitted");
        }
        assert_eq!(throttle.lock().len(), PRUNE_ABOVE + 1);
        throttle
            .begin_attempt("late", HOME, t0 + MAX_DELAY + Duration::from_secs(1))
            .expect("admitted");
        assert_eq!(throttle.lock().len(), 1, "only the fresh entry survives");
    }
}
