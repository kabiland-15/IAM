//! A very small circuit breaker for the calls to the IAM service.
//!
//! After `threshold` failures in a row the breaker opens: for `open_for` every call is refused at once, without touching
//! the network, so a dead IAM service costs the application nothing (no 2 second wait per request) and is not hammered
//! while it recovers. Then one trial call is let through (half-open). If it works the breaker closes, if it fails the
//! breaker opens again for another `open_for`.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

#[derive(Debug, Default)]
struct State {
    failures_in_a_row: u32,
    /// Set while open or half-open.
    opened_at: Option<Instant>,
    /// When the one trial call of the half-open state was let through.
    trial_started: Option<Instant>,
}

pub(crate) struct Breaker {
    threshold: u32,
    open_for: Duration,
    state: Mutex<State>,
}

impl Breaker {
    pub fn new(threshold: u32, open_for: Duration) -> Breaker {
        Breaker {
            threshold: threshold.max(1),
            open_for,
            state: Mutex::new(State::default()),
        }
    }

    // The state is plain numbers, so a panic elsewhere cannot leave it half-written: carry on with what is there.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// May a call be made now?
    pub fn allow(&self, now: Instant) -> bool {
        let mut s = self.lock();
        let Some(opened) = s.opened_at else {
            return true;
        };
        if now.saturating_duration_since(opened) < self.open_for {
            return false;
        }
        // Half-open: one trial at a time. A trial whose caller vanished without reporting (a cancelled request) is
        // forgotten after another `open_for`, so the breaker cannot stay shut for good.
        match s.trial_started {
            Some(started) if now.saturating_duration_since(started) < self.open_for => false,
            _ => {
                s.trial_started = Some(now);
                true
            }
        }
    }

    /// The IAM service answered (whatever the answer was).
    pub fn success(&self) {
        *self.lock() = State::default();
    }

    /// The call failed: no answer, a server error, or an unreadable reply.
    pub fn failure(&self, now: Instant) {
        let mut s = self.lock();
        if s.trial_started.is_some() {
            // the trial failed: open again for a full period
            s.opened_at = Some(now);
            s.trial_started = None;
            return;
        }
        s.failures_in_a_row += 1;
        if s.failures_in_a_row >= self.threshold {
            s.opened_at = Some(now);
        }
    }

    #[cfg(test)]
    fn is_open(&self) -> bool {
        self.lock().opened_at.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn breaker() -> Breaker {
        Breaker::new(5, 10 * SECOND)
    }

    #[test]
    fn it_opens_after_five_failures_in_a_row() {
        let t0 = Instant::now();
        let b = breaker();
        for _ in 0..4 {
            assert!(b.allow(t0));
            b.failure(t0);
        }
        assert!(b.allow(t0), "four failures are not enough");
        b.failure(t0);
        assert!(!b.allow(t0), "the fifth opens it");
        assert!(!b.allow(t0 + 9 * SECOND));
    }

    #[test]
    fn a_success_in_between_starts_the_count_again() {
        let t0 = Instant::now();
        let b = breaker();
        for _ in 0..4 {
            b.failure(t0);
        }
        b.success();
        for _ in 0..4 {
            b.failure(t0);
        }
        assert!(b.allow(t0));
        assert!(!b.is_open());
    }

    #[test]
    fn after_the_pause_exactly_one_trial_goes_through() {
        let t0 = Instant::now();
        let b = breaker();
        for _ in 0..5 {
            b.failure(t0);
        }
        let later = t0 + 10 * SECOND;
        assert!(b.allow(later), "the trial");
        assert!(!b.allow(later), "everyone else still waits for the trial");
        assert!(!b.allow(later + SECOND));
    }

    #[test]
    fn a_trial_that_works_closes_it_and_one_that_fails_opens_it_again() {
        let t0 = Instant::now();
        let b = breaker();
        for _ in 0..5 {
            b.failure(t0);
        }
        let t1 = t0 + 10 * SECOND;
        assert!(b.allow(t1));
        b.failure(t1);
        assert!(!b.allow(t1 + 9 * SECOND), "open again for a full period");
        let t2 = t1 + 10 * SECOND;
        assert!(b.allow(t2));
        b.success();
        assert!(b.allow(t2) && b.allow(t2), "closed: everybody goes through");
        // and the count starts from zero
        for _ in 0..4 {
            b.failure(t2);
        }
        assert!(b.allow(t2));
    }

    #[test]
    fn a_trial_nobody_reports_on_does_not_close_the_door_forever() {
        let t0 = Instant::now();
        let b = breaker();
        for _ in 0..5 {
            b.failure(t0);
        }
        let t1 = t0 + 10 * SECOND;
        assert!(b.allow(t1));
        assert!(!b.allow(t1 + 5 * SECOND));
        assert!(b.allow(t1 + 10 * SECOND));
    }
}
