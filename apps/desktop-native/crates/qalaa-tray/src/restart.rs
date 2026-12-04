//! When the tray may start the background service again.
//!
//! systemd and launchd restart the service after a crash; Windows' Task
//! Scheduler doesn't (it only retries a task that fails to start), and
//! neither do XDG autostart or the Run key. So the tray does it, carefully:
//! only after the service was seen running and then disappeared, at most 3
//! times in 10 minutes, 5 s, 30 s and 2 minutes apart. The service's own
//! lock means a start that races a system restart just exits.

use std::time::Duration;

pub const WINDOW: Duration = Duration::from_secs(10 * 60);
pub const DELAYS: [Duration; 3] = [Duration::from_secs(5), Duration::from_secs(30), Duration::from_secs(120)];

#[derive(Debug, Default)]
pub struct RestartPolicy {
    /// Times (since the tray started) of recent restarts.
    attempts: Vec<Duration>,
    seen_running: bool,
}

impl RestartPolicy {
    pub fn connected(&mut self) {
        self.seen_running = true;
    }

    /// How long to wait before starting the service again, or None: never seen running (the
    /// person or the system decided it shouldn't run), or too many restarts already.
    pub fn after_loss(&mut self, now: Duration) -> Option<Duration> {
        if !self.seen_running {
            return None;
        }
        self.attempts.retain(|t| now.saturating_sub(*t) < WINDOW);
        let delay = *DELAYS.get(self.attempts.len())?;
        self.attempts.push(now);
        Some(delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarts_only_a_service_it_saw_and_backs_off() {
        let mut policy = RestartPolicy::default();
        assert_eq!(policy.after_loss(Duration::ZERO), None, "never seen running: leave it");
        policy.connected();
        let s = Duration::from_secs;
        assert_eq!(policy.after_loss(s(0)), Some(s(5)));
        assert_eq!(policy.after_loss(s(10)), Some(s(30)));
        assert_eq!(policy.after_loss(s(60)), Some(s(120)));
        assert_eq!(policy.after_loss(s(200)), None, "three in ten minutes is the limit");
        // Ten minutes after the first, one slot frees up.
        assert_eq!(policy.after_loss(s(601)), Some(s(120)));
    }
}
