//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::time::{Duration, Instant};

// Exponential backoff used to rate-limit the generation of LSPs and LSAs.
#[derive(Debug, Default)]
pub struct LsBackoff {
    pub last: Option<Instant>,
    pub doublings: u32,
}

// Exponential backoff configuration.
#[derive(Debug)]
pub struct LsBackoffCfg {
    pub initial_wait: Duration,
    pub second_wait: Duration,
    pub max_wait: Duration,
}

// ===== impl LsBackoff =====

impl LsBackoff {
    // Returns how long to wait before the next generation.
    pub fn next_delay(&self, cfg: &LsBackoffCfg, now: Instant) -> Duration {
        // First generation, use the initial delay.
        let Some(last) = self.last else {
            return cfg.initial_wait;
        };

        // Wait for what is left of the hold-time, but no less than the initial
        // delay, to group changes that occur close together.
        let hold = cfg.second_wait * 2u32.saturating_pow(self.doublings);
        hold.min(cfg.max_wait)
            .saturating_sub(now.duration_since(last))
            .max(cfg.initial_wait)
    }

    // Returns whether nothing was generated for twice the maximum wait, which
    // resets the backoff.
    pub fn is_quiet(&self, cfg: &LsBackoffCfg, now: Instant) -> bool {
        self.last
            .is_none_or(|last| now.duration_since(last) > 2 * cfg.max_wait)
    }

    // Updates the backoff after a new generation.
    pub fn update(&mut self, cfg: &LsBackoffCfg, now: Instant) {
        // Update the hold-time.
        self.doublings = if self.is_quiet(cfg, now) {
            // First generation, or first one after a quiet period.
            0
        } else {
            // Apply exponential backoff.
            self.doublings + 1
        };

        // Update time of last generation.
        self.last = Some(now);
    }
}

// ===== unit tests =====

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    fn config() -> LsBackoffCfg {
        LsBackoffCfg {
            initial_wait: ms(50),
            second_wait: ms(200),
            max_wait: ms(5000),
        }
    }

    // The hold-time doubles with every new generation, up to the maximum.
    #[test]
    fn backoff_exponential() {
        let cfg = config();
        let mut backoff = LsBackoff::default();
        let mut now = Instant::now();

        assert_eq!(backoff.next_delay(&cfg, now), ms(50));
        for hold in [200, 400, 800, 1600, 3200, 5000, 5000] {
            backoff.update(&cfg, now);
            assert_eq!(backoff.next_delay(&cfg, now), ms(hold));
            now += ms(hold);
        }
    }

    // Only the remaining part of the hold-time is waited for, but never less
    // than the initial delay.
    #[test]
    fn backoff_remaining() {
        let cfg = config();
        let mut backoff = LsBackoff::default();
        let now = Instant::now();

        backoff.update(&cfg, now);
        assert_eq!(backoff.next_delay(&cfg, now + ms(80)), ms(120));
        assert_eq!(backoff.next_delay(&cfg, now + ms(180)), ms(50));
        assert_eq!(backoff.next_delay(&cfg, now + ms(9000)), ms(50));

        // The backoff is still in place.
        let now = now + ms(9050);
        backoff.update(&cfg, now);
        assert_eq!(backoff.next_delay(&cfg, now), ms(400));
    }

    // The backoff is reset when nothing is generated for twice the maximum
    // wait.
    #[test]
    fn backoff_reset() {
        let cfg = config();
        let mut backoff = LsBackoff::default();
        let now = Instant::now();
        assert!(backoff.is_quiet(&cfg, now));

        backoff.update(&cfg, now);
        backoff.update(&cfg, now);
        assert_eq!(backoff.next_delay(&cfg, now), ms(400));
        assert!(!backoff.is_quiet(&cfg, now + ms(10000)));

        let now = now + ms(10001);
        assert!(backoff.is_quiet(&cfg, now));
        assert_eq!(backoff.next_delay(&cfg, now), ms(50));
        backoff.update(&cfg, now);
        assert_eq!(backoff.next_delay(&cfg, now), ms(200));
    }

    // Lowering the maximum wait also applies to the current hold-time.
    #[test]
    fn backoff_lowered_max() {
        let mut cfg = config();
        let mut backoff = LsBackoff::default();
        let now = Instant::now();

        for _ in 0..6 {
            backoff.update(&cfg, now);
        }
        assert_eq!(backoff.next_delay(&cfg, now), ms(5000));

        cfg.max_wait = ms(1000);
        assert_eq!(backoff.next_delay(&cfg, now), ms(1000));
        assert_eq!(backoff.next_delay(&cfg, now + ms(2500)), ms(50));
    }
}
