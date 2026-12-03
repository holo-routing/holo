//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::time::{Duration, Instant};

use holo_isis::instance::LspGenState;
use holo_isis::northbound::configuration::LspGenCfg;

const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn config() -> LspGenCfg {
    LspGenCfg {
        initial_wait: ms(50),
        second_wait: ms(200),
        max_wait: ms(5000),
    }
}

// The hold-time doubles with every new LSP, up to the maximum.
#[test]
fn backoff_exponential() {
    let cfg = config();
    let mut state = LspGenState::default();
    let mut now = Instant::now();

    assert_eq!(state.next_delay(&cfg, now), ms(50));
    for hold in [200, 400, 800, 1600, 3200, 5000, 5000] {
        state.update_backoff(&cfg, now);
        assert_eq!(state.next_delay(&cfg, now), ms(hold));
        now += ms(hold);
    }
}

// Only the remaining part of the hold-time is waited for, but never less than
// the initial delay.
#[test]
fn backoff_remaining() {
    let cfg = config();
    let mut state = LspGenState::default();
    let now = Instant::now();

    state.update_backoff(&cfg, now);
    assert_eq!(state.next_delay(&cfg, now + ms(80)), ms(120));
    assert_eq!(state.next_delay(&cfg, now + ms(180)), ms(50));
    assert_eq!(state.next_delay(&cfg, now + ms(9000)), ms(50));

    // The backoff is still in place.
    let now = now + ms(9050);
    state.update_backoff(&cfg, now);
    assert_eq!(state.next_delay(&cfg, now), ms(400));
}

// The backoff is reset when no LSP is originated for twice the maximum wait.
#[test]
fn backoff_reset() {
    let cfg = config();
    let mut state = LspGenState::default();
    let now = Instant::now();

    state.update_backoff(&cfg, now);
    state.update_backoff(&cfg, now);
    assert_eq!(state.next_delay(&cfg, now), ms(400));

    let now = now + ms(10001);
    assert_eq!(state.next_delay(&cfg, now), ms(50));
    state.update_backoff(&cfg, now);
    assert_eq!(state.next_delay(&cfg, now), ms(200));
}

// Lowering the maximum wait also applies to the current hold-time.
#[test]
fn backoff_lowered_max() {
    let mut cfg = config();
    let mut state = LspGenState::default();
    let now = Instant::now();

    for _ in 0..6 {
        state.update_backoff(&cfg, now);
    }
    assert_eq!(state.next_delay(&cfg, now), ms(5000));

    cfg.max_wait = ms(1000);
    assert_eq!(state.next_delay(&cfg, now), ms(1000));
    assert_eq!(state.next_delay(&cfg, now + ms(2500)), ms(50));
}
