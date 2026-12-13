//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::borrow::Cow;
use std::time::{Duration, Instant};

use holo_yang::ToYang;

use crate::task::TimeoutTask;

// SPF delay algorithm (RFC 8405) state.
#[derive(Debug, Default)]
pub struct SpfDelay {
    pub state: fsm::State,
    pub delay_timer: Option<TimeoutTask>,
    pub hold_down_timer: Option<TimeoutTask>,
    pub learn_timer: Option<TimeoutTask>,
    pub last_event_rcvd: Option<Instant>,
}

// SPF delay algorithm configuration.
#[derive(Debug)]
pub struct SpfDelayCfg {
    pub initial_delay: Duration,
    pub short_delay: Duration,
    pub long_delay: Duration,
    pub hold_down: Duration,
    pub time_to_learn: Duration,
}

// SPF Delay State Machine.
pub mod fsm {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
    #[derive(Deserialize, Serialize)]
    pub enum State {
        #[default]
        Quiet,
        ShortWait,
        LongWait,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[derive(Deserialize, Serialize)]
    pub enum Event {
        Igp,
        DelayTimer,
        HoldDownTimer,
        LearnTimer,
        AdjacencyChange,
        ConfigChange,
    }

    // Event that isn't expected in the current state.
    #[derive(Debug)]
    pub struct UnexpectedEvent {
        pub state: State,
        pub event: Event,
    }
}

// ===== impl SpfDelay =====

impl SpfDelay {
    // Invokes an event in the SPF delay state machine.
    //
    // Timers are started using the provided closure, which should send the
    // given event back to the state machine once the given timeout expires.
    //
    // Returns whether the SPF should be computed right away.
    pub fn fsm(
        &mut self,
        event: fsm::Event,
        config: &SpfDelayCfg,
        start_timer: impl Fn(fsm::Event, Duration) -> TimeoutTask,
    ) -> Result<bool, fsm::UnexpectedEvent> {
        // Update time of last IGP event.
        if event == fsm::Event::Igp {
            self.last_event_rcvd = Some(Instant::now());
        }

        let (new_state, run_spf) = match (self.state, event) {
            // Transition 1: IGP event while in QUIET state.
            (fsm::State::Quiet, fsm::Event::Igp) => {
                // If SPF_TIMER is not already running, start it with value
                // INITIAL_SPF_DELAY.
                if self.delay_timer.is_none() {
                    let task = start_timer(
                        fsm::Event::DelayTimer,
                        config.initial_delay,
                    );
                    self.delay_timer = Some(task);
                }

                // Start LEARN_TIMER with TIME_TO_LEARN_INTERVAL.
                let task =
                    start_timer(fsm::Event::LearnTimer, config.time_to_learn);
                self.learn_timer = Some(task);

                // Start HOLDDOWN_TIMER with HOLDDOWN_INTERVAL.
                let task =
                    start_timer(fsm::Event::HoldDownTimer, config.hold_down);
                self.hold_down_timer = Some(task);

                // Transition to SHORT_WAIT state.
                (fsm::State::ShortWait, false)
            }
            // Transition 2: IGP event while in SHORT_WAIT.
            (fsm::State::ShortWait, fsm::Event::Igp) => {
                // Reset HOLDDOWN_TIMER to HOLDDOWN_INTERVAL.
                if let Some(timer) = &mut self.hold_down_timer {
                    timer.reset(Some(config.hold_down));
                }

                // If SPF_TIMER is not already running, start it with value
                // SHORT_SPF_DELAY.
                if self.delay_timer.is_none() {
                    let task =
                        start_timer(fsm::Event::DelayTimer, config.short_delay);
                    self.delay_timer = Some(task);
                }

                // Remain in current state.
                (self.state, false)
            }
            // Transition 3: LEARN_TIMER expiration.
            (fsm::State::ShortWait, fsm::Event::LearnTimer) => {
                self.learn_timer = None;

                // Transition to LONG_WAIT state.
                (fsm::State::LongWait, false)
            }
            // Transition 4: IGP event while in LONG_WAIT.
            (fsm::State::LongWait, fsm::Event::Igp) => {
                // Reset HOLDDOWN_TIMER to HOLDDOWN_INTERVAL.
                if let Some(timer) = &mut self.hold_down_timer {
                    timer.reset(Some(config.hold_down));
                }

                // If SPF_TIMER is not already running, start it with value
                // LONG_SPF_DELAY.
                if self.delay_timer.is_none() {
                    let task =
                        start_timer(fsm::Event::DelayTimer, config.long_delay);
                    self.delay_timer = Some(task);
                }

                // Remain in current state.
                (self.state, false)
            }
            // Transition 5: HOLDDOWN_TIMER expiration while in LONG_WAIT.
            (fsm::State::LongWait, fsm::Event::HoldDownTimer) => {
                self.hold_down_timer = None;

                // Transition to QUIET state.
                (fsm::State::Quiet, false)
            }
            // Transition 6: HOLDDOWN_TIMER expiration while in SHORT_WAIT.
            (fsm::State::ShortWait, fsm::Event::HoldDownTimer) => {
                self.hold_down_timer = None;

                // Deactivate LEARN_TIMER.
                self.learn_timer = None;

                // Transition to QUIET state.
                (fsm::State::Quiet, false)
            }
            // Transition 7: SPF_TIMER expiration while in QUIET.
            // Transition 8: SPF_TIMER expiration while in SHORT_WAIT.
            // Transition 9: SPF_TIMER expiration while in LONG_WAIT
            (
                fsm::State::Quiet
                | fsm::State::ShortWait
                | fsm::State::LongWait,
                fsm::Event::DelayTimer,
            ) => {
                self.delay_timer = None;

                // Compute SPF and remain in current state.
                (self.state, true)
            }
            // Custom FSM transition.
            (
                fsm::State::Quiet
                | fsm::State::ShortWait
                | fsm::State::LongWait,
                fsm::Event::AdjacencyChange | fsm::Event::ConfigChange,
            ) => {
                // Cancel the next scheduled SPF run, but preserve the other
                // timers.
                self.delay_timer = None;

                // Compute SPF and remain in current state.
                (self.state, true)
            }
            _ => {
                return Err(fsm::UnexpectedEvent {
                    state: self.state,
                    event,
                });
            }
        };
        self.state = new_state;

        Ok(run_spf)
    }
}

// ===== impl State =====

impl ToYang for fsm::State {
    fn to_yang(&self) -> Cow<'static, str> {
        match self {
            fsm::State::Quiet => "quiet".into(),
            fsm::State::ShortWait => "short-wait".into(),
            fsm::State::LongWait => "long-wait".into(),
        }
    }
}
