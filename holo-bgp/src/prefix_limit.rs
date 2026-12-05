//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::time::Duration;

use holo_utils::bgp::AfiSafi;
use tracing::warn;

use crate::instance::InstanceUpView;
use crate::neighbor::{Neighbor, fsm};
use crate::northbound::configuration::{
    InstanceCfg, PrefixLimitCfg, PrefixLimitIdleTime,
};
use crate::packet::iana::{CeaseSubcode, ErrorCode};
use crate::packet::message::NotificationMsg;
use crate::rib::Rib;
use crate::tasks;

#[derive(Debug, Default)]
pub struct PrefixLimitState {
    pub warning: bool,
    pub exceeded: bool,
}

#[derive(Debug)]
pub(crate) struct PrefixLimitExceeded {
    pub afi_safi: Option<AfiSafi>,
    pub max: u32,
    pub idle_time: Option<PrefixLimitIdleTime>,
}

impl Neighbor {
    // Neighbor-wide limits count both families. Per-family configuration
    // overrides the corresponding global default when it specifies a limit.
    pub(crate) fn check_prefix_limits(
        &mut self,
        config: &InstanceCfg,
        rib: &Rib,
    ) -> Result<(), PrefixLimitExceeded> {
        let v4 = rib
            .tables
            .ipv4_unicast
            .prefix_counters
            .get(&self.index)
            .map_or(0, |c| c.received);
        let v6 = rib
            .tables
            .ipv6_unicast
            .prefix_counters
            .get(&self.index)
            .map_or(0, |c| c.received);
        let limits = [
            (
                None,
                u64::from(v4) + u64::from(v6),
                self.config.prefix_limit,
            ),
            (
                Some(AfiSafi::Ipv4Unicast),
                u64::from(v4),
                self.family_prefix_limit(config, AfiSafi::Ipv4Unicast),
            ),
            (
                Some(AfiSafi::Ipv6Unicast),
                u64::from(v6),
                self.family_prefix_limit(config, AfiSafi::Ipv6Unicast),
            ),
        ];
        for (afi_safi, count, limit) in limits {
            let Some(max) = limit.max_prefixes else {
                self.prefix_limits.remove(&afi_safi);
                continue;
            };
            let state = self.prefix_limits.entry(afi_safi).or_default();
            let warning = limit.warning_threshold_pct.is_some_and(|pct| {
                count * 100 >= u64::from(max) * u64::from(pct)
            });
            let exceeded = count > u64::from(max);
            if warning && !state.warning {
                warn!(neighbor = %self.remote_addr, ?afi_safi, count, max, "BGP prefix-limit warning threshold reached");
            }
            if exceeded && !state.exceeded {
                warn!(neighbor = %self.remote_addr, ?afi_safi, count, max, "BGP maximum-prefix limit exceeded");
            }
            state.warning = warning;
            state.exceeded = exceeded;
            if exceeded && limit.teardown {
                return Err(PrefixLimitExceeded {
                    afi_safi,
                    max,
                    idle_time: limit.idle_time,
                });
            }
        }
        Ok(())
    }

    fn family_prefix_limit(
        &self,
        config: &InstanceCfg,
        afi_safi: AfiSafi,
    ) -> PrefixLimitCfg {
        self.config
            .afi_safi
            .get(&afi_safi)
            .map(|af| af.prefix_limit)
            .filter(|limit| limit.max_prefixes.is_some())
            .or_else(|| {
                config.afi_safi.get(&afi_safi).map(|af| af.prefix_limit)
            })
            .unwrap_or_default()
    }

    pub(crate) fn stop_prefix_limit(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        exceeded: PrefixLimitExceeded,
    ) {
        let mut msg = NotificationMsg::new(
            ErrorCode::Cease,
            CeaseSubcode::MaximumNumberofPrefixesReached,
        );
        // RFC 4486 section 4: optional AFI/SAFI and upper-bound data.
        if let Some(afi_safi) = exceeded.afi_safi {
            let afi: u16 = match afi_safi {
                AfiSafi::Ipv4Unicast => 1,
                AfiSafi::Ipv6Unicast => 2,
            };
            let mut data = afi.to_be_bytes().to_vec();
            data.push(1);
            data.extend(exceeded.max.to_be_bytes());
            msg.data = data;
        }
        self.prefix_limit_restart = None;
        self.prefix_limit_idle = true;
        self.fsm_event(instance, fsm::Event::Stop(Some(msg)));
        // Without an explicit restart interval, hold until manually reset.
        if let Some(PrefixLimitIdleTime::Seconds(seconds)) = exceeded.idle_time
        {
            self.prefix_limit_restart = Some(
                tokio::time::Instant::now()
                    + Duration::from_secs(seconds.into()),
            );
            self.tasks.autostart = Some(tasks::nbr_timer(
                self,
                fsm::Timer::PrefixLimitRestart,
                seconds,
                &instance.tx.protocol_input.nbr_timer,
            ));
        }
    }

    pub(crate) fn reset_prefix_limit(&mut self) {
        if self.prefix_limit_idle {
            self.tasks.autostart = None;
        }
        self.prefix_limit_idle = false;
        self.prefix_limit_restart = None;
        self.prefix_limits.clear();
    }
}

#[cfg(test)]
mod tests;
