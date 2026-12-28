//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_northbound::state::{Provider, YangContainer, YangOps};

use crate::Master;
use crate::northbound::yang_gen;

impl Provider for Master {
    type ListEntry<'a> = yang_gen::ops::ListEntry<'a>;
    const YANG_OPS: YangOps<Self> = yang_gen::ops::YANG_OPS_STATE;

    fn top_level_node(&self) -> String {
        "/ietf-routing-policy:routing-policy".to_owned()
    }
}

impl<'a> YangContainer<'a, Master> for yang_gen::routing_policy::rpki::status::Status {
    type ParentListEntry = ();
    fn new(master: &'a Master, _: &()) -> Option<Self> {
        if master.caches.config.is_empty() {
            return None;
        }
        let active = master.caches.active.as_ref();
        Some(Self {
            available: Some(active.is_some()),
            active_address: active.map(|(addr, _)| addr.ip()),
            active_port: active.map(|(addr, _)| addr.port()),
            serial: active.map(|(_, s)| s.serial),
            last_sync: active.map(|(_, s)| s.last_sync),
            expires: active.map(|(_, s)| s.expires),
            ipv4_payloads: active.map(|(_, s)| s.table.ipv4_count),
            ipv6_payloads: active.map(|(_, s)| s.table.ipv6_count),
        })
    }
}
