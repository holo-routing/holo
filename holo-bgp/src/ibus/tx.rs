//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::net::IpAddr;

use holo_utils::ibus::IbusChannelsTx;
use holo_utils::protocol::Protocol;
use holo_utils::southbound::{
    Nexthop, RouteKeyMsg, RouteKind, RouteMsg, RouteOpaqueAttrs,
};
use ipnetwork::IpNetwork;

use crate::rib::LocalRoute;

// ===== global functions =====

pub(crate) fn router_id_sub(ibus_tx: &IbusChannelsTx) {
    ibus_tx.router_id_sub();
}

pub(crate) fn interface_sub(ibus_tx: &IbusChannelsTx) {
    ibus_tx.interface_sub(None, None);
}

pub(crate) fn route_install(
    ibus_tx: &IbusChannelsTx,
    prefix: impl Into<IpNetwork>,
    route: &LocalRoute,
    distance: u8,
) {
    let kind = if route.attrs.blackhole {
        RouteKind::Blackhole
    } else {
        RouteKind::Unicast
    };

    // Blackholes must not carry forwarding nexthops.
    let nexthops = route
        .nexthops
        .iter()
        .filter(|_| !route.attrs.blackhole)
        .flat_map(|nexthops| nexthops.iter())
        .map(|nexthop| Nexthop::Recursive {
            addr: *nexthop,
            labels: Default::default(),
            resolved: Default::default(),
        })
        .collect::<Vec<_>>();

    // Install route.
    let msg = RouteMsg {
        protocol: Protocol::BGP,
        kind,
        prefix: prefix.into(),
        distance: distance.into(),
        metric: route.attrs.base.value.med.unwrap_or(0),
        tag: None,
        opaque_attrs: RouteOpaqueAttrs::None,
        nexthops,
    };
    ibus_tx.route_ip_add(msg);
}

pub(crate) fn route_uninstall(
    ibus_tx: &IbusChannelsTx,
    prefix: impl Into<IpNetwork>,
) {
    // Uninstall route.
    let msg = RouteKeyMsg {
        protocol: Protocol::BGP,
        prefix: prefix.into(),
    };
    ibus_tx.route_ip_del(msg);
}

pub(crate) fn nexthop_track(ibus_tx: &IbusChannelsTx, addr: IpAddr) {
    ibus_tx.nexthop_track(addr);
}

pub(crate) fn nexthop_untrack(ibus_tx: &IbusChannelsTx, addr: IpAddr) {
    ibus_tx.nexthop_untrack(addr);
}
