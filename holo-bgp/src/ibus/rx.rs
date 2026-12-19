//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use holo_utils::bgp::RouteType;
use holo_utils::ip::IpNetworkExt;
use holo_utils::protocol::Protocol;
use holo_utils::southbound::{
    AddressMsg, InterfaceFlags, InterfaceUpdateMsg, RouteKeyMsg, RouteMsg,
};
use ipnetwork::IpNetwork;

use crate::af::{AddressFamily, Ipv4Unicast, Ipv6Unicast};
use crate::debug::Debug;
use crate::instance::{Instance, InstanceUpView};
use crate::neighbor::fsm;
use crate::policy::RoutePolicyInfo;
use crate::rib::RouteOrigin;
use crate::tasks::messages::output::PolicyApplyMsg;

// ===== global functions =====

pub(crate) fn process_router_id_update(
    instance: &mut Instance,
    router_id: Option<Ipv4Addr>,
) {
    instance.system.router_id = router_id;
    instance.update();
}

pub(crate) fn process_nht_update(
    instance: &mut Instance,
    addr: IpAddr,
    metric: Option<u32>,
) {
    let Some((mut instance, _)) = instance.as_up() else {
        return;
    };

    if instance.config.trace_opts.nht {
        Debug::NhtUpdate(addr, metric).log();
    }

    process_nht_update_af::<Ipv4Unicast>(&mut instance, addr, metric);
    process_nht_update_af::<Ipv6Unicast>(&mut instance, addr, metric);
}

pub(crate) fn process_iface_update(
    instance: &mut Instance,
    msg: InterfaceUpdateMsg,
) {
    let operative = msg.flags.contains(InterfaceFlags::OPERATIVE);
    let iface = instance.system.interfaces.entry(msg.ifname).or_default();
    iface.ifindex = msg.ifindex;
    let was_operative = std::mem::replace(&mut iface.operative, operative);
    if was_operative && !operative {
        let subnets = iface.addresses.iter().copied().collect::<Vec<_>>();
        fast_external_failover(instance, &subnets);
    }
    refresh_peer_interfaces(instance);
}

pub(crate) fn process_iface_del(instance: &mut Instance, ifname: String) {
    if let Some(iface) = instance.system.interfaces.remove(&ifname)
        && iface.operative
    {
        let subnets = iface.addresses.into_iter().collect::<Vec<_>>();
        fast_external_failover(instance, &subnets);
    }
    refresh_peer_interfaces(instance);
}

pub(crate) fn process_addr_add(instance: &mut Instance, msg: AddressMsg) {
    if let Some(iface) = instance.system.interfaces.get_mut(&msg.ifname) {
        iface.addresses.insert(msg.addr);
    }
    refresh_peer_interfaces(instance);
}

pub(crate) fn process_addr_del(instance: &mut Instance, msg: AddressMsg) {
    if let Some(iface) = instance.system.interfaces.get_mut(&msg.ifname)
        && iface.addresses.remove(&msg.addr)
        && iface.operative
    {
        fast_external_failover(instance, &[msg.addr]);
        refresh_peer_interfaces(instance);
    }
}

pub(crate) fn process_route_add(instance: &mut Instance, msg: RouteMsg) {
    if !msg.prefix.is_routable() {
        return;
    }

    let Some((mut instance, _)) = instance.as_up() else {
        return;
    };

    match msg.prefix {
        IpNetwork::V4(..) => {
            process_route_add_af::<Ipv4Unicast>(&mut instance, msg);
        }
        IpNetwork::V6(..) => {
            process_route_add_af::<Ipv6Unicast>(&mut instance, msg);
        }
    }
}

pub(crate) fn process_route_del(instance: &mut Instance, msg: RouteKeyMsg) {
    if !msg.prefix.is_routable() {
        return;
    }

    let Some((mut instance, _)) = instance.as_up() else {
        return;
    };

    let proto = msg.protocol;
    match msg.prefix {
        IpNetwork::V4(prefix) => {
            process_route_del_af::<Ipv4Unicast>(&mut instance, prefix, proto);
        }
        IpNetwork::V6(prefix) => {
            process_route_del_af::<Ipv6Unicast>(&mut instance, prefix, proto);
        }
    }
}

// ===== helper functions =====

// Updates the interface shared with each established neighbor, after an
// interface or address change. The IPv6 routes received from the neighbors
// whose interface changed are then reevaluated.
fn refresh_peer_interfaces(instance: &mut Instance) {
    let Some((instance, neighbors)) = instance.as_up() else {
        return;
    };

    // Update the interface of each established neighbor, keeping track of
    // the neighbors whose interface changed.
    let mut changed = BTreeSet::new();
    for nbr in neighbors
        .values_mut()
        .filter(|n| n.state == fsm::State::Established)
    {
        let ifindex = nbr
            .conn_info
            .as_ref()
            .and_then(|conn| instance.system.peer_ifindex(conn));
        if nbr.ifindex != ifindex {
            nbr.ifindex = ifindex;
            changed.insert(nbr.index);
        }
    }
    if changed.is_empty() {
        return;
    }

    // Reevaluate the IPv6 routes received from those neighbors, as they
    // might use link-local next hops, which are installed on the interface
    // of the neighbor.
    let table = &mut instance.state.rib.tables.ipv6_unicast;
    table.queued_prefixes.extend(
        table
            .prefixes
            .iter()
            .filter(|(_, dest)| {
                dest.adj_rib.iter().any(|(index, adj_rib)| {
                    changed.contains(index) && adj_rib.in_post().is_some()
                })
            })
            .map(|(prefix, _)| prefix),
    );
    instance.state.schedule_decision_process(instance.tx);
}

// Brings down the sessions of the directly connected external neighbors that
// the given subnets reached, now that they are gone, and that no other
// operational interface reaches either. Their sessions would otherwise stay
// up until the hold timer expired, with nothing getting through.
fn fast_external_failover(instance: &mut Instance, subnets: &[IpNetwork]) {
    let Some((mut instance, neighbors)) = instance.as_up() else {
        return;
    };

    for nbr in neighbors
        .values_mut()
        .filter(|nbr| nbr.is_directly_connected_external())
        .filter(|nbr| {
            matches!(
                nbr.state,
                fsm::State::OpenSent
                    | fsm::State::OpenConfirm
                    | fsm::State::Established
            )
        })
        .filter(|nbr| {
            subnets
                .iter()
                .any(|subnet| subnet.contains(nbr.remote_addr))
        })
        .filter(|nbr| !instance.system.is_connected(nbr.remote_addr))
    {
        Debug::NbrFastExternalFailover(&nbr.remote_addr).log();
        nbr.fsm_event(&mut instance, fsm::Event::ConnFail);
    }
}

fn process_nht_update_af<A>(
    instance: &mut InstanceUpView<'_>,
    addr: IpAddr,
    metric: Option<u32>,
) where
    A: AddressFamily,
{
    let table = A::table(&mut instance.state.rib.tables);
    if let Some(nht) = table.nht.get_mut(&addr) {
        nht.metric = metric;
        table.queued_prefixes.extend(nht.prefixes.keys());
        table.updated_nexthops.insert(addr);
        instance.state.schedule_decision_process(instance.tx);
    }
}

// True when routes of `protocol` pass the redistribution gate for this
// address family. Kernel-sourced routes additionally pass while any
// kernel-table RIB is configured as a direct source: the notifications
// carry no RIB identity, so a non-empty `kernel_ribs` set is the gate
// (kept separate from the `redistribution` map so plain and RIB-scoped
// kernel entries never overwrite or orphan each other).
fn redistribution_enabled<A: AddressFamily>(
    instance: &InstanceUpView<'_>,
    protocol: Protocol,
) -> bool {
    let Some(afi_safi) = instance.config.afi_safi.get(&A::AFI_SAFI) else {
        return false;
    };
    afi_safi.redistribution.contains_key(&protocol)
        || (protocol == Protocol::KERNEL && !afi_safi.kernel_ribs.is_empty())
}

fn process_route_add_af<A>(instance: &mut InstanceUpView<'_>, msg: RouteMsg)
where
    A: AddressFamily,
{
    // Check if redistribution is enabled for this address family and route
    // protocol.
    if !redistribution_enabled::<A>(instance, msg.protocol) {
        return;
    }

    // Get policy configuration for the address family.
    let apply_policy_cfg = &instance
        .config
        .afi_safi
        .get(&A::AFI_SAFI)
        .map(|afi_safi| &afi_safi.apply_policy)
        .unwrap_or(&instance.config.apply_policy);

    // Enqueue import policy application.
    let msg = PolicyApplyMsg::Redistribute {
        afi_safi: A::AFI_SAFI,
        prefix: msg.prefix,
        route: RoutePolicyInfo::new(
            RouteOrigin::Protocol(msg.protocol),
            RouteType::Internal,
            msg.tag,
            Some(msg.opaque_attrs),
            Default::default(),
        ),
        policies: apply_policy_cfg
            .import_policy
            .iter()
            .map(|policy| instance.shared.policies.get(policy).unwrap().clone())
            .collect(),
        match_sets: instance.shared.policy_match_sets.clone(),
        default_policy: apply_policy_cfg.default_import_policy,
    };
    instance.state.policy_apply_tasks.enqueue(msg);
}

fn process_route_del_af<A>(
    instance: &mut InstanceUpView<'_>,
    prefix: A::IpNetwork,
    protocol: Protocol,
) where
    A: AddressFamily,
{
    // Get prefix RIB entry.
    let rib = &mut instance.state.rib;
    let table = A::table(&mut rib.tables);
    let dest = table.prefixes.entry(prefix).or_default();

    // Remove redistributed route, but only when the slot is actually held
    // by the withdrawing protocol: a KERNEL withdrawal must not clear a
    // STATIC route (and vice versa). Deliberately no redistribution-config
    // gate here: withdrawals from the routing master arrive while (or
    // after) the configuration that created the subscription is being
    // removed (REPLACE ordering), and the route must still leave the
    // Loc-RIB.
    match &dest.redistribute {
        Some(redistribute) if matches!(redistribute.origin, RouteOrigin::Protocol(source) if source == protocol) =>
        {
            dest.redistribute = None;
        }
        _ => return,
    }

    // Enqueue prefix and schedule the BGP Decision Process.
    table.queued_prefixes.insert(prefix);
    instance.state.schedule_decision_process(instance.tx);
}
