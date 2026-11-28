//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::borrow::Cow;
use std::net::IpAddr;

use derive_new::new;
use enum_as_inner::EnumAsInner;
use holo_northbound::NbDaemonSender;
use holo_northbound::state::{
    ListIterator, Provider, YangContainer, YangList, YangOps,
};
use holo_utils::bier::{BfrId, Bsl};
use holo_utils::ip::JointPrefixMapExt;
use holo_utils::mpls::Label;
use holo_utils::protocol::Protocol;
use holo_utils::southbound::{Nexthop, RouteKind};
use ipnetwork::{Ipv4Network, Ipv6Network};

use crate::northbound::configuration::NexthopSpecial;
use crate::northbound::yang_gen::{self, routing};
use crate::rib::{NhtEntry, Route, RouteFlags};
use crate::{InstanceId, Master};

impl Provider for Master {
    type ListEntry<'a> = yang_gen::ops::ListEntry<'a>;
    const YANG_OPS: YangOps<Self> = yang_gen::ops::YANG_OPS_STATE;

    fn top_level_node(&self) -> String {
        "/ietf-routing:routing".to_owned()
    }
}

#[derive(Debug)]
#[derive(new)]
pub struct ProtocolInstance<'a> {
    id: &'a InstanceId,
    nb_tx: &'a NbDaemonSender,
}

#[derive(Debug)]
pub enum RibAddressFamily {
    Ipv4,
    Ipv6,
    Mpls,
    // Custom RIB bound to a kernel routing table (name of the RIB).
    Custom(String),
}

#[derive(Debug)]
#[derive(EnumAsInner, new)]
pub enum RouteDestination {
    Ipv4(Ipv4Network),
    Ipv6(Ipv6Network),
    Label(Label),
}

// What a recursive nexthop resolved to.
#[derive(Debug)]
pub enum ResolvedNexthop<'a> {
    Nexthop(&'a Nexthop),
    Special(NexthopSpecial),
}

// ===== YANG impls =====

impl<'a> YangList<'a, Master> for routing::control_plane_protocols::control_plane_protocol::ControlPlaneProtocol<'a> {
    type ParentListEntry = ();
    type ListEntry = ProtocolInstance<'a>;

    fn iter(master: &'a Master, _: &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let iter = master.instances.iter().map(|(instance_id, instance)| ProtocolInstance::new(instance_id, &instance.nb_tx));
        Some(iter)
    }

    fn new(_master: &'a Master, instance: &Self::ListEntry) -> Self {
        Self {
            r#type: instance.id.protocol,
            name: Cow::Borrowed(&instance.id.name),
        }
    }

    fn child_task(instance: &Self::ListEntry, module_name: &str) -> Option<NbDaemonSender> {
        match (module_name, instance.id.protocol) {
            ("ietf-bfd", Protocol::BFD)
            | ("ietf-bgp", Protocol::BGP)
            | ("ietf-igmp-mld", Protocol::IGMP)
            | ("ietf-isis", Protocol::ISIS)
            | ("ietf-mpls-ldp", Protocol::LDP)
            | ("ietf-ospf", Protocol::OSPFV2 | Protocol::OSPFV3)
            | ("ietf-rip", Protocol::RIPV2 | Protocol::RIPNG) => Some(instance.nb_tx.clone()),
            _ => None,
        }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::Rib<'a> {
    type ParentListEntry = ();
    type ListEntry = RibAddressFamily;

    fn iter(
        master: &'a Master,
        _: &Self::ParentListEntry,
    ) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let iter = [
            RibAddressFamily::Ipv4,
            RibAddressFamily::Ipv6,
            RibAddressFamily::Mpls,
        ]
        .into_iter()
        // Skip routing tables that have no routes.
        .filter(|af| match af {
            RibAddressFamily::Ipv4 => {
                master.rib.ip.ipv4().iter().any(|(_, routes)| {
                    routes
                        .iter()
                        .any(|route| !route.flags.contains(RouteFlags::REMOVED))
                })
            }
            RibAddressFamily::Ipv6 => {
                master.rib.ip.ipv6().iter().any(|(_, routes)| {
                    routes
                        .iter()
                        .any(|route| !route.flags.contains(RouteFlags::REMOVED))
                })
            }
            RibAddressFamily::Mpls => master
                .rib
                .mpls
                .values()
                .any(|route| !route.flags.contains(RouteFlags::REMOVED)),
            RibAddressFamily::Custom(_) => false,
        })
        .collect::<Vec<_>>();
        // Custom RIBs bound to kernel tables are always shown.
        let iter = iter.into_iter().chain(
            master
                .kernel_ribs
                .keys()
                .cloned()
                .map(RibAddressFamily::Custom),
        );
        Some(iter)
    }

    fn new(_master: &'a Master, rib: &Self::ListEntry) -> Self {
        let name = match rib {
            RibAddressFamily::Ipv4 => Cow::Borrowed("ipv4"),
            RibAddressFamily::Ipv6 => Cow::Borrowed("ipv6"),
            RibAddressFamily::Mpls => Cow::Borrowed("mpls"),
            RibAddressFamily::Custom(name) => Cow::Owned(name.clone()),
        };
        Self { name }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::Route<'a> {
    type ParentListEntry = RibAddressFamily;
    type ListEntry = (RouteDestination, &'a Route);

    fn iter(
        master: &'a Master,
        af: &Self::ParentListEntry,
    ) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let iter: Box<dyn Iterator<Item = Self::ListEntry> + 'a> = match af {
            RibAddressFamily::Ipv4 => {
                let iter =
                    master.rib.ip.ipv4().iter().flat_map(|(dest, routes)| {
                        routes
                            .iter()
                            .filter(|route| {
                                !route.flags.contains(RouteFlags::REMOVED)
                            })
                            .map(move |route| {
                                let dest = RouteDestination::new_ipv4(dest);
                                (dest, route)
                            })
                    });
                Box::new(iter)
            }
            RibAddressFamily::Ipv6 => {
                let iter =
                    master.rib.ip.ipv6().iter().flat_map(|(dest, routes)| {
                        routes
                            .iter()
                            .filter(|route| {
                                !route.flags.contains(RouteFlags::REMOVED)
                            })
                            .map(move |route| {
                                let dest = RouteDestination::new_ipv6(dest);
                                (dest, route)
                            })
                    });
                Box::new(iter)
            }
            RibAddressFamily::Mpls => {
                let iter = master
                    .rib
                    .mpls
                    .iter()
                    .filter(|(_, route)| {
                        !route.flags.contains(RouteFlags::REMOVED)
                    })
                    .map(|(dest, route)| {
                        let dest = RouteDestination::new_label(*dest);
                        (dest, route)
                    });
                Box::new(iter)
            }
            RibAddressFamily::Custom(name) => {
                let iter =
                    master.kernel_ribs.get(name).into_iter().flat_map(|rib| {
                        rib.routes.iter().map(|(prefix, route)| {
                            let dest = match prefix {
                                ipnetwork::IpNetwork::V4(v4) => {
                                    RouteDestination::new_ipv4(*v4)
                                }
                                ipnetwork::IpNetwork::V6(v6) => {
                                    RouteDestination::new_ipv6(*v6)
                                }
                            };
                            (dest, route)
                        })
                    });
                Box::new(iter)
            }
        };
        Some(iter)
    }

    fn new(_master: &'a Master, (dest, route): &Self::ListEntry) -> Self {
        // TODO: multiple unimplemented fields.
        Self {
            route_preference: (!dest.is_label()).then_some(route.distance),
            source_protocol: (!dest.is_label()).then_some(route.protocol),
            active: route.flags.contains(RouteFlags::ACTIVE).then_some(()),
            last_updated: Some(route.last_updated),
            v4ur_destination_prefix: dest.as_ipv4().copied(),
            v6ur_destination_prefix: dest.as_ipv6().copied(),
            mpls_enabled: None,
            mpls_local_label: None,
            mpls_destination_prefix: dest.as_label().copied(),
            route_context: None,
            ospf_metric: matches!(
                route.protocol,
                Protocol::OSPFV2 | Protocol::OSPFV3
            )
            .then_some(route.metric),
            ospf_tag: if matches!(
                route.protocol,
                Protocol::OSPFV2 | Protocol::OSPFV3
            ) {
                route.tag
            } else {
                None
            },
            ospf_route_type: route.opaque_attrs.as_ospf().copied(),
            isis_metric: (route.protocol == Protocol::ISIS)
                .then_some(route.metric),
            isis_tag: None,
            isis_route_type: route.opaque_attrs.as_isis().copied(),
        }
    }
}

impl<'a> YangContainer<'a, Master>
    for routing::ribs::rib::routes::route::next_hop::NextHop<'a>
{
    type ParentListEntry = (RouteDestination, &'a Route);

    fn new(
        master: &'a Master,
        (_, route): &Self::ParentListEntry,
    ) -> Option<Self> {
        let mut outgoing_interface = None;
        let mut v4ur_next_hop_address = None;
        let mut v6ur_next_hop_address = None;
        let mut special_next_hop = None;

        // Routes that discard traffic have no nexthops, except those whose
        // recursive nexthops resolved through such a route. Those keep their
        // nexthops, with the special nexthop shown as what they resolved to.
        match route.nexthops.len() {
            0 => special_next_hop = nexthop_special(route.kind),
            1 => {
                let nexthop = route.nexthops.first().unwrap();
                match nexthop {
                    Nexthop::Address { ifindex, addr, .. } => {
                        if let Some(iface) =
                            master.interfaces.get_by_ifindex(*ifindex)
                        {
                            outgoing_interface =
                                Some(Cow::Borrowed(iface.name.as_str()));
                        }
                        match addr {
                            IpAddr::V4(addr) => {
                                v4ur_next_hop_address = Some(*addr)
                            }
                            IpAddr::V6(addr) => {
                                v6ur_next_hop_address = Some(*addr)
                            }
                        }
                    }
                    Nexthop::Interface { ifindex } => {
                        if let Some(iface) =
                            master.interfaces.get_by_ifindex(*ifindex)
                        {
                            outgoing_interface =
                                Some(Cow::Borrowed(&iface.name));
                        }
                    }
                    Nexthop::Recursive { addr, .. } => match addr {
                        IpAddr::V4(addr) => v4ur_next_hop_address = Some(*addr),
                        IpAddr::V6(addr) => v6ur_next_hop_address = Some(*addr),
                    },
                }
            }
            _ => (),
        }

        Some(Self {
            outgoing_interface,
            v4ur_next_hop_address,
            v6ur_next_hop_address,
            special_next_hop,
        })
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::next_hop::mpls_label_stack::entry::Entry {
    type ParentListEntry = (RouteDestination, &'a Route);
    type ListEntry = (usize, &'a Label);

    fn iter(_master: &'a Master, (_, route): &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        if route.nexthops.len() == 1 {
            let nexthop = route.nexthops.first().unwrap();
            if let Nexthop::Address {
                labels, ..
            } = nexthop
            {
                let iter = labels.iter().enumerate();
                return Some(iter);
            }
        }

        None
    }

    fn new(_master: &'a Master, (id, label): &Self::ListEntry) -> Self {
        Self {
            id: *id as u8,
            label: Some(**label),
        }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::next_hop::resolved_next_hop::ResolvedNextHop<'a> {
    type ParentListEntry = (RouteDestination, &'a Route);
    type ListEntry = ResolvedNexthop<'a>;

    fn iter(_master: &'a Master, (_, route): &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        if route.nexthops.len() == 1
            && let Nexthop::Recursive {
                resolved, ..
            } = route.nexthops.first().unwrap()
        {
            Some(resolved_nexthops(route, resolved))
        } else {
            None
        }
    }

    fn new(master: &'a Master, nexthop: &Self::ListEntry) -> Self {
        let (outgoing_interface, address, special_next_hop) = resolved_nexthop_attrs(master, nexthop);
        Self {
            outgoing_interface,
            address,
            special_next_hop,
        }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::next_hop::resolved_next_hop::mpls_label_stack::entry::Entry {
    type ParentListEntry = ResolvedNexthop<'a>;
    type ListEntry = (usize, &'a Label);

    fn iter(_master: &'a Master, nexthop: &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        if let ResolvedNexthop::Nexthop(Nexthop::Address {
            labels, ..
        }) = nexthop
        {
            let iter = labels.iter().enumerate();
            Some(iter)
        } else {
            None
        }
    }

    fn new(_master: &'a Master, (id, label): &Self::ListEntry) -> Self {
        Self {
            id: *id as u8,
            label: Some(**label),
        }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::next_hop::next_hop_list::next_hop::NextHop<'a> {
    type ParentListEntry = (RouteDestination, &'a Route);
    type ListEntry = (&'a Route, &'a Nexthop);

    fn iter(_master: &'a Master, &(_, route): &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        if route.nexthops.len() > 1 {
            let iter = route.nexthops.iter().map(move |nexthop| (route, nexthop));
            Some(iter)
        } else {
            None
        }
    }

    fn new(master: &'a Master, (_, nexthop): &Self::ListEntry) -> Self {
        let outgoing_interface = if let Nexthop::Address {
            ifindex, ..
        }
        | Nexthop::Interface {
            ifindex,
        } = nexthop
        {
            master.interfaces.get_by_ifindex(*ifindex).map(|iface| Cow::Borrowed(iface.name.as_str()))
        } else {
            None
        };
        let (v4ur_address, v6ur_address) = match nexthop {
            Nexthop::Address {
                addr, ..
            }
            | Nexthop::Recursive {
                addr, ..
            } => match addr {
                IpAddr::V4(addr) => (Some(*addr), None),
                IpAddr::V6(addr) => (None, Some(*addr)),
            },
            _ => (None, None),
        };
        Self {
            outgoing_interface,
            v4ur_address,
            v6ur_address,
        }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::next_hop::next_hop_list::next_hop::mpls_label_stack::entry::Entry {
    type ParentListEntry = (&'a Route, &'a Nexthop);
    type ListEntry = (usize, &'a Label);

    fn iter(_master: &'a Master, (_, nexthop): &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        if let Nexthop::Address {
            labels, ..
        } = nexthop
        {
            let iter = labels.iter().enumerate();
            Some(iter)
        } else {
            None
        }
    }

    fn new(_master: &'a Master, (id, label): &Self::ListEntry) -> Self {
        Self {
            id: *id as u8,
            label: Some(**label),
        }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::next_hop::next_hop_list::next_hop::resolved_next_hop::ResolvedNextHop<'a> {
    type ParentListEntry = (&'a Route, &'a Nexthop);
    type ListEntry = ResolvedNexthop<'a>;

    fn iter(_master: &'a Master, &(route, nexthop): &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        if let Nexthop::Recursive {
            resolved, ..
        } = nexthop
        {
            Some(resolved_nexthops(route, resolved))
        } else {
            None
        }
    }

    fn new(master: &'a Master, nexthop: &Self::ListEntry) -> Self {
        let (outgoing_interface, address, special_next_hop) = resolved_nexthop_attrs(master, nexthop);
        Self {
            outgoing_interface,
            address,
            special_next_hop,
        }
    }
}

impl<'a> YangList<'a, Master> for routing::ribs::rib::routes::route::next_hop::next_hop_list::next_hop::resolved_next_hop::mpls_label_stack::entry::Entry {
    type ParentListEntry = ResolvedNexthop<'a>;
    type ListEntry = (usize, &'a Label);

    fn iter(_master: &'a Master, nexthop: &Self::ParentListEntry) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        if let ResolvedNexthop::Nexthop(Nexthop::Address {
            labels, ..
        }) = nexthop
        {
            let iter = labels.iter().enumerate();
            Some(iter)
        } else {
            None
        }
    }

    fn new(_master: &'a Master, (id, label): &Self::ListEntry) -> Self {
        Self {
            id: *id as u8,
            label: Some(**label),
        }
    }
}

impl<'a> YangList<'a, Master> for routing::birts::birt::Birt {
    type ParentListEntry = ();
    type ListEntry = u8;

    fn iter(
        master: &'a Master,
        _: &Self::ParentListEntry,
    ) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let iter = master
            .birt
            .entries
            .keys()
            .map(|(sd_id, _bfr_id, _bsl)| *sd_id);
        Some(iter)
    }

    fn new(_master: &'a Master, sub_domain_id: &Self::ListEntry) -> Self {
        Self {
            sub_domain_id: *sub_domain_id,
        }
    }
}

impl<'a> YangList<'a, Master> for routing::birts::birt::bfr_id::BfrId {
    type ParentListEntry = u8;
    type ListEntry = BfrId;

    fn iter(
        master: &'a Master,
        &sd_id_arg: &Self::ParentListEntry,
    ) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let iter = master.birt.entries.keys().filter_map(
            move |(sd_id, bfr_id, _bsl)| {
                if *sd_id == sd_id_arg {
                    Some(*bfr_id)
                } else {
                    None
                }
            },
        );
        Some(iter)
    }

    fn new(_master: &'a Master, bfr_id: &Self::ListEntry) -> Self {
        Self { bfr_id: *bfr_id }
    }
}

impl<'a> YangList<'a, Master>
    for routing::birts::birt::bfr_id::birt_entry::BirtEntry
{
    type ParentListEntry = BfrId;
    type ListEntry = (u8, BfrId, Bsl);

    fn iter(
        master: &'a Master,
        &bfr_id_arg: &Self::ParentListEntry,
    ) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let iter = master.birt.entries.keys().filter_map(
            move |(sd_id, bfr_id, bsl)| {
                if *bfr_id == bfr_id_arg {
                    Some((*sd_id, *bfr_id, *bsl))
                } else {
                    None
                }
            },
        );
        Some(iter)
    }

    fn new(master: &'a Master, birt_key: &Self::ListEntry) -> Self {
        let birt_entry = master.birt.entries.get(birt_key).unwrap();
        let bsl = birt_key.2;
        let bfr_prefix = Some(birt_entry.bfr_prefix);
        let bfr_nbr = Some(birt_entry.bfr_nbr);
        Self {
            bsl: bsl.into(),
            bfr_prefix,
            bfr_nbr,
        }
    }
}

impl<'a> YangList<'a, Master>
    for routing::next_hop_tracking::next_hop::NextHop
{
    type ParentListEntry = ();
    type ListEntry = (&'a IpAddr, &'a NhtEntry);

    fn iter(
        master: &'a Master,
        _: &Self::ParentListEntry,
    ) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let mut entries = master.rib.nht.iter().collect::<Vec<_>>();
        entries.sort_by_key(|(addr, _)| *addr);
        Some(entries.into_iter())
    }

    fn new(_master: &'a Master, (addr, _): &Self::ListEntry) -> Self {
        Self { address: **addr }
    }
}

impl<'a> YangContainer<'a, Master>
    for routing::next_hop_tracking::next_hop::resolution::Resolution
{
    type ParentListEntry = (&'a IpAddr, &'a NhtEntry);

    fn new(
        _master: &'a Master,
        (_, nhte): &Self::ParentListEntry,
    ) -> Option<Self> {
        let resolution = nhte.resolution.as_ref()?;
        Some(Self {
            prefix: Some(resolution.prefix),
            protocol: Some(resolution.protocol),
            metric: Some(resolution.metric),
            special_next_hop: nexthop_special(resolution.kind),
        })
    }
}

impl<'a> YangList<'a, Master>
    for routing::next_hop_tracking::next_hop::resolution::next_hop::NextHop<'a>
{
    type ParentListEntry = (&'a IpAddr, &'a NhtEntry);
    type ListEntry = &'a Nexthop;

    fn iter(
        _master: &'a Master,
        &(_, nhte): &Self::ParentListEntry,
    ) -> Option<impl ListIterator<'a, Self::ListEntry>> {
        let resolution = nhte.resolution.as_ref()?;
        // Show recursive nexthops as the nexthops they resolved to.
        let iter =
            resolution
                .nexthops
                .iter()
                .flat_map(|nexthop| match nexthop {
                    Nexthop::Recursive { resolved, .. } => resolved.iter(),
                    _ => std::slice::from_ref(nexthop).iter(),
                });
        Some(iter)
    }

    fn new(master: &'a Master, nexthop: &Self::ListEntry) -> Self {
        let (outgoing_interface, address) = nexthop_attrs(master, nexthop);
        Self {
            outgoing_interface,
            address,
        }
    }
}

// ===== helper functions =====

// Returns the name of the outgoing interface and the address of a nexthop.
fn nexthop_attrs<'a>(
    master: &'a Master,
    nexthop: &Nexthop,
) -> (Option<Cow<'a, str>>, Option<IpAddr>) {
    let (ifindex, address) = match nexthop {
        Nexthop::Address { ifindex, addr, .. } => (Some(*ifindex), Some(*addr)),
        Nexthop::Interface { ifindex } => (Some(*ifindex), None),
        Nexthop::Recursive { addr, .. } => (None, Some(*addr)),
    };
    let outgoing_interface = ifindex
        .and_then(|ifindex| master.interfaces.get_by_ifindex(ifindex))
        .map(|iface| Cow::Borrowed(iface.name.as_str()));
    (outgoing_interface, address)
}

// Returns what a recursive nexthop of the given route resolved to.
//
// Resolving through a route that discards traffic yields no nexthops. A
// route left with nothing else to forward through takes the kind of that
// route, so an empty resolution is shown as the special nexthop of the
// route's own kind.
fn resolved_nexthops<'a>(
    route: &'a Route,
    resolved: &'a [Nexthop],
) -> impl ListIterator<'a, ResolvedNexthop<'a>> {
    let special = if resolved.is_empty() {
        nexthop_special(route.kind)
    } else {
        None
    };
    resolved
        .iter()
        .map(ResolvedNexthop::Nexthop)
        .chain(special.map(ResolvedNexthop::Special))
}

// Returns the name of the outgoing interface, the address and the special
// nexthop of what a recursive nexthop resolved to.
fn resolved_nexthop_attrs<'a>(
    master: &'a Master,
    nexthop: &ResolvedNexthop<'_>,
) -> (Option<Cow<'a, str>>, Option<IpAddr>, Option<NexthopSpecial>) {
    match nexthop {
        ResolvedNexthop::Nexthop(nexthop) => {
            let (outgoing_interface, address) = nexthop_attrs(master, nexthop);
            (outgoing_interface, address, None)
        }
        ResolvedNexthop::Special(special) => (None, None, Some(*special)),
    }
}

// Returns the special nexthop of routes of the given kind.
fn nexthop_special(kind: RouteKind) -> Option<NexthopSpecial> {
    match kind {
        RouteKind::Unicast => None,
        RouteKind::Blackhole => Some(NexthopSpecial::Blackhole),
        RouteKind::Unreachable => Some(NexthopSpecial::Unreachable),
        RouteKind::Prohibit => Some(NexthopSpecial::Prohibit),
    }
}
