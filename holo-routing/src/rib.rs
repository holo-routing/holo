//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::{BTreeMap, BTreeSet, HashMap, hash_map};
use std::net::IpAddr;
use std::sync::Arc;

use bitflags::bitflags;
use chrono::{DateTime, Utc};
use derive_new::new;
use holo_utils::ibus::{IbusClient, IbusClientId, IbusSender};
use holo_utils::ip::{AddressFamily, IpAddrExt, IpNetworkKind};
use holo_utils::mpls::Label;
use holo_utils::protocol::{InstanceId, Protocol};
use holo_utils::southbound::{
    LabelInstallMsg, LabelUninstallMsg, Nexthop, RedistributionSource,
    RouteKeyMsg, RouteKind, RouteMsg, RouteOpaqueAttrs,
};
use ipnetwork::IpNetwork;
use prefix_trie::joint::map::JointPrefixMap;
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, warn};

use crate::dataplane::Dataplane;
use crate::ibus;
use crate::interface::Interfaces;

#[derive(Debug)]
pub struct Rib {
    pub ip: JointPrefixMap<IpNetwork, Vec<Route>>,
    pub mpls: BTreeMap<Label, Route>,
    // FTN (FEC-to-NHLFE map, RFC 3031): by IP prefix, the label of the MPLS
    // route whose outgoing labels the prefix's traffic takes.
    pub ftn: HashMap<IpNetwork, Label>,
    pub nht: HashMap<IpAddr, NhtEntry>,
    pub ip_update_queue: BTreeSet<IpNetwork>,
    pub mpls_update_queue: BTreeSet<Label>,
    pub update_queue_tx: UnboundedSender<()>,
    pub subscriptions: HashMap<usize, RedistributeSub>,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub owner: RouteOwner,
    pub kind: RouteKind,
    pub distance: u32,
    pub metric: u32,
    pub tag: Option<u32>,
    pub opaque_attrs: RouteOpaqueAttrs,
    pub nexthops: Box<[Nexthop]>,
    // Nexthops as the owner installed them, kept aside while `nexthops` has
    // the FTN labels applied.
    pub owner_nexthops: Option<Box<[Nexthop]>>,
    pub last_updated: DateTime<Utc>,
    pub flags: RouteFlags,
}

// Where a route comes from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteOwner {
    Connected,
    Static,
    Instance {
        id: Arc<InstanceId>,
        client_id: IbusClientId,
    },
}

bitflags! {
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct RouteFlags: u8 {
        const ACTIVE = 0x01;
        const REMOVED = 0x02;
    }
}

#[derive(Clone, Debug, Default)]
pub struct NhtEntry {
    pub resolution: Option<NhtResolution>,
    pub subscriptions: HashMap<usize, IbusSender>,
}

// Attributes of the route a tracked nexthop address resolves through.
#[derive(Clone, Debug)]
pub struct NhtResolution {
    pub prefix: IpNetwork,
    pub protocol: Protocol,
    pub kind: RouteKind,
    pub metric: u32,
    pub nexthops: Box<[Nexthop]>,
}

#[derive(Debug)]
#[derive(new)]
pub struct RedistributeSub {
    pub sources: BTreeSet<(AddressFamily, RedistributionSource)>,
    pub tx: IbusSender,
}

// ===== impl Rib =====

impl Rib {
    pub(crate) fn new(update_queue_tx: UnboundedSender<()>) -> Self {
        Self {
            ip: Default::default(),
            mpls: Default::default(),
            ftn: Default::default(),
            nht: Default::default(),
            ip_update_queue: Default::default(),
            mpls_update_queue: Default::default(),
            update_queue_tx,
            subscriptions: Default::default(),
        }
    }

    // Adds IP route to the RIB.
    pub(crate) fn ip_route_add(&mut self, msg: RouteMsg, owner: RouteOwner) {
        let (nexthops, resolving_kind) =
            self.resolve_nexthops(Some(msg.prefix), msg.nexthops);

        // A unicast route left with nothing to forward through, as its
        // nexthops resolved through a route that discards traffic, discards
        // it too. Remote triggered black hole filtering relies on this.
        let kind = if msg.kind == RouteKind::Unicast
            && !has_forwarding_nexthop(&nexthops)
        {
            resolving_kind
        } else {
            msg.kind
        };

        let rib_prefix = self.ip.entry(msg.prefix).or_default();

        // Find the owner's existing route to the prefix, if any.
        //
        // The protocol can't identify it, as other instances of the same
        // protocol can have a route to the prefix too. Neither can the
        // distance, as it can change between updates, like when the best BGP
        // path moves from an external peer to an internal one.
        match rib_prefix.iter_mut().find(|route| route.owner == owner) {
            Some(route) => {
                // Update the existing IP route with the new information.
                route.kind = kind;
                route.distance = msg.distance;
                route.metric = msg.metric;
                route.tag = msg.tag;
                route.opaque_attrs = msg.opaque_attrs;
                route.nexthops = nexthops;
                route.owner_nexthops = None;
                route.last_updated = Utc::now();
                route.flags.remove(RouteFlags::REMOVED);
            }
            None => {
                rib_prefix.push(Route::new(
                    owner,
                    kind,
                    msg.distance,
                    msg.metric,
                    msg.tag,
                    msg.opaque_attrs,
                    nexthops,
                ));
            }
        }

        // Add IP route to the update queue.
        self.ip_update_queue_add(msg.prefix);
    }

    // Removes IP route from the RIB.
    pub(crate) fn ip_route_del(&mut self, msg: RouteKeyMsg, owner: RouteOwner) {
        let Some(rib_prefix) = self.ip.get_mut(&msg.prefix) else {
            return;
        };

        // Find IP route entry from the same owner.
        if let Some(route) =
            rib_prefix.iter_mut().find(|route| route.owner == owner)
        {
            // Mark IP route as removed.
            route.flags.insert(RouteFlags::REMOVED);

            // Add IP route to the update queue.
            self.ip_update_queue_add(msg.prefix);
        }
    }

    // Adds the connected route of the given prefix through the given
    // interface.
    //
    // Several interfaces can have an address in the same prefix. This happens
    // with IPv6 link-local addresses, and with unnumbered interfaces that
    // borrow the loopback address. Each interface gets its own route to the
    // prefix, and these routes are all active at the same time.
    pub(crate) fn connected_route_add(
        &mut self,
        prefix: IpNetwork,
        ifindex: u32,
    ) {
        let rib_prefix = self.ip.entry(prefix).or_default();
        match rib_prefix
            .iter_mut()
            .find(|route| route.is_connected_via(ifindex))
        {
            // Keep the existing route, in case it was about to be removed.
            Some(route) => route.flags.remove(RouteFlags::REMOVED),
            None => {
                rib_prefix.push(Route::new(
                    RouteOwner::Connected,
                    RouteKind::Unicast,
                    0,
                    0,
                    None,
                    RouteOpaqueAttrs::None,
                    [Nexthop::Interface { ifindex }].into(),
                ));
            }
        }

        // Add IP route to the update queue.
        self.ip_update_queue_add(prefix);
    }

    // Removes the connected route of the given prefix through the given
    // interface.
    pub(crate) fn connected_route_del(
        &mut self,
        prefix: IpNetwork,
        ifindex: u32,
    ) {
        let Some(rib_prefix) = self.ip.get_mut(&prefix) else {
            return;
        };

        if let Some(route) = rib_prefix
            .iter_mut()
            .find(|route| route.is_connected_via(ifindex))
        {
            // Mark IP route as removed.
            route.flags.insert(RouteFlags::REMOVED);

            // Add IP route to the update queue.
            self.ip_update_queue_add(prefix);
        }
    }

    // Adds MPLS route to the RIB, replacing the one with the same label, if
    // any.
    pub(crate) fn mpls_route_add(
        &mut self,
        msg: LabelInstallMsg,
        owner: RouteOwner,
    ) {
        // MPLS routes are always unicast, so the resolving kind goes unused.
        let (nexthops, _) = self.resolve_nexthops(None, msg.nexthops);
        let route = Route::new(
            owner,
            RouteKind::Unicast,
            0,
            0,
            None,
            RouteOpaqueAttrs::None,
            nexthops,
        );
        self.mpls.insert(msg.label, route);

        // Add MPLS route to the update queue.
        self.mpls_update_queue_add(msg.label);

        // Point the prefix's FTN entry to this MPLS route, and install the
        // prefix's route again with the new labels.
        if let Some(prefix) = msg.prefix {
            self.ftn.insert(prefix, msg.label);
            self.ip_update_queue_add(prefix);
        }
    }

    // Removes MPLS route from the RIB.
    pub(crate) fn mpls_route_del(
        &mut self,
        msg: LabelUninstallMsg,
        owner: RouteOwner,
    ) {
        // Find MPLS route entry.
        let Some(route) = self.mpls.get_mut(&msg.label) else {
            return;
        };
        if route.owner != owner {
            return;
        }

        // Mark MPLS route as removed.
        route.flags.insert(RouteFlags::REMOVED);

        // Add MPLS route to the update queue.
        self.mpls_update_queue_add(msg.label);

        // Remove the prefix's FTN entry if it still points to this MPLS route,
        // and install the prefix's route again without the labels.
        if let Some(prefix) = msg.prefix
            && self.ftn.get(&prefix) == Some(&msg.label)
        {
            self.ftn.remove(&prefix);
            self.ip_update_queue_add(prefix);
        }
    }

    // Nexthop tracking registration.
    pub(crate) fn nht_add(&mut self, client: IbusClient, addr: IpAddr) {
        debug!(%addr, "nexthop tracking add");
        let resolution = self.nht_evaluate(&addr);
        let nhte = self.nht.entry(addr).or_default();
        nhte.resolution = resolution;
        nhte.subscriptions.insert(client.id, client.tx);
        ibus::notify_nht_update(addr, nhte);
    }

    // Nexthop tracking unregistration.
    pub(crate) fn nht_del(&mut self, id: IbusClientId, addr: IpAddr) {
        debug!(%addr, "nexthop tracking delete");
        if let hash_map::Entry::Occupied(mut o) = self.nht.entry(addr) {
            let nhte = o.get_mut();
            nhte.subscriptions.remove(&id);
            if nhte.subscriptions.is_empty() {
                o.remove();
            }
        }
    }

    // Evaluates the reachability of the given nexthop address and returns
    // the route used to reach it.
    fn nht_evaluate(&self, addr: &IpAddr) -> Option<NhtResolution> {
        self.prefix_longest_match(addr, None)
            .map(|(prefix, route)| NhtResolution::new(prefix, route))
    }

    // Processes routes present in the update queue.
    pub(crate) fn process_rib_update_queue(
        &mut self,
        interfaces: &Interfaces,
        dataplane: &impl Dataplane,
    ) {
        // Process IP update queue.
        while let Some(prefix) = self.ip_update_queue.pop_first() {
            // Nexthops of the MPLS route the prefix's FTN entry points to,
            // if any.
            let ftn_nexthops = self
                .ftn
                .get(&prefix)
                .and_then(|label| self.mpls.get(label))
                .map(|route| &*route.nexthops);
            let rib_prefix = self.ip.entry(prefix).or_default();

            // Find the owner of the old best route, if one exists.
            let old_best_owner = rib_prefix
                .iter()
                .find(|route| route.flags.contains(RouteFlags::ACTIVE))
                .map(|route| route.owner.clone());

            // Remove routes marked with the REMOVED flag.
            rib_prefix
                .retain(|route| !route.flags.contains(RouteFlags::REMOVED));

            // Sort the routes by distance. Ties are broken by protocol, and
            // then by instance name, so that the order doesn't depend on when
            // the routes were added. The metrics aren't used, as they can't be
            // compared between instances.
            rib_prefix.sort_by(|a, b| {
                a.distance
                    .cmp(&b.distance)
                    .then_with(|| a.owner.protocol().cmp(&b.owner.protocol()))
                    .then_with(|| {
                        a.owner.instance_name().cmp(&b.owner.instance_name())
                    })
            });

            // Select the best route for this prefix: the first one, as they're
            // sorted by distance, that can be used to reach it.
            let best_idx =
                rib_prefix.iter().position(|route| route.is_usable());
            let best_protocol =
                best_idx.map(|idx| rib_prefix[idx].owner.protocol());

            // (Re)install the best route, if any.
            for (idx, route) in rib_prefix.iter_mut().enumerate() {
                if Some(idx) == best_idx {
                    // Mark the route as the preferred one.
                    route.flags.insert(RouteFlags::ACTIVE);

                    // Apply the prefix's FTN labels, if any.
                    route.relabel(ftn_nexthops);

                    // Install the route in the dataplane.
                    if route.owner.protocol() != Protocol::DIRECT {
                        dataplane.ip_route_install(&prefix, route, interfaces);
                    }

                    // Notify protocol instances about the updated route.
                    for sub in self.subscriptions.values() {
                        ibus::notify_redistribute_add(sub, prefix, route);
                    }
                } else {
                    // Connected routes to the same prefix are all active at the
                    // same time.
                    let active = route.owner.protocol() == Protocol::DIRECT
                        && best_protocol == Some(Protocol::DIRECT)
                        && route.is_usable();
                    route.flags.set(RouteFlags::ACTIVE, active);

                    // Drop the FTN labels the route took while preferred.
                    route.relabel(None);
                }
            }

            // Check if the old best route was replaced by a route of another
            // owner, or if no route can be used for this prefix anymore.
            let best_owner = best_idx.map(|idx| &rib_prefix[idx].owner);
            if let Some(old_best_owner) = old_best_owner
                && best_owner.is_none_or(|owner| *owner != old_best_owner)
            {
                // Uninstall the old best route from the dataplane, unless the
                // new best route was installed in its place. Connected routes
                // are never installed.
                if old_best_owner.protocol() != Protocol::DIRECT
                    && best_protocol
                        .is_none_or(|protocol| protocol == Protocol::DIRECT)
                {
                    dataplane
                        .ip_route_uninstall(&prefix, old_best_owner.protocol());
                }

                // Notify protocol instances about the deleted route.
                let af = prefix.address_family();
                for sub in self
                    .subscriptions
                    .values()
                    // Skip instances that got the new best route, as it
                    // replaces the deleted one.
                    .filter(|sub| {
                        best_owner
                            .is_none_or(|owner| sub.source(af, owner).is_none())
                    })
                {
                    ibus::notify_redistribute_del(sub, prefix, &old_best_owner);
                }
            }

            // Remove the prefix entry from the RIB once it has no routes left.
            if rib_prefix.is_empty() {
                self.ip.remove(&prefix);
            }
        }

        // Process MPLS update queue.
        while let Some(label) = self.mpls_update_queue.pop_first() {
            let Some(route) = self.mpls.get_mut(&label) else {
                continue;
            };

            // Check if the route was marked for removal.
            if route.flags.contains(RouteFlags::REMOVED) {
                // Uninstall the MPLS route from the dataplane.
                dataplane.mpls_route_uninstall(label, route.owner.protocol());

                // Effectively remove the MPLS route.
                self.mpls.remove(&label);
                continue;
            }

            // Install the route in the dataplane, or uninstall any earlier
            // version of it if it can't be used anymore.
            if route.is_usable() {
                dataplane.mpls_route_install(label, route, interfaces);
            } else {
                dataplane.mpls_route_uninstall(label, route.owner.protocol());
            }
        }

        // Reevaluate all registered nexthops.
        let mut nht = std::mem::take(&mut self.nht);
        for (addr, nhte) in &mut nht {
            // Check whether the route the address resolves through has
            // another protocol, kind, metric or nexthops. Moving to a route
            // of another prefix doesn't count by itself, as nothing the
            // subscribers get depends on the prefix.
            let lpm = self.prefix_longest_match(addr, None);
            let unchanged = match (&mut nhte.resolution, lpm) {
                (Some(old), Some((prefix, route))) if old.matches(route) => {
                    // Keep the prefix up to date.
                    old.prefix = prefix;
                    true
                }
                (None, None) => true,
                _ => false,
            };
            if unchanged {
                continue;
            }

            let new =
                lpm.map(|(prefix, route)| NhtResolution::new(prefix, route));
            debug!(
                %addr, old = ?nhte.resolution, ?new,
                "nexthop tracking update"
            );
            nhte.resolution = new;
            ibus::notify_nht_update(*addr, nhte);
        }
        self.nht = nht;
    }

    // Returns the route to the given IP address, along with its prefix: the
    // active route of the longest prefix that contains the address, skipping
    // prefixes without an active route that can be used.
    //
    // Two other kinds of prefixes are skipped as well:
    // - The given prefix, if any, as resolving a route's nexthops through its
    //   own prefix would make the route depend on itself once installed.
    // - Prefixes whose active route has a recursive nexthop to the address,
    //   as that route can only reach the address through whatever the address
    //   itself resolves through.
    fn prefix_longest_match(
        &self,
        addr: &IpAddr,
        skip_prefix: Option<IpNetwork>,
    ) -> Option<(IpNetwork, &Route)> {
        self.ip
            .cover(&addr.to_host_prefix())
            .filter(|(prefix, _)| Some(*prefix) != skip_prefix)
            .filter_map(|(prefix, routes)| {
                routes
                    .iter()
                    .find(|route| {
                        route.flags.contains(RouteFlags::ACTIVE)
                            && route.is_usable()
                    })
                    .map(|route| (prefix, route))
            })
            .filter(|(_, route)| !route.has_recursive_nexthop(addr))
            .last()
    }

    // Resolves the recursive next-hops in the provided set of next-hops.
    //
    // Note that only one level of recursion is resolved. Recursive next-hops
    // of the resolving route are replaced by the next-hops they were resolved
    // to, so that resolved next-hops never nest.
    //
    // A route can't be resolved through its own prefix, as it would end up
    // using its own next-hops once it becomes the best route for the prefix.
    //
    // Next-hops resolving through a route that discards traffic resolve to
    // nothing, as that route has no next-hops. The kind of the first such
    // route is returned along with the next-hops, or unicast if there's none,
    // so that the caller can discard traffic the same way.
    fn resolve_nexthops(
        &self,
        prefix: Option<IpNetwork>,
        nexthops: Vec<Nexthop>,
    ) -> (Box<[Nexthop]>, RouteKind) {
        let mut resolving_kind = RouteKind::Unicast;
        let nexthops = nexthops
            .into_iter()
            .map(|mut nexthop| {
                if let Nexthop::Recursive {
                    addr,
                    resolved,
                    labels,
                } = &mut nexthop
                {
                    if let Some((_, route)) =
                        self.prefix_longest_match(addr, prefix)
                    {
                        if route.owner.protocol() == Protocol::DIRECT
                            && let Some(Nexthop::Interface { ifindex }) =
                                route.nexthops.first()
                        {
                            // When recursing over connected routes, preserve
                            // the original next-hop address.
                            *resolved = [Nexthop::Address {
                                ifindex: *ifindex,
                                addr: *addr,
                                labels: labels.clone(),
                            }]
                            .into();
                        } else {
                            // Copy next-hops of the resolving route.
                            *resolved = route.resolved_nexthops();
                            if resolving_kind == RouteKind::Unicast {
                                resolving_kind = route.kind;
                            }
                        }
                    } else {
                        warn!(%addr, "failed to resolve recursive nexthop");
                    }
                }
                nexthop
            })
            .collect();

        (nexthops, resolving_kind)
    }

    // Adds IP route to the update queue.
    fn ip_update_queue_add(&mut self, prefix: IpNetwork) {
        self.ip_update_queue.insert(prefix);
        let _ = self.update_queue_tx.send(());
    }

    // Adds MPLS label to the update queue.
    fn mpls_update_queue_add(&mut self, label: Label) {
        self.mpls_update_queue.insert(label);
        let _ = self.update_queue_tx.send(());
    }

    // Removes all IP and MPLS routes installed by the given client.
    pub(crate) fn route_remove_all_by_client(
        &mut self,
        client_id: IbusClientId,
    ) {
        // Remove all IP routes owned by the given client.
        for (prefix, rib_prefix) in self.ip.iter_mut() {
            for route in rib_prefix.iter_mut() {
                if route.owner.client_id() == Some(client_id) {
                    route.flags.insert(RouteFlags::REMOVED);
                    self.ip_update_queue.insert(prefix);
                }
            }
        }

        // Remove all MPLS routes owned by the given client.
        for (label, route) in &mut self.mpls {
            if route.owner.client_id() == Some(client_id) {
                route.flags.insert(RouteFlags::REMOVED);
                self.mpls_update_queue.insert(*label);
            }
        }

        // Remove all FTN entries corresponding to labels owned by the given
        // client, and install the prefixes' routes again without the labels.
        self.ftn.retain(|prefix, label| {
            let keep = self.mpls.get(label).is_some_and(|route| {
                route.owner.client_id() != Some(client_id)
            });
            if !keep {
                self.ip_update_queue.insert(*prefix);
            }
            keep
        });
        let _ = self.update_queue_tx.send(());
    }

    // Uninstall all routes.
    pub(crate) fn route_uninstall_all(&mut self, dataplane: &impl Dataplane) {
        for (prefix, rib_prefix) in &self.ip {
            if let Some(route) = rib_prefix
                .iter()
                .find(|route| route.flags.contains(RouteFlags::ACTIVE))
                // Connected routes are owned by the kernel.
                .filter(|route| route.owner.protocol() != Protocol::DIRECT)
            {
                dataplane.ip_route_uninstall(&prefix, route.owner.protocol());
            }
        }
        for (label, route) in &self.mpls {
            dataplane.mpls_route_uninstall(*label, route.owner.protocol());
        }
    }
}

// ===== impl Route =====

impl Route {
    fn new(
        owner: RouteOwner,
        kind: RouteKind,
        distance: u32,
        metric: u32,
        tag: Option<u32>,
        opaque_attrs: RouteOpaqueAttrs,
        nexthops: Box<[Nexthop]>,
    ) -> Route {
        Route {
            owner,
            kind,
            distance,
            metric,
            tag,
            opaque_attrs,
            nexthops,
            owner_nexthops: None,
            last_updated: Utc::now(),
            flags: RouteFlags::empty(),
        }
    }

    // Relabels the nexthops of the route: the outgoing labels of the given
    // FTN nexthops are applied to the nexthops that match them, as the owner
    // of the route installed them, in place of their own. Without FTN
    // nexthops, the route is left with the nexthops of its owner.
    fn relabel(&mut self, ftn_nexthops: Option<&[Nexthop]>) {
        // Start over from the nexthops installed by the owner.
        if let Some(owner_nexthops) = self.owner_nexthops.take() {
            self.nexthops = owner_nexthops;
        }
        let Some(ftn_nexthops) = ftn_nexthops else {
            return;
        };

        let mut nexthops = self.nexthops.clone();
        for nexthop in nexthops.iter_mut() {
            if let Some(ftn_nexthop) = ftn_nexthops
                .iter()
                .find(|ftn_nexthop| nexthop.matches_no_labels(ftn_nexthop))
            {
                nexthop.copy_labels(ftn_nexthop);
            }
        }

        // Keep the owner's nexthops aside only if they were changed.
        if nexthops != self.nexthops {
            let owner_nexthops =
                std::mem::replace(&mut self.nexthops, nexthops);
            self.owner_nexthops = Some(owner_nexthops);
        }
    }

    // Returns whether the route has a recursive nexthop to the given address.
    fn has_recursive_nexthop(&self, addr: &IpAddr) -> bool {
        self.nexthops.iter().any(|nexthop| {
            matches!(
                nexthop,
                Nexthop::Recursive { addr: nexthop_addr, .. }
                    if nexthop_addr == addr
            )
        })
    }

    // Returns whether the route is the connected route through the given
    // interface.
    fn is_connected_via(&self, ifindex: u32) -> bool {
        self.owner == RouteOwner::Connected
            && self.nexthops.contains(&Nexthop::Interface { ifindex })
    }

    // Returns the nexthops of the route, with the recursive ones replaced by
    // the nexthops they were resolved to.
    fn resolved_nexthops(&self) -> Box<[Nexthop]> {
        let mut nexthops = vec![];
        for nexthop in &self.nexthops {
            match nexthop {
                Nexthop::Recursive { resolved, .. } => {
                    nexthops.extend_from_slice(resolved)
                }
                _ => nexthops.push(nexthop.clone()),
            }
        }
        nexthops.into()
    }

    // Returns whether the route can be used. It can't once it's withdrawn, nor
    // when it's meant to forward traffic but none of its nexthops can, as when
    // its recursive nexthops failed to resolve.
    fn is_usable(&self) -> bool {
        if self.flags.contains(RouteFlags::REMOVED) {
            return false;
        }

        if self.kind == RouteKind::Unicast
            && !has_forwarding_nexthop(&self.nexthops)
        {
            return false;
        }

        true
    }
}

// ===== impl RouteOwner =====

impl RouteOwner {
    // Returns the protocol of the owner.
    pub(crate) fn protocol(&self) -> Protocol {
        match self {
            RouteOwner::Connected => Protocol::DIRECT,
            RouteOwner::Static => Protocol::STATIC,
            RouteOwner::Instance { id, .. } => id.protocol,
        }
    }

    // Returns the name of the protocol instance, if the owner is one.
    pub(crate) fn instance_name(&self) -> Option<&str> {
        match self {
            RouteOwner::Instance { id, .. } => Some(&id.name),
            RouteOwner::Connected | RouteOwner::Static => None,
        }
    }

    // Returns the ibus client ID of the owner, if any.
    fn client_id(&self) -> Option<IbusClientId> {
        match self {
            RouteOwner::Instance { client_id, .. } => Some(*client_id),
            RouteOwner::Connected | RouteOwner::Static => None,
        }
    }
}

// ===== impl NhtResolution =====

impl NhtResolution {
    fn new(prefix: IpNetwork, route: &Route) -> Self {
        NhtResolution {
            prefix,
            protocol: route.owner.protocol(),
            kind: route.kind,
            metric: route.metric,
            nexthops: route.nexthops.clone(),
        }
    }

    // Returns whether the given route has the same protocol, kind, metric
    // and nexthops as the one recorded.
    fn matches(&self, route: &Route) -> bool {
        self.protocol == route.owner.protocol()
            && self.kind == route.kind
            && self.metric == route.metric
            && self.nexthops == route.nexthops
    }
}

// ===== impl RedistributeSub =====

impl RedistributeSub {
    // Returns the source of the subscription that routes of the given address
    // family and owner belong to, if any.
    pub(crate) fn source(
        &self,
        af: AddressFamily,
        owner: &RouteOwner,
    ) -> Option<&RedistributionSource> {
        self.sources
            .iter()
            .filter(|(source_af, _)| *source_af == af)
            .map(|(_, source)| source)
            .find(|source| match source {
                RedistributionSource::Protocol(protocol) => {
                    *protocol == owner.protocol()
                }
                RedistributionSource::Instance(protocol, name) => {
                    *protocol == owner.protocol()
                        && owner.instance_name() == Some(name.as_ref())
                }
            })
    }
}

// ===== helper functions =====

// Returns whether any of the given nexthops can forward traffic, once the
// recursive ones are replaced by the nexthops they resolved to.
fn has_forwarding_nexthop(nexthops: &[Nexthop]) -> bool {
    nexthops.iter().any(|nexthop| match nexthop {
        Nexthop::Recursive { resolved, .. } => !resolved.is_empty(),
        _ => true,
    })
}
