//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_utils::ibus::{IbusMsg, ibus_channels};
use holo_utils::policy::PolicyStmt;
use holo_utils::southbound::{Nexthop, RouteKind};
use tokio::sync::mpsc;

use super::*;
use crate::af::{AddressFamily, Ipv4Unicast, Ipv6Unicast};
use crate::neighbor::{Neighbors, PeerType};
use crate::northbound::configuration::{
    DistanceCfg, InstanceTraceOptions, MultipathCfg, RouteSelectionCfg,
};
use crate::rib::{
    self, AdjRib, AttrSetsCxt, Destination, NhtEntry, PrefixCounters, Route,
};

fn apply_blackhole(
    attrs: Attrs,
    value: bool,
    policy_type: PolicyType,
) -> Attrs {
    let mut statement = PolicyStmt::new("test".into());
    statement
        .action_add(PolicyAction::Bgp(BgpPolicyAction::SetBlackhole(value)));
    statement.action_add(PolicyAction::Accept(true));
    let policy = Arc::new(Policy {
        name: "test".into(),
        stmts: BTreeMap::from([("test".into(), statement)]),
    });
    let info = RoutePolicyInfo::new(
        RouteOrigin::Neighbor {
            identifier: "192.0.2.1".parse().unwrap(),
            remote_addr: "192.0.2.1".parse().unwrap(),
        },
        RouteType::External,
        None,
        None,
        attrs,
    );
    let PolicyResult::Accept(result) = process_policies(
        policy_type,
        AfiSafi::Ipv4Unicast,
        "198.51.100.1/32".parse().unwrap(),
        &info,
        &[policy],
        &MatchSets::default(),
        DefaultPolicyType::RejectRoute,
    ) else {
        panic!("blackhole action should accept the route");
    };
    result.into_owned().attrs
}

#[test]
fn blackhole_action_only_changes_import_forwarding_disposition() {
    let mut attrs = Attrs::default();
    attrs.base.nexthop = Some("192.0.2.1".parse().unwrap());
    let blackhole = apply_blackhole(attrs.clone(), true, PolicyType::Import);
    assert!(blackhole.blackhole);
    assert_eq!(blackhole.base, attrs.base);
    assert_eq!(
        apply_blackhole(blackhole.clone(), false, PolicyType::Import),
        attrs
    );
    assert_eq!(
        apply_blackhole(attrs.clone(), true, PolicyType::Export),
        attrs
    );
    assert_eq!(
        apply_blackhole(blackhole.clone(), false, PolicyType::Export),
        blackhole
    );
}

#[test]
fn forwarding_disposition_is_preserved_by_attribute_interning() {
    let mut intern = AttrSetsCxt::default();
    let attrs = Attrs::default();
    let unicast = intern.get_route_attr_sets(&attrs);
    let blackhole_attrs =
        apply_blackhole(attrs.clone(), true, PolicyType::Import);
    let blackhole = intern.get_route_attr_sets(&blackhole_attrs);
    assert!(!Arc::ptr_eq(&unicast, &blackhole));
    assert!(Arc::ptr_eq(&unicast.base, &blackhole.base));
    assert!(Arc::ptr_eq(
        &blackhole,
        &intern.get_route_attr_sets(&blackhole_attrs)
    ));
    assert_eq!(blackhole.get(), blackhole_attrs);
    assert_eq!(unicast.get(), attrs);
}

fn destination(attrs: &Attrs, intern: &mut AttrSetsCxt) -> Destination {
    let route = Route::new(
        intern.get_route_attr_sets(attrs),
        std::time::Instant::now(),
    );
    let mut adj = AdjRib::default();
    let remote_addr = attrs.base.nexthop.unwrap();
    let identifier = match remote_addr {
        IpAddr::V4(addr) => addr,
        IpAddr::V6(_) => "192.0.2.1".parse().unwrap(),
    };
    adj.update_in_pre(
        RouteOrigin::Neighbor {
            identifier,
            remote_addr,
        },
        RouteType::External,
        route.clone(),
        &mut PrefixCounters::default(),
    );
    adj.update_in_post(route);
    Destination {
        adj_rib: BTreeMap::from([(Default::default(), adj)]),
        ..Default::default()
    }
}

fn install_and_withdraw<A: AddressFamily>(
    prefix: A::IpNetwork,
    nexthop: IpAddr,
    multipath_enabled: bool,
) {
    let mut attrs = Attrs::default();
    attrs.base.nexthop = Some(nexthop);
    let mut intern = AttrSetsCxt::default();
    let mut dest = destination(&attrs, &mut intern);
    let mut nht = std::collections::HashMap::<IpAddr, NhtEntry<A>>::new();
    let selection = RouteSelectionCfg::default();
    let multipath = MultipathCfg {
        enabled: multipath_enabled,
        ebgp_max_paths: 2,
        ..Default::default()
    };
    let neighbors = Neighbors::default();
    let (base_tx, mut channels) = ibus_channels();
    let (client_tx, _) = mpsc::unbounded_channel();
    let tx = holo_utils::ibus::IbusChannelsTx::with_client(&base_tx, client_tx);
    let mut connection = channels.routing.try_recv().unwrap();
    // An ordinary route with the same unresolved next hop is ineligible.
    assert!(
        rib::best_path::<A>(
            &mut dest,
            64512,
            "192.0.2.254".parse().unwrap(),
            &neighbors,
            &nht,
            &selection
        )
        .is_none()
    );
    for blackhole in [true, false, true] {
        let attrs =
            apply_blackhole(attrs.clone(), blackhole, PolicyType::Import);
        dest.adj_rib
            .values_mut()
            .next()
            .unwrap()
            .update_in_post(Route::new(
                intern.get_route_attr_sets(&attrs),
                std::time::Instant::now(),
            ));
        if !blackhole {
            nht.insert(
                nexthop,
                NhtEntry {
                    metric: Some(0),
                    ..Default::default()
                },
            );
        }
        let best = rib::best_path::<A>(
            &mut dest,
            64512,
            "192.0.2.254".parse().unwrap(),
            &neighbors,
            &nht,
            &selection,
        );
        assert!(
            best.is_some(),
            "blackholes do not require next-hop resolution"
        );
        assert!(rib::loc_rib_update::<A>(
            prefix,
            &mut dest,
            best,
            &BTreeSet::new(),
            &selection,
            &multipath,
            &DistanceCfg::default(),
            &InstanceTraceOptions::default(),
            &tx
        ));
        let IbusMsg::RouteIpAdd(msg) = connection.rx.try_recv().unwrap() else {
            panic!("expected a route installation");
        };
        assert_eq!(msg.prefix, prefix.into());
        if blackhole {
            assert_eq!(msg.kind, RouteKind::Blackhole);
            assert!(msg.nexthops.is_empty());
        } else {
            assert_eq!(msg.kind, RouteKind::Unicast);
            assert!(
                matches!(&msg.nexthops[..], [Nexthop::Recursive { addr, .. }] if *addr == nexthop)
            );
        }
    }
    dest.adj_rib.clear();
    let best = rib::best_path::<A>(
        &mut dest,
        64512,
        "192.0.2.254".parse().unwrap(),
        &neighbors,
        &nht,
        &selection,
    );
    assert!(rib::loc_rib_update::<A>(
        prefix,
        &mut dest,
        best,
        &BTreeSet::new(),
        &selection,
        &multipath,
        &DistanceCfg::default(),
        &InstanceTraceOptions::default(),
        &tx
    ));
    assert!(
        matches!(connection.rx.try_recv().unwrap(), IbusMsg::RouteIpDel(msg) if msg.prefix == prefix.into())
    );
    assert!(dest.local.is_none());
}

#[test]
fn ipv4_blackhole_installation_replacement_and_withdrawal() {
    for multipath in [false, true] {
        install_and_withdraw::<Ipv4Unicast>(
            "198.51.100.1/32".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            multipath,
        );
    }
}

#[test]
fn ipv6_blackhole_installation_replacement_and_withdrawal() {
    for multipath in [false, true] {
        install_and_withdraw::<Ipv6Unicast>(
            "2001:db8:1::1/128".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            multipath,
        );
    }
}

#[test]
fn multipath_does_not_mix_blackhole_and_unicast_routes() {
    let mut intern = AttrSetsCxt::default();
    let mut attrs = Attrs::default();
    attrs.base.nexthop = Some("192.0.2.1".parse().unwrap());
    let mut dest = destination(&attrs, &mut intern);
    let mut neighbors = Neighbors::default();
    neighbors.insert("192.0.2.1".parse().unwrap(), PeerType::External);
    neighbors.insert("192.0.2.2".parse().unwrap(), PeerType::External);
    let peer = neighbors.get(&"192.0.2.2".parse().unwrap()).unwrap().index;
    attrs.base.nexthop = Some("192.0.2.2".parse().unwrap());
    attrs.blackhole = true;
    let blackhole = destination(&attrs, &mut intern)
        .adj_rib
        .into_values()
        .next()
        .unwrap();
    dest.adj_rib.insert(peer, blackhole);
    let nht = std::collections::HashMap::from([(
        "192.0.2.1".parse().unwrap(),
        NhtEntry::<Ipv4Unicast> {
            metric: Some(0),
            ..Default::default()
        },
    )]);
    let selection = RouteSelectionCfg::default();
    let best = rib::best_path::<Ipv4Unicast>(
        &mut dest,
        64512,
        "192.0.2.254".parse().unwrap(),
        &neighbors,
        &nht,
        &selection,
    )
    .unwrap();
    assert!(!best.attrs.blackhole);
    let (base_tx, mut channels) = ibus_channels();
    let (client_tx, _) = mpsc::unbounded_channel();
    let tx = holo_utils::ibus::IbusChannelsTx::with_client(&base_tx, client_tx);
    let mut connection = channels.routing.try_recv().unwrap();
    let multipath = MultipathCfg {
        enabled: true,
        ebgp_max_paths: 2,
        ..Default::default()
    };
    rib::loc_rib_update::<Ipv4Unicast>(
        "198.51.100.1/32".parse().unwrap(),
        &mut dest,
        Some(best),
        &BTreeSet::new(),
        &selection,
        &multipath,
        &DistanceCfg::default(),
        &InstanceTraceOptions::default(),
        &tx,
    );
    let IbusMsg::RouteIpAdd(msg) = connection.rx.try_recv().unwrap() else {
        panic!("expected a route installation");
    };
    assert_eq!(msg.kind, RouteKind::Unicast);
    assert!(
        matches!(&msg.nexthops[..], [Nexthop::Recursive { addr, .. }] if *addr == "192.0.2.1".parse::<IpAddr>().unwrap())
    );
}
