// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use holo_protocol::{InstanceChannelsTx, ProtocolInstance};
use holo_utils::ibus::ibus_channels;
use ipnetwork::Ipv4Network;
use tokio::sync::mpsc;

use super::*;
use crate::instance::{Instance, ProtocolInputChannelsRx};
use crate::packet::message::NegotiatedCapability;
use crate::rib::LocalRoute;
use crate::tasks::messages::ProtocolInputMsg;

fn router() -> (Instance, ProtocolInputChannelsRx) {
    holo_protocol::test::setup();
    let (input, rx) = Instance::protocol_input_channels();
    let tx = InstanceChannelsTx::new(
        mpsc::unbounded_channel().0,
        ibus_channels().0,
        input,
        mpsc::channel(16).0,
    );
    let mut instance = Instance::new("test".into(), Default::default(), tx);
    instance.config.asn = 64512;
    instance.config.identifier = Some(Ipv4Addr::LOCALHOST);
    instance.update();
    for addr in ["192.0.2.1", "192.0.2.2"] {
        let addr = addr.parse().unwrap();
        instance.neighbors.insert(addr, PeerType::External);
        let nbr = instance.neighbors.get_mut(&addr).unwrap();
        nbr.config.peer_as = 64513;
        nbr.conn_info = Some(TcpConnInfo {
            local_addr: "192.0.2.254".parse().unwrap(),
            local_port: 179,
            remote_addr: addr,
            remote_port: 50000,
        });
        nbr.state = fsm::State::Established;
        nbr.capabilities_nego
            .insert(NegotiatedCapability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            });
    }
    (instance, rx)
}

fn prefix(i: usize) -> Ipv4Network {
    Ipv4Network::new(Ipv4Addr::from(i as u32), 32).unwrap()
}

#[tokio::test]
async fn export_walk_is_scoped_and_resumes_after_a_removed_key() {
    let (mut instance, mut channels) = router();
    let peer = "192.0.2.1".parse().unwrap();
    let (tx, jobs) = crossbeam_channel::unbounded();
    let state = instance.state.as_mut().unwrap();
    state.policy_apply_tasks.tx = tx;
    let route = LocalRoute {
        origin: RouteOrigin::Neighbor {
            identifier: Ipv4Addr::LOCALHOST,
            remote_addr: "192.0.2.2".parse().unwrap(),
        },
        route_type: RouteType::External,
        client_cluster_id: None,
        attrs: state.rib.attr_sets.get_route_attr_sets(&Attrs::default()),
        last_modified: Instant::now(),
        nexthops: None,
    };
    let table = &mut state.rib.tables.ipv4_unicast;
    for i in 0..POLICY_WALK_BATCH + 2 {
        table.prefixes.entry(prefix(i)).or_default().local =
            Some(Box::new(route.clone()));
    }
    reapply_export(
        &mut instance,
        Some(peer),
        Some(Ipv4Unicast::AFI_SAFI),
        None,
    );
    let exported = || {
        jobs.try_iter()
            .flat_map(|job| {
                let PolicyApplyMsg::Neighbor {
                    policy_type: PolicyType::Export,
                    nbr_addr,
                    afi_safi,
                    prefixes,
                    ..
                } = job
                else {
                    panic!("unexpected import")
                };
                assert_eq!(nbr_addr, peer);
                assert_eq!(afi_safi, Ipv4Unicast::AFI_SAFI);
                prefixes
            })
            .collect::<Vec<_>>()
    };
    instance.process_protocol_msg(ProtocolInputMsg::TriggerDecisionProcess(()));
    assert_eq!(exported().len(), POLICY_WALK_BATCH);
    let table = &mut instance.state.as_mut().unwrap().rib.tables.ipv4_unicast;
    assert!(table.queued_prefixes.is_empty());
    table.prefixes.remove(&prefix(POLICY_WALK_BATCH - 1));
    table.prefixes.remove(&prefix(POLICY_WALK_BATCH));
    channels.decision_process.try_recv().unwrap();
    instance.process_protocol_msg(ProtocolInputMsg::TriggerDecisionProcess(()));
    assert_eq!(
        exported(),
        vec![IpNetwork::V4(prefix(POLICY_WALK_BATCH + 1))]
    );
    assert!(channels.decision_process.try_recv().is_err());
}

#[tokio::test]
async fn full_revalidation_yields_and_restarts_on_new_input() {
    let (mut instance, mut channels) = router();
    let peer = "192.0.2.1".parse().unwrap();
    let nbr = instance.neighbors.get_mut(&peer).unwrap();
    nbr.identifier = Some(Ipv4Addr::LOCALHOST);
    let state = instance.state.as_mut().unwrap();
    let (tx, jobs) = crossbeam_channel::unbounded();
    state.policy_apply_tasks.tx = tx;
    let mut attrs = Attrs::default();
    attrs.base.nexthop = Some(peer);
    attrs.base.as_path.prepend(64513);
    process_nbr_reach_prefixes::<Ipv4Unicast>(
        nbr,
        &mut state.rib,
        (0..2 * POLICY_WALK_BATCH + 1).map(prefix).collect(),
        attrs,
        instance.config.asn,
        &instance.shared,
        &state.policy_apply_tasks,
    );
    let count = || {
        jobs.try_iter()
            .map(|job| {
                let PolicyApplyMsg::Neighbor {
                    policy_type: PolicyType::Import,
                    prefixes,
                    ..
                } = job
                else {
                    panic!("unexpected export")
                };
                prefixes.len()
            })
            .sum::<usize>()
    };
    assert_eq!(count(), 2 * POLICY_WALK_BATCH + 1);
    revalidate(&mut instance, None);
    assert_eq!(count(), POLICY_WALK_BATCH);
    instance.process_protocol_msg(ProtocolInputMsg::TriggerDecisionProcess(()));
    assert_eq!(count(), POLICY_WALK_BATCH);
    revalidate(&mut instance, None);
    assert_eq!(count(), POLICY_WALK_BATCH);
    for expected in [POLICY_WALK_BATCH, 1] {
        channels.decision_process.try_recv().unwrap();
        instance
            .process_protocol_msg(ProtocolInputMsg::TriggerDecisionProcess(()));
        assert_eq!(count(), expected);
    }
    assert!(channels.decision_process.try_recv().is_err());
}

#[tokio::test]
async fn policy_definition_change_only_visits_consumers() {
    let (mut instance, _rx) = router();
    let addr = "192.0.2.2".parse().unwrap();
    let nbr = instance.neighbors.get_mut(&addr).unwrap();
    nbr.config
        .afi_safi
        .entry(Ipv4Unicast::AFI_SAFI)
        .or_default()
        .apply_policy
        .export_policy
        .insert("out".into());
    policy_changed(&mut instance, "unused");
    assert!(
        instance
            .state
            .as_ref()
            .unwrap()
            .decision_process_task
            .is_none()
    );
    policy_changed(&mut instance, "out");
    let tables = &instance.state.as_ref().unwrap().rib.tables;
    assert_eq!(
        tables.ipv4_unicast.export_walks,
        BTreeMap::from([(addr, None)])
    );
    assert!(tables.ipv6_unicast.export_walks.is_empty());
    assert!(tables.ipv4_unicast.revalidation.is_none());
}
