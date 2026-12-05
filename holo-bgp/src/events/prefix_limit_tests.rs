//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_protocol::{InstanceChannelsTx, InstanceShared, ProtocolInstance};
use holo_utils::ibus::ibus_channels;
use tokio::sync::mpsc;

use super::*;
use crate::instance::Instance;
use crate::northbound::configuration::{PrefixLimitCfg, PrefixLimitIdleTime};
use crate::packet::iana::CeaseSubcode;
use crate::packet::message::{NegotiatedCapability, ReachNlri, UnreachNlri};
use crate::tasks::messages::output::NbrTxMsg;

fn fixture() -> (Instance, mpsc::UnboundedReceiver<NbrTxMsg>) {
    holo_protocol::test::setup();
    let (nb, _) = mpsc::unbounded_channel();
    let (ibus, _) = ibus_channels();
    let (protocol_input, _) = Instance::protocol_input_channels();
    let (protocol_output, _) = mpsc::channel(16);
    let tx = InstanceChannelsTx::new(nb, ibus, protocol_input, protocol_output);
    let mut instance =
        Instance::new("test".into(), InstanceShared::default(), tx);
    instance.config.asn = 64512;
    instance.config.identifier = Some("192.0.2.254".parse().unwrap());
    instance.update();
    let addr = "192.0.2.1".parse().unwrap();
    instance.neighbors.insert(addr, PeerType::External);
    let nbr = instance.neighbors.get_mut(&addr).unwrap();
    nbr.state = fsm::State::Established;
    nbr.identifier = Some("192.0.2.1".parse().unwrap());
    nbr.capabilities_nego = [
        NegotiatedCapability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        },
        NegotiatedCapability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        },
    ]
    .into();
    let (tx, rx) = mpsc::unbounded_channel();
    nbr.msg_txp = Some(tx);
    nbr.config.prefix_limit = PrefixLimitCfg {
        max_prefixes: Some(1),
        teardown: true,
        ..Default::default()
    };
    (instance, rx)
}

fn update(prefixes: &[&str], withdrawals: &[&str]) -> UpdateMsg {
    UpdateMsg {
        reach: (!prefixes.is_empty()).then(|| ReachNlri {
            nexthop: "192.0.2.1".parse().unwrap(),
            prefixes: prefixes.iter().map(|p| p.parse().unwrap()).collect(),
        }),
        unreach: (!withdrawals.is_empty()).then(|| UnreachNlri {
            prefixes: withdrawals.iter().map(|p| p.parse().unwrap()).collect(),
        }),
        mp_reach: None,
        mp_unreach: None,
        attrs: Some(Attrs::default()),
    }
}

fn receive(instance: &mut Instance, update: UpdateMsg) {
    let (mut view, neighbors) = instance.as_up().unwrap();
    let nbr = neighbors.get_mut(&"192.0.2.1".parse().unwrap()).unwrap();
    process_nbr_update(&mut view, nbr, update).unwrap();
}

fn received(instance: &Instance) -> u32 {
    instance
        .state
        .as_ref()
        .unwrap()
        .rib
        .tables
        .ipv4_unicast
        .prefix_counters
        .values()
        .map(|c| c.received)
        .sum()
}

#[tokio::test]
async fn duplicate_prefixes_and_replacements_do_not_exceed_the_limit() {
    let (mut instance, mut tx) = fixture();
    receive(
        &mut instance,
        update(&["198.51.100.1/32", "198.51.100.1/32"], &[]),
    );
    receive(&mut instance, update(&["198.51.100.1/32"], &[]));
    assert_eq!(received(&instance), 1);
    receive(
        &mut instance,
        update(&["198.51.100.2/32"], &["198.51.100.1/32"]),
    );
    assert_eq!(received(&instance), 1);
    assert_eq!(
        instance.neighbors.values().next().unwrap().state,
        fsm::State::Established
    );
    assert!(tx.try_recv().is_err());
}

#[tokio::test]
async fn exceeded_batch_tears_down_and_does_not_enqueue_import_policy() {
    let (mut instance, mut tx) = fixture();
    receive(
        &mut instance,
        update(
            &["198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32"],
            &[],
        ),
    );
    let nbr = instance.neighbors.values().next().unwrap();
    assert_eq!(nbr.state, fsm::State::Idle);
    assert!(nbr.prefix_limit_idle);
    assert!(nbr.tasks.autostart.is_none());
    assert_eq!(received(&instance), 0);
    assert_eq!(
        instance.state.as_ref().unwrap().policy_apply_tasks.tx.len(),
        0
    );
    let NbrTxMsg::SendMessage {
        msg: Message::Notification(msg),
        ..
    } = tx.try_recv().unwrap()
    else {
        panic!("expected a notification");
    };
    assert_eq!(msg.error_code, ErrorCode::Cease as u8);
    assert_eq!(
        msg.error_subcode,
        CeaseSubcode::MaximumNumberofPrefixesReached as u8
    );
}

#[tokio::test]
async fn rejected_routes_still_count_and_warning_only_mode_keeps_the_session() {
    let (mut instance, mut tx) = fixture();
    instance
        .neighbors
        .values_mut()
        .next()
        .unwrap()
        .config
        .prefix_limit
        .teardown = false;
    receive(
        &mut instance,
        update(&["198.51.100.1/32", "198.51.100.2/32"], &[]),
    );
    assert_eq!(received(&instance), 2);
    let (mut view, neighbors) = instance.as_up().unwrap();
    process_nbr_policy_import::<Ipv4Unicast>(
        &mut view,
        neighbors,
        "192.0.2.1".parse().unwrap(),
        vec![(
            PolicyResult::Reject,
            vec![
                "198.51.100.1/32".parse().unwrap(),
                "198.51.100.2/32".parse().unwrap(),
            ],
        )],
    )
    .unwrap();
    let nbr = neighbors.values().next().unwrap();
    assert!(nbr.prefix_limits[&None].exceeded);
    assert_eq!(nbr.state, fsm::State::Established);
    assert!(tx.try_recv().is_err());
    receive(&mut instance, update(&[], &["198.51.100.1/32"]));
    assert!(
        !instance.neighbors.values().next().unwrap().prefix_limits[&None]
            .exceeded
    );
}

#[tokio::test(start_paused = true)]
async fn timed_and_permanent_hold_down_require_the_correct_restart() {
    for idle_time in [
        None,
        Some(PrefixLimitIdleTime::Forever),
        Some(PrefixLimitIdleTime::Seconds(0)),
        Some(PrefixLimitIdleTime::Seconds(u32::MAX)),
    ] {
        let (mut instance, _) = fixture();
        instance
            .neighbors
            .values_mut()
            .next()
            .unwrap()
            .config
            .prefix_limit
            .idle_time = idle_time;
        receive(
            &mut instance,
            update(&["198.51.100.1/32", "198.51.100.2/32"], &[]),
        );
        let (mut view, neighbors) = instance.as_up().unwrap();
        let nbr = neighbors.values_mut().next().unwrap();
        assert_eq!(
            nbr.tasks.autostart.is_some(),
            matches!(idle_time, Some(PrefixLimitIdleTime::Seconds(_)))
        );
        nbr.fsm_event(&mut view, fsm::Event::Start);
        nbr.fsm_event(&mut view, fsm::Event::Timer(fsm::Timer::AutoStart));
        assert_eq!(nbr.state, fsm::State::Idle);
        if let Some(PrefixLimitIdleTime::Seconds(seconds)) = idle_time {
            if seconds != 0 {
                nbr.fsm_event(
                    &mut view,
                    fsm::Event::Timer(fsm::Timer::PrefixLimitRestart),
                );
                assert!(nbr.prefix_limit_idle);
            }
            tokio::time::advance(std::time::Duration::from_secs(
                seconds.into(),
            ))
            .await;
            nbr.fsm_event(
                &mut view,
                fsm::Event::Timer(fsm::Timer::PrefixLimitRestart),
            );
            assert!(!nbr.prefix_limit_idle);
            assert_eq!(nbr.state, fsm::State::Connect);
        } else {
            nbr.fsm_event(
                &mut view,
                fsm::Event::Timer(fsm::Timer::PrefixLimitRestart),
            );
            assert!(nbr.prefix_limit_idle);
            nbr.clear_session(
                &mut view,
                crate::northbound::rpc::ClearType::Admin,
            );
            assert!(!nbr.prefix_limit_idle);
            assert_eq!(nbr.state, fsm::State::Connect);
        }
    }
}

#[tokio::test]
async fn family_limits_apply_to_ipv6_and_report_the_limit_in_the_notification()
{
    let (mut instance, mut tx) = fixture();
    let nbr = instance.neighbors.values_mut().next().unwrap();
    nbr.config.prefix_limit = PrefixLimitCfg::default();
    nbr.config
        .afi_safi
        .entry(holo_utils::bgp::AfiSafi::Ipv6Unicast)
        .or_default()
        .prefix_limit = PrefixLimitCfg {
        max_prefixes: Some(0),
        teardown: true,
        ..Default::default()
    };
    receive(
        &mut instance,
        UpdateMsg {
            reach: None,
            unreach: None,
            mp_unreach: None,
            mp_reach: Some(MpReachNlri::Ipv6Unicast {
                prefixes: vec!["2001:db8::1/128".parse().unwrap()],
                nexthop: "2001:db8::2".parse().unwrap(),
                ll_nexthop: None,
            }),
            attrs: Some(Attrs::default()),
        },
    );
    let NbrTxMsg::SendMessage {
        msg: Message::Notification(msg),
        ..
    } = tx.try_recv().unwrap()
    else {
        panic!("expected a notification");
    };
    assert_eq!(msg.data, [0, 2, 1, 0, 0, 0, 0]);
    assert_eq!(
        instance
            .state
            .as_ref()
            .unwrap()
            .rib
            .tables
            .ipv6_unicast
            .prefix_counters
            .len(),
        0
    );
}

#[tokio::test]
async fn lowering_a_live_limit_is_enforced_without_another_update() {
    use holo_northbound::configuration::Provider;

    use crate::northbound::configuration::Event;

    let (mut instance, mut tx) = fixture();
    receive(&mut instance, update(&["198.51.100.1/32"], &[]));
    instance
        .neighbors
        .values_mut()
        .next()
        .unwrap()
        .config
        .prefix_limit
        .max_prefixes = Some(0);
    instance.process_event(Event::PrefixLimitUpdate);
    assert!(matches!(
        tx.try_recv().unwrap(),
        NbrTxMsg::SendMessage {
            msg: Message::Notification(_),
            ..
        }
    ));
    assert_eq!(
        instance.neighbors.values().next().unwrap().state,
        fsm::State::Idle
    );
    assert_eq!(received(&instance), 0);
}
