// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use std::sync::Arc;

use holo_protocol::{InstanceChannelsTx, ProtocolInstance};
use holo_utils::ibus::{IbusMsg, ibus_channels};
use holo_utils::policy::{
    BgpPolicyCondition, DefaultPolicyType, Policy, PolicyAction,
    PolicyCondition, PolicyStmt,
};
use holo_utils::rpki::{ValidationState, VrpTable};
use tokio::sync::mpsc;

use super::*;
use crate::instance::Instance;

#[tokio::test]
async fn revalidate_received_paths_and_discard_superseded_work() {
    holo_protocol::test::setup();
    let (input, mut channels) = Instance::protocol_input_channels();
    let tx = InstanceChannelsTx::new(
        mpsc::unbounded_channel().0,
        ibus_channels().0,
        input,
        mpsc::channel(16).0,
    );
    let mut instance = Instance::new("rov".to_owned(), Default::default(), tx);
    instance.config.identifier = Some(Ipv4Addr::LOCALHOST);
    instance.config.asn = 64512;
    instance.update();
    let (queue, jobs) = crossbeam_channel::unbounded();
    instance.state.as_mut().unwrap().policy_apply_tasks.tx = queue;

    let peer = "192.0.2.1".parse().unwrap();
    instance.neighbors.insert(peer, PeerType::External);
    let prefixes: [ipnetwork::Ipv4Network; 2] =
        ["198.51.100.0/25", "198.51.100.128/25"].map(|p| p.parse().unwrap());
    let mut table = VrpTable::default();
    for (prefix, asn) in prefixes.into_iter().zip([64513, 64514]) {
        assert!(table.update(prefix.into(), asn, 25, true));
    }
    let mut reject = PolicyStmt::new("invalid".to_owned());
    reject.condition_add(PolicyCondition::Bgp(
        BgpPolicyCondition::OriginValidation(ValidationState::Invalid),
    ));
    reject.action_add(PolicyAction::Accept(false));
    let policy = Policy {
        name: "rov".into(),
        stmts: BTreeMap::from([(reject.name.clone(), reject)]),
    };
    instance
        .shared
        .policies
        .insert(policy.name.clone(), Arc::new(policy));
    instance.shared.vrps = Some(Arc::new(table.clone()));

    let nbr = instance.neighbors.get_mut(&peer).unwrap();
    nbr.identifier = Some(Ipv4Addr::LOCALHOST);
    nbr.config.peer_as = 64513;
    nbr.config.as_path_options.replace_peer_as = true;
    nbr.state = fsm::State::Established;
    nbr.capabilities_nego.insert(
        crate::packet::message::NegotiatedCapability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        },
    );
    nbr.config.apply_policy.import_policy.insert("rov".into());
    nbr.config.apply_policy.default_import_policy =
        DefaultPolicyType::AcceptRoute;
    let index = nbr.index;

    let state = instance.state.as_mut().unwrap();
    let mut attrs = Attrs::default();
    attrs.base.nexthop = Some(peer);
    attrs.base.as_path.prepend(64513);
    process_nbr_reach_prefixes::<Ipv4Unicast>(
        nbr,
        &mut state.rib,
        prefixes.to_vec(),
        attrs,
        instance.config.asn,
        &instance.shared,
        &state.policy_apply_tasks,
    );
    let apply =
        |instance: &mut Instance,
         job: PolicyApplyMsg,
         rx: &mut crate::instance::ProtocolInputChannelsRx| {
            job.apply(&instance.tx.protocol_input.policy_result);
            let result = rx.policy_result.try_recv().unwrap();
            instance.process_protocol_msg(
                crate::tasks::messages::ProtocolInputMsg::PolicyResult(result),
            );
        };
    let states = |instance: &Instance| {
        prefixes.map(|p| {
            let adj = &instance
                .state
                .as_ref()
                .unwrap()
                .rib
                .tables
                .ipv4_unicast
                .prefixes
                .get(&p)
                .unwrap()
                .adj_rib[&index];
            (adj.in_pre().unwrap().validation, adj.in_post().is_some())
        })
    };

    for job in jobs.try_iter() {
        apply(&mut instance, job, &mut channels);
    }
    assert_eq!(
        states(&instance),
        [
            (Some(ValidationState::Valid), true),
            (Some(ValidationState::Invalid), false)
        ]
    );

    let corrected = prefixes[1].into();
    table.update(corrected, 64513, 25, true);
    instance.process_ibus_msg(IbusMsg::RpkiUpdate {
        table: Some(Arc::new(table.clone())),
        changed: Some(Arc::new(vec![corrected])),
    });
    apply(&mut instance, jobs.try_recv().unwrap(), &mut channels);
    assert!(jobs.is_empty());
    assert_eq!(states(&instance)[1], (Some(ValidationState::Valid), true));

    table.update(corrected, 64513, 25, false);
    instance.process_ibus_msg(IbusMsg::RpkiUpdate {
        table: Some(Arc::new(table)),
        changed: Some(Arc::new(vec![corrected])),
    });
    let stale_rejection = jobs.try_recv().unwrap();
    instance.process_ibus_msg(IbusMsg::RpkiUpdate {
        table: None,
        changed: None,
    });
    for job in jobs.try_iter() {
        apply(&mut instance, job, &mut channels);
    }
    apply(&mut instance, stale_rejection, &mut channels);
    assert_eq!(states(&instance), [(None, true), (None, true)]);
    assert_eq!(
        instance.neighbors.get(&peer).unwrap().state,
        fsm::State::Established
    );
}

#[cfg(target_os = "linux")]
#[path = "../../benches/rpki/full_table.rs"]
mod full_table;
