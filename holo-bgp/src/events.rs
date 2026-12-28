//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use chrono::Utc;
use holo_protocol::InstanceShared;
use holo_utils::bgp::RouteType;
use holo_utils::ibus::IbusChannelsTx;
use holo_utils::ip::{IpAddrKind, IpNetworkKind};
use holo_utils::policy::{PolicyResult, PolicyType};
use holo_utils::socket::{TcpConnInfo, TcpStream, TlsStream, TransportStream};
use holo_utils::southbound::RedistributionSource;
use ipnetwork::IpNetwork;
use num_traits::FromPrimitive;

use crate::af::{AddressFamily, Ipv4Unicast, Ipv6Unicast};
use crate::debug::Debug;
use crate::error::{Error, IoError, NbrRxError};
use crate::instance::{InstanceUpView, PolicyApplyTasks};
use crate::neighbor::{ConnOrigin, Neighbor, Neighbors, PeerType, fsm};
use crate::packet::attribute::Attrs;
use crate::packet::iana::{Afi, ErrorCode, FsmErrorSubcode, Safi};
use crate::packet::message::{
    Capability, Message, MpReachNlri, MpUnreachNlri, NotificationMsg,
    RouteRefreshMsg, UpdateMsg,
};
use crate::policy::{POLICY_APPLY_BATCH_SIZE_MAX, RoutePolicyInfo};
use crate::rib::{
    AttrSetsCxt, BestRoute, Redistribute, Revalidation, Rib, Route,
    RouteOrigin, RoutingTable, SelectionState,
};
use crate::tasks::messages::output::PolicyApplyMsg;
use crate::{network, rib};

#[cfg(all(test, feature = "testing"))]
mod policy_walk_tests;

// ===== TCP connection request =====

pub(crate) fn process_tcp_accept(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    stream: TcpStream,
    conn_info: TcpConnInfo,
) -> Result<(), Error> {
    // Lookup neighbor.
    let Some(nbr) = neighbors.get_mut(&conn_info.remote_addr) else {
        return Ok(());
    };

    // Initialize the accepted stream.
    network::accepted_stream_init(
        &stream,
        nbr.remote_addr.address_family(),
        nbr.tx_ttl(),
        nbr.config.transport.ttl_security,
        nbr.config.transport.tcp_mss,
    )
    .map_err(IoError::TcpSocketError)?;

    // If BoT, init TLS connection.
    if nbr.config.transport.tls_cfg.is_some() {
        nbr.tls_accept(
            stream,
            &conn_info,
            &instance.tx.protocol_input.tls_accept,
        );
    } else {
        nbr.connection_new(
            instance,
            TransportStream::TcpStream(stream),
            conn_info,
            ConnOrigin::Remote,
        );
    }

    Ok(())
}

// ===== TCP connection established =====

pub(crate) fn process_tcp_connect(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    stream: TcpStream,
    conn_info: TcpConnInfo,
) -> Result<(), Error> {
    // Lookup neighbor.
    let Some(nbr) = neighbors.get_mut(&conn_info.remote_addr) else {
        return Ok(());
    };
    nbr.tasks.connect = None;

    // If BoT, init TLS connection.
    if nbr.config.transport.tls_cfg.is_some() {
        nbr.tls_connect(
            instance,
            stream,
            &conn_info,
            &instance.tx.protocol_input.tls_connect,
        );
    } else {
        nbr.connection_new(
            instance,
            TransportStream::TcpStream(stream),
            conn_info,
            ConnOrigin::Local,
        );
    }

    Ok(())
}

pub(crate) fn process_tls_connect(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    stream: TlsStream<TcpStream>,
    conn_info: TcpConnInfo,
) -> Result<(), Error> {
    let Some(nbr) = neighbors.get_mut(&conn_info.remote_addr) else {
        return Ok(());
    };
    nbr.tasks.connect = None;

    nbr.connection_new(
        instance,
        TransportStream::TlsStream(Box::new(stream)),
        conn_info,
        ConnOrigin::Local,
    );

    Ok(())
}

pub(crate) fn process_tls_accept(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    stream: TlsStream<TcpStream>,
    conn_info: TcpConnInfo,
) -> Result<(), Error> {
    let Some(nbr) = neighbors.get_mut(&conn_info.remote_addr) else {
        return Ok(());
    };
    nbr.tasks.accept = None;

    nbr.connection_new(
        instance,
        TransportStream::TlsStream(Box::new(stream)),
        conn_info,
        ConnOrigin::Remote,
    );

    Ok(())
}

// ===== neighbor message receipt =====

pub(crate) fn process_nbr_msg(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    nbr_addr: IpAddr,
    conn_info: Option<TcpConnInfo>,
    msg: Result<Message, NbrRxError>,
) -> Result<(), Error> {
    // Lookup neighbor.
    let Some(nbr) = neighbors.get_mut(&nbr_addr) else {
        return Ok(());
    };

    // Tell apart what arrives on a connection colliding with the neighbor's,
    // and drop what is left over from a connection since closed.
    if let Some(conn_info) = &conn_info {
        if nbr
            .colliding
            .as_ref()
            .is_some_and(|colliding| colliding.conn_info == *conn_info)
        {
            process_nbr_colliding_msg(instance, nbr, msg);
            return Ok(());
        }
        if nbr.conn_info.as_ref() != Some(conn_info) {
            return Ok(());
        }
    }

    // Process received message.
    //
    // A connection that fails while another collides with it gives way to
    // that one, rather than bringing the session down.
    match msg {
        Ok(msg) => {
            if nbr.config.trace_opts.packets_resolved.load().rx(&msg) {
                Debug::NbrMsgRx(&nbr.remote_addr, &msg).log();
            }

            // Update statistics.
            nbr.statistics.msgs_rcvd.update(&msg);

            match msg {
                Message::Open(msg) => {
                    // The neighbor's BGP Identifier resolves any collision
                    // first, which may leave this connection.
                    if !nbr.collision_resolve(instance, msg.identifier) {
                        nbr.fsm_event(instance, fsm::Event::RcvdOpen(msg));
                    }
                }
                Message::Update(msg) => {
                    nbr.fsm_event(instance, fsm::Event::RcvdUpdate);
                    if nbr.state == fsm::State::Established {
                        process_nbr_update(instance, nbr, msg)?;
                    }
                }
                Message::Notification(msg) => {
                    // Keep track of the last received notification.
                    nbr.notification_rcvd = Some((Utc::now(), msg.clone()));
                    if nbr.colliding.is_some() {
                        nbr.colliding_promote(instance);
                    } else {
                        let event = fsm::Event::RcvdNotif(msg);
                        nbr.fsm_event(instance, event);
                    }
                }
                Message::Keepalive(_) => {
                    nbr.fsm_event(instance, fsm::Event::RcvdKalive);
                }
                Message::RouteRefresh(msg) => {
                    nbr.fsm_event(instance, fsm::Event::RcvdRouteRefresh);
                    if nbr.state == fsm::State::Established {
                        process_nbr_route_refresh(instance, nbr, msg)?;
                    }
                }
            }
        }
        Err(error) => match error {
            NbrRxError::TcpConnClosed | NbrRxError::TlsError => {
                if nbr.colliding.is_some() {
                    nbr.colliding_promote(instance);
                } else {
                    nbr.fsm_event(instance, fsm::Event::ConnFail);
                }
            }
            NbrRxError::MsgDecodeError(error) => {
                if nbr.colliding.is_some() {
                    let msg = NotificationMsg::from(error);
                    nbr.message_send(Message::Notification(msg));
                    nbr.colliding_promote(instance);
                } else {
                    nbr.fsm_event(instance, fsm::Event::RcvdError(error));
                }
            }
        },
    }

    Ok(())
}

// Processes what arrives on a connection colliding with the neighbor's.
//
// The neighbor's OPEN resolves the collision, and when the connection it
// arrived on is the one kept, it is processed as it would be on any other.
// Anything else arriving before it leaves the connection: the neighbor
// closing it, as it would when it resolved the collision first, or sending
// what it had no business sending before its OPEN.
fn process_nbr_colliding_msg(
    instance: &mut InstanceUpView<'_>,
    nbr: &mut Neighbor,
    msg: Result<Message, NbrRxError>,
) {
    match msg {
        Ok(msg) => {
            if nbr.config.trace_opts.packets_resolved.load().rx(&msg) {
                Debug::NbrMsgRx(&nbr.remote_addr, &msg).log();
            }
            nbr.statistics.msgs_rcvd.update(&msg);

            match msg {
                Message::Open(msg) => {
                    if nbr.collision_resolve(instance, msg.identifier) {
                        nbr.fsm_event(instance, fsm::Event::RcvdOpen(msg));
                    }
                }
                Message::Notification(_) => nbr.colliding_close(None),
                _ => {
                    let msg = NotificationMsg::new(
                        ErrorCode::FiniteStateMachineError,
                        FsmErrorSubcode::UnexpectedMessageInOpenSent,
                    );
                    nbr.colliding_close(Some(msg));
                }
            }
        }
        Err(NbrRxError::TcpConnClosed) | Err(NbrRxError::TlsError) => {
            nbr.colliding_close(None)
        }
        Err(NbrRxError::MsgDecodeError(error)) => {
            nbr.colliding_close(Some(NotificationMsg::from(error)));
        }
    }
}

fn process_nbr_update(
    instance: &mut InstanceUpView<'_>,
    nbr: &mut Neighbor,
    msg: UpdateMsg,
) -> Result<(), Error> {
    let rib = &mut instance.state.rib;
    let ibus_tx = &instance.tx.ibus;

    // Process IPv4 reachable NLRIs.
    //
    // Use nexthop from the NEXTHOP attribute.
    if let Some(reach) = msg.reach {
        if let Some(attrs) = &msg.attrs {
            let mut attrs = attrs.clone();
            attrs.base.nexthop = Some(reach.nexthop.into());
            process_nbr_reach_prefixes::<Ipv4Unicast>(
                nbr,
                rib,
                reach.prefixes,
                attrs,
                instance.config.asn,
                instance.shared,
                &instance.state.policy_apply_tasks,
            );
        } else {
            // Treat as withdraw.
            process_nbr_unreach_prefixes::<Ipv4Unicast>(
                nbr,
                rib,
                reach.prefixes,
                ibus_tx,
            );
        }
    }

    // Process multiprotocol reachable NLRIs.
    //
    // Use nexthop(s) from the MP_REACH_NLRI attribute.
    if let Some(mp_reach) = msg.mp_reach {
        if let Some(mut attrs) = msg.attrs {
            match mp_reach {
                MpReachNlri::Ipv4Unicast { prefixes, nexthop } => {
                    attrs.base.nexthop = Some(nexthop.into());
                    process_nbr_reach_prefixes::<Ipv4Unicast>(
                        nbr,
                        rib,
                        prefixes,
                        attrs,
                        instance.config.asn,
                        instance.shared,
                        &instance.state.policy_apply_tasks,
                    );
                }
                MpReachNlri::Ipv6Unicast {
                    prefixes,
                    nexthop,
                    ll_nexthop,
                } => {
                    attrs.base.nexthop = Some(nexthop.into());
                    attrs.base.ll_nexthop = ll_nexthop;
                    process_nbr_reach_prefixes::<Ipv6Unicast>(
                        nbr,
                        rib,
                        prefixes,
                        attrs,
                        instance.config.asn,
                        instance.shared,
                        &instance.state.policy_apply_tasks,
                    );
                }
            }
        } else {
            // Treat as withdraw.
            match mp_reach {
                MpReachNlri::Ipv4Unicast { prefixes, .. } => {
                    process_nbr_unreach_prefixes::<Ipv4Unicast>(
                        nbr, rib, prefixes, ibus_tx,
                    );
                }
                MpReachNlri::Ipv6Unicast { prefixes, .. } => {
                    process_nbr_unreach_prefixes::<Ipv6Unicast>(
                        nbr, rib, prefixes, ibus_tx,
                    );
                }
            }
        }
    }

    // Process IPv4 unreachable NLRIs.
    if let Some(unreach) = msg.unreach {
        process_nbr_unreach_prefixes::<Ipv4Unicast>(
            nbr,
            rib,
            unreach.prefixes,
            ibus_tx,
        );
    }

    // Process multiprotocol unreachable NLRIs.
    if let Some(mp_unreach) = msg.mp_unreach {
        match mp_unreach {
            MpUnreachNlri::Ipv4Unicast { prefixes } => {
                process_nbr_unreach_prefixes::<Ipv4Unicast>(
                    nbr, rib, prefixes, ibus_tx,
                );
            }
            MpUnreachNlri::Ipv6Unicast { prefixes } => {
                process_nbr_unreach_prefixes::<Ipv6Unicast>(
                    nbr, rib, prefixes, ibus_tx,
                );
            }
        }
    }

    // Schedule the BGP Decision Process.
    instance.state.schedule_decision_process(instance.tx);

    Ok(())
}

fn process_nbr_reach_prefixes<A>(
    nbr: &Neighbor,
    rib: &mut Rib,
    nlri_prefixes: Vec<A::IpNetwork>,
    mut attrs: Attrs,
    local_asn: u32,
    shared: &InstanceShared,
    policy_apply_tasks: &PolicyApplyTasks,
) where
    A: AddressFamily,
{
    // Check if the address-family is enabled for this session.
    if !nbr.is_af_enabled(A::AFI, A::SAFI) {
        return;
    }

    // Initialize route origin and type.
    let origin = RouteOrigin::Neighbor {
        identifier: nbr.identifier.unwrap(),
        remote_addr: nbr.remote_addr,
    };
    let route_type = match nbr.peer_type {
        PeerType::Internal => RouteType::Internal,
        PeerType::External => RouteType::External,
    };

    let received_origin = attrs.base.origin_as(local_asn);
    if nbr.config.as_path_options.replace_peer_as {
        // Replace occurrences of the peer's AS in the AS_PATH with the local
        // autonomous system number.
        attrs.base.reconstruct_as_path();
        attrs.base.as_path.replace(nbr.config.peer_as, local_asn);
    }

    import_prefixes::<A>(
        nbr,
        rib,
        nlri_prefixes,
        attrs,
        received_origin,
        origin,
        route_type,
        shared,
        policy_apply_tasks,
    );
}

fn import_prefixes<A: AddressFamily>(
    nbr: &Neighbor,
    rib: &mut Rib,
    prefixes: Vec<A::IpNetwork>,
    attrs: Attrs,
    received_origin: Option<u32>,
    origin: RouteOrigin,
    route_type: RouteType,
    shared: &InstanceShared,
    policy_apply_tasks: &PolicyApplyTasks,
) {
    let table = A::table(&mut rib.tables);
    let route_attrs = rib.attr_sets.get_route_attr_sets(&attrs);
    let counters = table.prefix_counters.entry(nbr.index).or_default();
    let now = Instant::now();
    let version = policy_apply_tasks.next_version();
    let mut groups = BTreeMap::<_, Vec<IpNetwork>>::new();
    for prefix in prefixes {
        let validation = shared
            .vrps
            .as_ref()
            .map(|vrps| vrps.validate(prefix.into(), received_origin));
        let dest = table.prefixes.entry(prefix).or_default();
        let adj = dest.adj_rib.entry(nbr.index).or_default();
        let mut route = Route::new(route_attrs.clone(), now);
        route.policy_version = version;
        route.received_origin = received_origin;
        route.validation = validation;
        adj.update_in_pre(origin, route_type, route, counters);
        groups.entry(validation).or_default().push(prefix.into());
    }
    let cfg = nbr
        .config
        .afi_safi
        .get(&A::AFI_SAFI)
        .map(|af| &af.apply_policy)
        .unwrap_or(&nbr.config.apply_policy);
    let (policies, default_policy) = crate::policy::resolve_policies(
        cfg,
        PolicyType::Import,
        &shared.policies,
    );
    let info = RoutePolicyInfo::new(origin, route_type, None, None, attrs);
    for (validation, prefixes) in groups {
        let mut route = info.clone();
        route.validation = validation;
        policy_apply_tasks.enqueue(PolicyApplyMsg::Neighbor {
            version,
            export_validation: None,
            policy_type: PolicyType::Import,
            nbr_addr: nbr.remote_addr,
            afi_safi: A::AFI_SAFI,
            route,
            prefixes,
            policies: policies.clone(),
            match_sets: shared.policy_match_sets.clone(),
            default_policy,
        });
    }
}

fn process_nbr_unreach_prefixes<A>(
    nbr: &Neighbor,
    rib: &mut Rib,
    nlri_prefixes: Vec<A::IpNetwork>,
    ibus_tx: &IbusChannelsTx,
) where
    A: AddressFamily,
{
    // Check if the address-family is enabled for this session.
    if !nbr.is_af_enabled(A::AFI, A::SAFI) {
        return;
    }

    // Remove routes from Adj-RIB-In.
    let table = A::table(&mut rib.tables);
    let counters = table.prefix_counters.entry(nbr.index).or_default();
    for prefix in nlri_prefixes {
        let Some(dest) = table.prefixes.get_mut(&prefix) else {
            continue;
        };
        let Some(adj_rib) = dest.adj_rib.get_mut(&nbr.index) else {
            continue;
        };
        if let Some(route) = adj_rib.remove_in(counters) {
            let nexthop = route.tracking_addr();
            rib::nexthop_untrack(&mut table.nht, &prefix, nexthop, ibus_tx);
        }

        // Enqueue prefix for the BGP Decision Process.
        table.queued_prefixes.insert(prefix);
    }
}

fn process_nbr_route_refresh(
    instance: &mut InstanceUpView<'_>,
    nbr: &mut Neighbor,
    msg: RouteRefreshMsg,
) -> Result<(), Error> {
    let Some(afi) = Afi::from_u16(msg.afi) else {
        // Ignore unknown AFI.
        return Ok(());
    };
    let Some(safi) = Safi::from_u8(msg.safi) else {
        // Ignore unknown SAFI.
        return Ok(());
    };

    // RFC 2918 - Section 4:
    // If a BGP speaker receives from its peer a ROUTE-REFRESH message with
    // the <AFI, SAFI> that the speaker didn't advertise to the peer at the
    // session establishment time via capability advertisement, the speaker
    // shall ignore such a message.
    let cap = Capability::MultiProtocol { afi, safi };
    if !nbr.capabilities_adv.contains(&cap) {
        return Ok(());
    }

    match (afi, safi) {
        (Afi::Ipv4, Safi::Unicast) => {
            nbr.resend_adj_rib_out::<Ipv4Unicast>(instance);
        }
        (Afi::Ipv6, Safi::Unicast) => {
            nbr.resend_adj_rib_out::<Ipv6Unicast>(instance);
        }
        _ => {
            // Ignore unsupported AFI/SAFI combination.
            return Ok(());
        }
    }

    // Send UPDATE message(s) to the neighbor.
    let msg_list = nbr.update_queues.build_updates();
    if !msg_list.is_empty() {
        nbr.message_list_send(msg_list);
    }

    Ok(())
}

// ===== neighbor expired timeout =====

pub(crate) fn process_nbr_timer(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    nbr_addr: IpAddr,
    timer: fsm::Timer,
) -> Result<(), Error> {
    // Lookup neighbor.
    let Some(nbr) = neighbors.get_mut(&nbr_addr) else {
        return Ok(());
    };

    // A connection whose hold timer expires while another collides with it
    // gives way to that one, rather than bringing the session down.
    if timer == fsm::Timer::Hold && nbr.colliding.is_some() {
        let msg = NotificationMsg::new(ErrorCode::HoldTimerExpired, 0);
        nbr.message_send(Message::Notification(msg));
        nbr.colliding_promote(instance);
        return Ok(());
    }

    // Invoke FSM event.
    nbr.fsm_event(instance, fsm::Event::Timer(timer));

    Ok(())
}

fn current_job(version: u64, latest: Option<u64>) -> bool {
    // Older recorded conformance inputs predate policy job identifiers.
    (cfg!(feature = "testing") && version == 0) || latest == Some(version)
}

// ===== neighbor policy import result =====

pub(crate) fn process_nbr_policy_import<A>(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    nbr_addr: IpAddr,
    version: u64,
    routes: Vec<(PolicyResult<RoutePolicyInfo>, Vec<IpNetwork>)>,
) -> Result<(), Error>
where
    A: AddressFamily,
{
    // Lookup neighbor.
    let Some(nbr) = neighbors.get_mut(&nbr_addr) else {
        return Ok(());
    };
    if nbr.state < fsm::State::Established {
        return Ok(());
    }

    let rib = &mut instance.state.rib;
    let table = A::table(&mut rib.tables);
    let ibus_tx = &instance.tx.ibus;
    let now = Instant::now();
    for (result, prefixes) in routes {
        // Intern the attribute sets once for all prefixes sharing the same
        // policy result.
        let route_attrs = match &result {
            PolicyResult::Accept(rpinfo) => {
                Some(rib.attr_sets.get_route_attr_sets(&rpinfo.attrs))
            }
            PolicyResult::Reject => None,
        };

        for prefix in prefixes {
            // Get RIB destination and Adj-RIB entry. If they're gone (e.g. the
            // route was withdrawn while the policy was being applied), ignore
            // the result.
            let prefix = A::IpNetwork::get(prefix).unwrap();
            let Some(dest) = table.prefixes.get_mut(&prefix) else {
                continue;
            };
            let Some(adj_rib) = dest.adj_rib.get_mut(&nbr.index) else {
                continue;
            };

            if !current_job(version, adj_rib.in_pre().map(|r| r.policy_version))
            {
                continue;
            }
            // Update post-policy Adj-RIB-In routes.
            let nht = &mut table.nht;
            match &route_attrs {
                // The route was accepted by the import policies.
                Some(route_attrs) => {
                    let route = Route::new(route_attrs.clone(), now);
                    let old_nexthop = adj_rib
                        .in_post()
                        .map(|(route, _)| route.tracking_addr());
                    let nexthop = route.tracking_addr();
                    if adj_rib.update_in_post(route).is_some() {
                        rib::nexthop_retrack(
                            nht,
                            prefix,
                            old_nexthop,
                            nexthop,
                            ibus_tx,
                        );
                    }
                }
                // The route was rejected by the import policies.
                None => {
                    if let Some(route) = adj_rib.remove_in_post() {
                        let nexthop = route.tracking_addr();
                        rib::nexthop_untrack(nht, &prefix, nexthop, ibus_tx);
                    }
                }
            }

            // Enqueue prefix for the BGP Decision Process.
            table.queued_prefixes.insert(prefix);
        }
    }

    // Schedule the BGP Decision Process.
    instance.state.schedule_decision_process(instance.tx);

    Ok(())
}

// ===== neighbor policy export result =====

pub(crate) fn process_nbr_policy_export<A>(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
    nbr_addr: IpAddr,
    version: u64,
    routes: Vec<(PolicyResult<RoutePolicyInfo>, Vec<IpNetwork>)>,
) -> Result<(), Error>
where
    A: AddressFamily,
{
    // Lookup neighbor.
    let Some(nbr) = neighbors.get_mut(&nbr_addr) else {
        return Ok(());
    };
    if nbr.state < fsm::State::Established {
        return Ok(());
    }

    let rib = &mut instance.state.rib;
    let table = A::table(&mut rib.tables);
    let counters = table.prefix_counters.entry(nbr.index).or_default();
    let now = Instant::now();
    for (result, prefixes) in routes {
        match result {
            PolicyResult::Accept(rpinfo) => {
                // Intern the attribute sets once for all prefixes sharing the
                // same policy result.
                let route_attrs =
                    rib.attr_sets.get_route_attr_sets(&rpinfo.attrs);

                // Update route's attributes before transmission.
                let mut attrs = rpinfo.attrs;
                rib::attrs_tx_update::<A>(&mut attrs, nbr, instance.config.asn);

                let mut advertise = vec![];
                for prefix in prefixes {
                    // Get RIB destination and Adj-RIB entry. If they're gone
                    // (e.g. the route was withdrawn while the policy was being
                    // applied), ignore the result.
                    let prefix = A::IpNetwork::get(prefix).unwrap();
                    let Some(dest) = table.prefixes.get_mut(&prefix) else {
                        continue;
                    };
                    let Some(adj_rib) = dest.adj_rib.get_mut(&nbr.index) else {
                        continue;
                    };

                    if !current_job(
                        version,
                        adj_rib.out_pre().map(|r| r.policy_version),
                    ) {
                        continue;
                    }
                    // Check if the Adj-RIB-Out was updated.
                    let route = Route::new(route_attrs.clone(), now);
                    let update = adj_rib
                        .out_post()
                        .is_none_or(|old_route| old_route.attrs != route.attrs);

                    // Update post-policy Adj-RIB-Out routes.
                    if update
                        && adj_rib.update_out_post(route, counters).is_some()
                    {
                        advertise.push(prefix);
                    }
                }

                // Update neighbor's Tx queue.
                if !advertise.is_empty() {
                    let update_queue = A::update_queue(&mut nbr.update_queues);
                    update_queue
                        .reach
                        .entry(attrs)
                        .or_default()
                        .extend(advertise);
                }
            }
            PolicyResult::Reject => {
                for prefix in prefixes {
                    // Get RIB destination and Adj-RIB entry. If they're gone
                    // (e.g. the route was withdrawn while the policy was being
                    // applied), ignore the result.
                    let prefix = A::IpNetwork::get(prefix).unwrap();
                    let Some(dest) = table.prefixes.get_mut(&prefix) else {
                        continue;
                    };
                    let Some(adj_rib) = dest.adj_rib.get_mut(&nbr.index) else {
                        continue;
                    };

                    // Update post-policy Adj-RIB-Out routes.
                    if !current_job(
                        version,
                        adj_rib.out_pre().map(|r| r.policy_version),
                    ) {
                        continue;
                    }
                    if adj_rib.remove_out_post(counters).is_some() {
                        // Update neighbor's Tx queue.
                        let update_queue =
                            A::update_queue(&mut nbr.update_queues);
                        update_queue.unreach.insert(prefix);
                    }
                }
            }
        }
    }

    // Send UPDATE message(s) to the neighbor.
    let msg_list = nbr.update_queues.build_updates();
    if !msg_list.is_empty() {
        nbr.message_list_send(msg_list);
    }

    Ok(())
}

// ===== redistribute policy import result =====

pub(crate) fn process_redistribute_policy_import<A>(
    instance: &mut InstanceUpView<'_>,
    source: RedistributionSource,
    prefix: IpNetwork,
    version: u64,
    result: PolicyResult<RoutePolicyInfo>,
) -> Result<(), Error>
where
    A: AddressFamily,
{
    let rib = &mut instance.state.rib;
    let table = A::table(&mut rib.tables);
    let prefix = A::IpNetwork::get(prefix).unwrap();

    let latest = table.redistribution_inputs.get(&prefix).map(|r| r.0);
    if !current_job(version, latest) {
        return Ok(());
    }

    match result {
        PolicyResult::Accept(rpinfo) => {
            // Get prefix RIB entry.
            let dest = table.prefixes.entry(prefix).or_default();

            // Update redistributed route in the RIB.
            let route_attrs = rib.attr_sets.get_route_attr_sets(&rpinfo.attrs);
            dest.redistribute = Some(Box::new(Redistribute {
                source,
                origin: rpinfo.origin,
                route_type: RouteType::Internal,
                attrs: route_attrs,
                last_modified: Instant::now(),
                selection: SelectionState::default(),
            }));
        }
        PolicyResult::Reject => {
            // Remove redistributed route from the RIB.
            if let Some(dest) = table.prefixes.get_mut(&prefix) {
                dest.redistribute = None;
            }
        }
    }

    // Enqueue prefix and schedule the BGP Decision Process.
    table.queued_prefixes.insert(prefix);
    instance.state.schedule_decision_process(instance.tx);

    Ok(())
}

const POLICY_WALK_BATCH: usize = 8192;

// Policy definitions can be shared. Only an import reference requires
// replaying received paths. BGP does not support nested policy calls.
pub(crate) fn policy_changed(
    instance: &mut crate::instance::Instance,
    name: &str,
) {
    let config = &instance.config;
    let imports = std::iter::once(&config.apply_policy)
        .chain(config.afi_safi.values().map(|af| &af.apply_policy))
        .chain(instance.neighbors.values().flat_map(|nbr| {
            std::iter::once(&nbr.config.apply_policy)
                .chain(nbr.config.afi_safi.values().map(|af| &af.apply_policy))
        }));
    if imports
        .into_iter()
        .any(|cfg| cfg.import_policy.contains(name))
    {
        revalidate(instance, None);
    } else {
        reapply_export(instance, None, None, Some(name));
    }
}

pub(crate) fn reapply_export(
    instance: &mut crate::instance::Instance,
    peer: Option<IpAddr>,
    family: Option<holo_utils::bgp::AfiSafi>,
    policy: Option<&str>,
) {
    let Some((view, neighbors)) = instance.as_up() else {
        return;
    };
    let tables = &mut view.state.rib.tables;
    for nbr in neighbors.values().filter(|nbr| {
        nbr.state == fsm::State::Established
            && peer.is_none_or(|addr| addr == nbr.remote_addr)
    }) {
        for af in [Ipv4Unicast::AFI_SAFI, Ipv6Unicast::AFI_SAFI] {
            if family.is_some_and(|f| f != af) {
                continue;
            }
            let cfg = nbr
                .config
                .afi_safi
                .get(&af)
                .map(|af| &af.apply_policy)
                .unwrap_or(&nbr.config.apply_policy);
            if policy.is_some_and(|name| !cfg.export_policy.contains(name)) {
                continue;
            }
            // Restart even a partially completed walk on a newer change.
            match af {
                Ipv4Unicast::AFI_SAFI => {
                    tables
                        .ipv4_unicast
                        .export_walks
                        .insert(nbr.remote_addr, None);
                }
                Ipv6Unicast::AFI_SAFI => {
                    tables
                        .ipv6_unicast
                        .export_walks
                        .insert(nbr.remote_addr, None);
                }
            }
        }
    }
    if !tables.ipv4_unicast.export_walks.is_empty()
        || !tables.ipv6_unicast.export_walks.is_empty()
    {
        view.state.schedule_decision_process(view.tx);
    }
}

// Resume from a key, not a saved route: withdrawals and replacements can
// arrive between iterations. New routes take the normal dissemination path.
fn replay_exports<A: AddressFamily>(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
) -> bool {
    let table = A::table(&mut instance.state.rib.tables);
    let Some((addr, cursor)) = table.export_walks.pop_first() else {
        return false;
    };
    if let Some(nbr) = neighbors.get_mut(&addr)
        && nbr.state == fsm::State::Established
        && nbr.is_af_enabled(A::AFI, A::SAFI)
    {
        let mut routes = Vec::new();
        let mut last = None;
        let mut iter = match cursor {
            None => table.prefixes.iter(),
            Some(key) => table.prefixes.iter_from(&key, false),
        };
        for (prefix, dest) in iter.by_ref().take(POLICY_WALK_BATCH) {
            last = Some(prefix);
            if let Some(local) = dest.local.as_deref() {
                let route = BestRoute::from(local);
                if nbr.distribute_filter(&route) {
                    routes.push((prefix, route));
                }
            }
        }
        if iter.next().is_some() {
            table.export_walks.insert(addr, last);
        }
        if !routes.is_empty() {
            advertise_routes::<A>(
                nbr,
                table,
                routes.iter().map(|(p, r)| (*p, r)).collect(),
                &mut instance.state.rib.attr_sets,
                instance.state.router_id,
                instance.config.asn,
                instance.shared,
                &instance.state.policy_apply_tasks,
            );
        }
    }
    !table.export_walks.is_empty()
}

/// Reapply policy locally, including paths previously rejected by ROV.
pub(crate) fn revalidate(
    instance: &mut crate::instance::Instance,
    changed: Option<&[IpNetwork]>,
) {
    let Some((mut view, neighbors)) = instance.as_up() else {
        return;
    };
    revalidate_af::<Ipv4Unicast>(&mut view, neighbors, changed);
    revalidate_af::<Ipv6Unicast>(&mut view, neighbors, changed);
    view.state.schedule_decision_process(view.tx);
}

fn revalidate_af<A: AddressFamily>(
    instance: &mut InstanceUpView<'_>,
    neighbors: &Neighbors,
    changed: Option<&[IpNetwork]>,
) {
    let table = A::table(&mut instance.state.rib.tables);
    // Small RTR deltas stay selective. Never materialize an unbounded
    // covering subtree (a single /0 can cover the entire table).
    if let Some(changes) = changed.filter(|v| v.len() <= POLICY_WALK_BATCH) {
        let covers = changes.iter().copied().filter_map(A::IpNetwork::get);
        let affected: Vec<_> = covers
            .clone()
            .flat_map(|cover| table.prefixes.children(&cover).map(|(p, _)| p))
            .take(POLICY_WALK_BATCH + 1)
            .collect();
        let redistributed: Vec<_> = covers
            .flat_map(|cover| table.redistribution_inputs.children(&cover))
            .take(POLICY_WALK_BATCH + 1)
            .map(|(p, (_, input))| (p, input.clone()))
            .collect();
        if affected.len() <= POLICY_WALK_BATCH
            && redistributed.len() <= POLICY_WALK_BATCH
        {
            revalidate_batch::<A>(
                instance,
                neighbors,
                affected.into_iter().collect::<BTreeSet<_>>(),
                true,
            );
            for (prefix, input) in
                redistributed.into_iter().collect::<BTreeMap<_, _>>()
            {
                crate::ibus::rx::redistribute::<A>(instance, prefix, input);
            }
            return;
        }
    }
    table.revalidation = Some(Revalidation::Routes(None));
    resume_revalidation::<A>(instance, neighbors);
}

fn resume_revalidation<A: AddressFamily>(
    instance: &mut InstanceUpView<'_>,
    neighbors: &Neighbors,
) {
    let table = A::table(&mut instance.state.rib.tables);
    match table.revalidation.take() {
        None => (),
        Some(Revalidation::Routes(cursor)) => {
            let mut iter = match cursor {
                Some(key) => table.prefixes.iter_from(&key, false),
                None => table.prefixes.iter(),
            };
            let batch: Vec<_> = iter
                .by_ref()
                .take(POLICY_WALK_BATCH)
                .map(|(p, _)| p)
                .collect();
            if iter.next().is_some() {
                table.revalidation =
                    Some(Revalidation::Routes(batch.last().copied()));
            } else if !table.redistribution_inputs.is_empty() {
                table.revalidation = Some(Revalidation::Redistribution(None));
            }
            revalidate_batch::<A>(instance, neighbors, batch, false);
        }
        Some(Revalidation::Redistribution(cursor)) => {
            let mut iter = match cursor {
                Some(key) => table.redistribution_inputs.iter_from(&key, false),
                None => table.redistribution_inputs.iter(),
            };
            let batch: Vec<_> = iter
                .by_ref()
                .take(POLICY_WALK_BATCH)
                .map(|(p, (_, input))| (p, input.clone()))
                .collect();
            if iter.next().is_some() {
                table.revalidation = Some(Revalidation::Redistribution(
                    batch.last().map(|(p, _)| *p),
                ));
            }
            for (prefix, input) in batch {
                crate::ibus::rx::redistribute::<A>(instance, prefix, input);
            }
        }
    }
}

fn revalidate_batch<A: AddressFamily>(
    instance: &mut InstanceUpView<'_>,
    neighbors: &Neighbors,
    affected: impl IntoIterator<Item = A::IpNetwork>,
    check_validation: bool,
) {
    let table = A::table(&mut instance.state.rib.tables);
    let mut groups = BTreeMap::new();
    for prefix in affected {
        let dest = table.prefixes.get(&prefix).unwrap();
        for adj in dest.adj_rib.values().filter_map(|adj| adj.adj_in()) {
            if check_validation
                && adj.pre.validation
                    == instance.shared.vrps.as_ref().map(|table| {
                        table.validate(prefix.into(), adj.pre.received_origin)
                    })
            {
                continue;
            }
            let key = (
                adj.origin,
                adj.route_type,
                adj.pre.attrs.key(),
                adj.pre.received_origin,
            );
            let (_, prefixes) = groups
                .entry(key)
                .or_insert_with(|| (adj.pre.attrs.clone(), Vec::new()));
            prefixes.push(prefix);
        }
        if dest.local.is_some() {
            table.reexport.insert(prefix);
            table.queued_prefixes.insert(prefix);
        }
    }

    for ((origin, route_type, _, received_origin), (attrs, prefixes)) in groups
    {
        let RouteOrigin::Neighbor { remote_addr, .. } = origin else {
            continue;
        };
        let Some(nbr) = neighbors.get(&remote_addr) else {
            continue;
        };
        for batch in prefixes.chunks(POLICY_APPLY_BATCH_SIZE_MAX) {
            import_prefixes::<A>(
                nbr,
                &mut instance.state.rib,
                batch.to_vec(),
                attrs.get(),
                received_origin,
                origin,
                route_type,
                instance.shared,
                &instance.state.policy_apply_tasks,
            );
        }
    }
}

// ===== BGP decision process =====

pub(crate) fn decision_process(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
) -> Result<(), Error> {
    // A continuation is a new protocol event, so peer input and timers
    // can run between batches even on a single-threaded instance.
    resume_revalidation::<Ipv4Unicast>(instance, neighbors);
    resume_revalidation::<Ipv6Unicast>(instance, neighbors);
    // Run the decision process for all address families.
    decision_process_af::<Ipv4Unicast>(instance, neighbors)?;
    decision_process_af::<Ipv6Unicast>(instance, neighbors)?;

    // Release interned attribute sets no longer referenced by any route.
    let more_v4 = replay_exports::<Ipv4Unicast>(instance, neighbors);
    let more_v6 = replay_exports::<Ipv6Unicast>(instance, neighbors);
    let tables = &instance.state.rib.tables;
    if more_v4
        || more_v6
        || tables.ipv4_unicast.revalidation.is_some()
        || tables.ipv6_unicast.revalidation.is_some()
        || !tables.ipv4_unicast.queued_prefixes.is_empty()
        || !tables.ipv6_unicast.queued_prefixes.is_empty()
    {
        instance.tx.protocol_input.trigger_decision_process();
    } else {
        instance.state.rib.attr_sets.sweep();
    }

    Ok(())
}

fn decision_process_af<A>(
    instance: &mut InstanceUpView<'_>,
    neighbors: &mut Neighbors,
) -> Result<(), Error>
where
    A: AddressFamily,
{
    // Get route selection configuration for the address family.
    let selection_cfg = &instance
        .config
        .afi_safi
        .get(&A::AFI_SAFI)
        .map(|afi_safi| &afi_safi.route_selection)
        .unwrap_or(&instance.config.route_selection);

    // Get multipath configuration for the address family.
    let mpath_cfg = &instance
        .config
        .afi_safi
        .get(&A::AFI_SAFI)
        .map(|afi_safi| &afi_safi.multipath)
        .unwrap_or(&instance.config.multipath);

    // Phase 2: Route Selection.
    //
    // Process each queued destination in the RIB.
    let table = A::table(&mut instance.state.rib.tables);
    let queued_prefixes: Vec<_> =
        std::iter::from_fn(|| table.queued_prefixes.pop_first())
            .take(POLICY_WALK_BATCH)
            .collect();
    let mut reach = vec![];
    let mut unreach = vec![];
    for prefix in queued_prefixes.iter().copied() {
        let Some(dest) = table.prefixes.get_mut(&prefix) else {
            continue;
        };

        let reexport = table.reexport.remove(&prefix);
        // Perform best-path selection for the destination.
        let best_route = rib::best_path::<A>(
            dest,
            instance.config.asn,
            instance.state.router_id,
            neighbors,
            &table.nht,
            selection_cfg,
        );

        // Update the Loc-RIB with the best path.
        let old_origin = dest.local.as_ref().map(|local| local.origin);
        let changed = rib::loc_rib_update::<A>(
            prefix,
            dest,
            best_route.clone(),
            &table.updated_nexthops,
            neighbors,
            selection_cfg,
            mpath_cfg,
            &instance.config.distance,
            &instance.config.trace_opts,
            &instance.tx.ibus,
        );

        // Update the per-peer installed prefix counters if the origin of the
        // Loc-RIB route has changed.
        let new_origin = dest.local.as_ref().map(|local| local.origin);
        if old_origin != new_origin {
            if let Some(RouteOrigin::Neighbor { remote_addr, .. }) = old_origin
                && let Some(nbr) = neighbors.get(&remote_addr)
                && let Some(counters) =
                    table.prefix_counters.get_mut(&nbr.index)
            {
                counters.installed = counters.installed.saturating_sub(1);
            }
            if let Some(RouteOrigin::Neighbor { remote_addr, .. }) = new_origin
                && let Some(nbr) = neighbors.get(&remote_addr)
            {
                let counters =
                    table.prefix_counters.entry(nbr.index).or_default();
                counters.installed = counters.installed.saturating_add(1);
            }
        }

        // Skip route dissemination if the Loc-RIB entry hasn't changed.
        if !changed && !reexport {
            continue;
        }

        // Group best routes and unfeasible routes separately.
        match best_route {
            Some(best_route) => reach.push((prefix, best_route)),
            None => unreach.push(prefix),
        }
    }

    // Preserve nexthop changes for destinations deferred to later batches.
    if table.queued_prefixes.is_empty() {
        table.updated_nexthops.clear();
    }

    // Phase 3: Route Dissemination.
    if !reach.is_empty() || !unreach.is_empty() {
        for nbr in neighbors
            .values_mut()
            .filter(|nbr| nbr.state == fsm::State::Established)
        {
            // Skip neighbors that haven't this address-family enabled.
            if !nbr.is_af_enabled(A::AFI, A::SAFI) {
                continue;
            }

            // Evaluate routes eligible for distribution to this neighbor.
            //
            // Any routes that fail to meet the distribution criteria are
            // marked as unreachable to ensure previous advertisements are
            // withdrawn.
            let mut nbr_unreach = unreach.clone();
            let mut nbr_reach = Vec::with_capacity(reach.len());
            for (prefix, route) in &reach {
                if nbr.distribute_filter(route) {
                    nbr_reach.push((*prefix, route.as_ref()));
                } else {
                    nbr_unreach.push(*prefix);
                }
            }

            // Withdraw unfeasible routes immediately.
            if !nbr_unreach.is_empty() {
                withdraw_routes::<A>(nbr, table, &nbr_unreach);
            }

            // Advertise best routes.
            if !nbr_reach.is_empty() {
                advertise_routes::<A>(
                    nbr,
                    table,
                    nbr_reach,
                    &mut instance.state.rib.attr_sets,
                    instance.state.router_id,
                    instance.config.asn,
                    instance.shared,
                    &instance.state.policy_apply_tasks,
                );
            }
        }
    }

    // Remove routing table entries that no longer hold any data.
    for prefix in queued_prefixes {
        if let prefix_trie::map::Entry::Occupied(entry) =
            table.prefixes.entry(prefix)
        {
            let dest = entry.get();
            if dest.local.is_none()
                && dest.adj_rib.values().all(|adj_rib| adj_rib.is_empty())
            {
                entry.remove();
            }
        }
    }

    Ok(())
}

fn withdraw_routes<A>(
    nbr: &mut Neighbor,
    table: &mut RoutingTable<A>,
    routes: &[A::IpNetwork],
) where
    A: AddressFamily,
{
    // Update Adj-RIB-Out.
    let counters = table.prefix_counters.entry(nbr.index).or_default();
    for prefix in routes {
        let dest = table.prefixes.get_mut(prefix).unwrap();
        let Some(adj_rib) = dest.adj_rib.get_mut(&nbr.index) else {
            continue;
        };

        if adj_rib.remove_out(counters) {
            let update_queue = A::update_queue(&mut nbr.update_queues);
            update_queue.unreach.insert(*prefix);
        }
    }

    // Send UPDATE message(s) to the neighbor.
    let msg_list = nbr.update_queues.build_updates();
    if !msg_list.is_empty() {
        nbr.message_list_send(msg_list);
    }
}

pub(crate) fn advertise_routes<A>(
    nbr: &mut Neighbor,
    table: &mut RoutingTable<A>,
    routes: Vec<(A::IpNetwork, &BestRoute)>,
    attr_sets: &mut AttrSetsCxt,
    router_id: Ipv4Addr,
    local_as: u32,
    shared: &InstanceShared,
    policy_apply_tasks: &PolicyApplyTasks,
) where
    A: AddressFamily,
{
    // Get policy configuration for the address family.
    let apply_policy_cfg = &nbr
        .config
        .afi_safi
        .get(&A::AFI_SAFI)
        .map(|afi_safi| &afi_safi.apply_policy)
        .unwrap_or(&nbr.config.apply_policy);

    // Update pre-policy Adj-RIB-Out routes, grouping prefixes whose routes
    // share the same origin, type and interned attribute set so a single
    // route policy info is carried per distinct set.
    let version = policy_apply_tasks.next_version();
    let mut updated_attrs = HashMap::new();
    let mut groups: BTreeMap<_, (RoutePolicyInfo, Vec<IpNetwork>)> =
        BTreeMap::new();
    for (prefix, route) in routes {
        // Update route's attributes before the export policies are applied.
        let route_attrs = updated_attrs
            .entry((route.attrs.key(), route.origin))
            .or_insert_with(|| {
                let mut attrs = route.attrs.get();
                rib::attrs_export_update::<A>(
                    &mut attrs, nbr, route, router_id,
                );
                attr_sets.get_route_attr_sets(&attrs)
            })
            .clone();

        // Store the route in the neighbor's pre-policy Adj-RIB-Out.
        let dest = table.prefixes.get_mut(&prefix).unwrap();
        let adj_rib = dest.adj_rib.entry(nbr.index).or_default();
        adj_rib.update_out_pre(Route {
            attrs: route_attrs.clone(),
            policy_version: version,
            received_origin: None,
            validation: None,
            last_modified: route.last_modified,
        });

        // Add the prefix to the group matching the route's attribute set.
        let key = (route.origin, route.route_type, route_attrs.key());
        let (_, prefixes) = groups.entry(key).or_insert_with(|| {
            let rpinfo = RoutePolicyInfo::new(
                route.origin,
                route.route_type,
                None,
                None,
                route_attrs.get(),
            );
            (rpinfo, vec![])
        });
        prefixes.push(prefix.into());
    }

    let (policies, default_policy) = crate::policy::resolve_policies(
        apply_policy_cfg,
        PolicyType::Export,
        &shared.policies,
    );
    // Enqueue export policy application, one message per group. Large groups
    // are split into fixed-size batches so their processing is spread across
    // all policy tasks.
    for (route, prefixes) in groups.into_values() {
        for prefixes in prefixes.chunks(POLICY_APPLY_BATCH_SIZE_MAX) {
            let msg = PolicyApplyMsg::Neighbor {
                version,
                export_validation: shared.vrps.clone().map(|t| (local_as, t)),
                policy_type: PolicyType::Export,
                nbr_addr: nbr.remote_addr,
                afi_safi: A::AFI_SAFI,
                prefixes: prefixes.to_vec(),
                route: route.clone(),
                policies: policies.clone(),
                match_sets: shared.policy_match_sets.clone(),
                default_policy,
            };
            policy_apply_tasks.enqueue(msg);
        }
    }
}

#[cfg(all(test, feature = "testing"))]
mod rpki_tests;
