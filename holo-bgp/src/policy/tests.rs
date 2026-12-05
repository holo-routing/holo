//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_utils::bgp::Origin;
use holo_utils::policy::{
    BgpEqOperator, MatchSetRestrictedType, NeighborSet, PolicyStmt,
    RouteType as PolicyRouteType,
};
use holo_utils::protocol::Protocol;

use super::*;

fn route(origin: RouteOrigin) -> RoutePolicyInfo {
    RoutePolicyInfo::new(
        origin,
        RouteType::Internal,
        None,
        None,
        Attrs::default(),
    )
}

fn neighbor() -> RouteOrigin {
    RouteOrigin::Neighbor {
        identifier: "192.0.2.1".parse().unwrap(),
        remote_addr: "192.0.2.1".parse().unwrap(),
    }
}

fn accepts(
    route: &RoutePolicyInfo,
    conditions: &[PolicyCondition],
    accept: bool,
    default: DefaultPolicyType,
    sets: &MatchSets,
) -> bool {
    let mut statement = PolicyStmt::new("test".into());
    for condition in conditions {
        statement.condition_add(condition.clone());
    }
    statement.action_add(PolicyAction::Accept(accept));
    let policy = Arc::new(Policy {
        name: "test".into(),
        stmts: BTreeMap::from([("test".into(), statement)]),
    });
    matches!(
        process_policies(
            PolicyType::Export,
            AfiSafi::Ipv4Unicast,
            "192.0.2.0/24".parse().unwrap(),
            route,
            &[policy],
            sets,
            default,
        ),
        PolicyResult::Accept(_)
    )
}

#[test]
fn source_protocol_matches_the_actual_origin() {
    for (origin, protocol) in [
        (neighbor(), Protocol::BGP),
        (RouteOrigin::Protocol(Protocol::STATIC), Protocol::STATIC),
        (RouteOrigin::Protocol(Protocol::OSPFV2), Protocol::OSPFV2),
    ] {
        let route = route(origin);
        for candidate in [Protocol::BGP, Protocol::STATIC, Protocol::OSPFV2] {
            assert_eq!(
                accepts(
                    &route,
                    &[PolicyCondition::SrcProtocol(candidate)],
                    true,
                    DefaultPolicyType::RejectRoute,
                    &MatchSets::default(),
                ),
                candidate == protocol,
                "{origin:?} must match only {protocol:?}"
            );
        }
    }
}

#[test]
fn neighbor_set_requires_a_matching_neighbor_origin() {
    let mut sets = MatchSets::default();
    sets.neighbors.insert(
        "peer".into(),
        NeighborSet {
            name: "peer".into(),
            addrs: BTreeSet::from(["192.0.2.1".parse().unwrap()]),
        },
    );
    let condition = PolicyCondition::MatchNeighborSet("peer".into());
    for (origin, expected) in [
        (neighbor(), true),
        (RouteOrigin::Protocol(Protocol::STATIC), false),
        (
            RouteOrigin::Neighbor {
                identifier: "192.0.2.2".parse().unwrap(),
                remote_addr: "192.0.2.2".parse().unwrap(),
            },
            false,
        ),
    ] {
        assert_eq!(
            accepts(
                &route(origin),
                std::slice::from_ref(&condition),
                true,
                DefaultPolicyType::RejectRoute,
                &sets
            ),
            expected,
        );
    }
}

#[test]
fn bgp_conditions_evaluate_redistributed_route_attributes() {
    let mut route = route(RouteOrigin::Protocol(Protocol::STATIC));
    route.attrs.base.origin = Origin::Igp;
    for (condition, expected) in [
        (BgpPolicyCondition::Origin(Origin::Igp), true),
        (BgpPolicyCondition::Origin(Origin::Egp), false),
        (BgpPolicyCondition::RouteType(RouteType::Internal), true),
        (BgpPolicyCondition::RouteType(RouteType::External), false),
        (
            BgpPolicyCondition::LocalPref {
                value: 100,
                op: BgpEqOperator::Equal,
            },
            false,
        ),
        (
            BgpPolicyCondition::MatchAfiSafi {
                values: BTreeSet::from([AfiSafi::Ipv6Unicast]),
                match_type: MatchSetRestrictedType::Any,
            },
            false,
        ),
    ] {
        assert_eq!(
            accepts(
                &route,
                &[PolicyCondition::Bgp(condition)],
                true,
                DefaultPolicyType::RejectRoute,
                &MatchSets::default()
            ),
            expected,
        );
    }
}

#[test]
fn bgp_neighbor_condition_does_not_match_redistributed_routes() {
    let condition = BgpPolicyCondition::MatchNeighbor {
        value: BTreeSet::from(["192.0.2.1".parse().unwrap()]),
        match_type: MatchSetRestrictedType::Any,
    };
    for (origin, expected) in [
        (neighbor(), true),
        (RouteOrigin::Protocol(Protocol::STATIC), false),
    ] {
        assert_eq!(
            accepts(
                &route(origin),
                &[PolicyCondition::Bgp(condition.clone())],
                true,
                DefaultPolicyType::RejectRoute,
                &MatchSets::default()
            ),
            expected,
        );
    }
}

#[test]
fn unsupported_conditions_cannot_fall_through_to_accept() {
    for condition in [
        PolicyCondition::CallPolicy("other".into()),
        PolicyCondition::MatchInterface("eth0".into()),
        PolicyCondition::MatchRouteType(BTreeSet::from([
            PolicyRouteType::BgpExternal,
        ])),
    ] {
        for accept in [false, true] {
            for default in [
                DefaultPolicyType::AcceptRoute,
                DefaultPolicyType::RejectRoute,
            ] {
                assert!(!accepts(
                    &route(neighbor()),
                    std::slice::from_ref(&condition),
                    accept,
                    default,
                    &MatchSets::default()
                ));
                // A failed preceding condition must not hide an unsupported one.
                assert!(!accepts(
                    &route(neighbor()),
                    &[
                        PolicyCondition::MatchPrefixSet("missing".into()),
                        condition.clone()
                    ],
                    accept,
                    default,
                    &MatchSets::default()
                ));
            }
        }
    }
}
