//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use derive_new::new;
use holo_utils::bgp::{AfiSafi, RouteType};
use holo_utils::ip::{IpAddrKind, IpNetworkKind};
use holo_utils::policy::{
    BgpNexthop, BgpPolicyAction, BgpPolicyCondition, BgpSetCommMethod,
    BgpSetCommOptions, BgpSetMed, DefaultPolicyType, MatchSetType, MatchSets,
    MetricModification, Policy, PolicyAction, PolicyCondition, PolicyResult,
    PolicyType,
};
use holo_utils::southbound::{RedistributionSource, RouteOpaqueAttrs};
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use tokio::sync::mpsc::UnboundedSender;

use crate::packet::attribute::{Attrs, CommList, CommType};
use crate::rib::RouteOrigin;
use crate::tasks::messages::input::PolicyResultMsg;

// Maximum number of prefixes carried by a single policy apply message.
pub(crate) const POLICY_APPLY_BATCH_SIZE_MAX: usize = 4096;

// Represents a simplified version of `Route`, containing only information
// relevant for the application of routing policies.
#[derive(Clone, Debug)]
#[derive(new)]
#[skip_serializing_none]
#[derive(Deserialize, Serialize)]
pub struct RoutePolicyInfo {
    #[new(default)]
    pub validation: Option<holo_utils::rpki::ValidationState>,
    pub origin: RouteOrigin,
    pub route_type: RouteType,
    pub tag: Option<u32>,
    pub opaque_attrs: Option<RouteOpaqueAttrs>,
    pub attrs: Attrs,
}

/// Policy definitions arrive on the internal bus independently of peer
/// configuration. An unresolved reference must not turn into a permit.
pub(crate) fn resolve_policies(
    cfg: &holo_utils::policy::ApplyPolicyCfg,
    kind: PolicyType,
    definitions: &holo_utils::policy::Policies,
) -> (Vec<Arc<Policy>>, DefaultPolicyType) {
    let (names, default) = match kind {
        PolicyType::Import => (&cfg.import_policy, cfg.default_import_policy),
        PolicyType::Export => (&cfg.export_policy, cfg.default_export_policy),
    };
    match names
        .iter()
        .map(|name| definitions.get(name).cloned())
        .collect::<Option<Vec<_>>>()
    {
        Some(policies) => (policies, default),
        None => (Vec::new(), DefaultPolicyType::RejectRoute),
    }
}

// ===== global functions =====

// Applies neighbor import or export routing policies to a list of prefixes
// sharing the same attributes and sends the resulting policy decisions to
// the specified channel.
pub(crate) fn neighbor_apply(
    version: u64,
    export_validation: Option<(u32, &holo_utils::rpki::VrpTable)>,
    policy_type: PolicyType,
    nbr_addr: IpAddr,
    afi_safi: AfiSafi,
    prefixes: Vec<IpNetwork>,
    rpinfo: RoutePolicyInfo,
    policies: &[Arc<Policy>],
    match_sets: &MatchSets,
    default_policy: DefaultPolicyType,
    policy_resultp: &UnboundedSender<PolicyResultMsg>,
) {
    // Process policies for each prefix and collect the results, keeping
    // prefixes with the same result grouped so their shared attribute set is
    // carried only once.
    let mut results = vec![];
    let mut accepted = vec![];
    let mut rejected = vec![];
    let mut modified: BTreeMap<Attrs, Vec<IpNetwork>> = BTreeMap::new();
    for prefix in prefixes {
        match process_policies(
            export_validation,
            policy_type,
            afi_safi,
            prefix,
            &rpinfo,
            policies,
            match_sets,
            default_policy,
        ) {
            PolicyResult::Accept(Cow::Borrowed(_)) => {
                accepted.push(prefix);
            }
            PolicyResult::Accept(Cow::Owned(rpinfo)) => {
                modified.entry(rpinfo.attrs).or_default().push(prefix);
            }
            PolicyResult::Reject => rejected.push(prefix),
        }
    }

    // Routes accepted with modified attributes, one group per distinct set.
    results.extend(modified.into_iter().map(|(attrs, prefixes)| {
        let rpinfo = RoutePolicyInfo {
            attrs,
            ..rpinfo.clone()
        };
        (PolicyResult::Accept(rpinfo), prefixes)
    }));

    // Routes accepted with unmodified attributes.
    if !accepted.is_empty() {
        results.push((PolicyResult::Accept(rpinfo), accepted));
    }

    // Rejected routes.
    if !rejected.is_empty() {
        results.push((PolicyResult::Reject, rejected));
    }

    // Send the resulting policy decisions to the specified channel.
    let _ = policy_resultp.send(PolicyResultMsg::Neighbor {
        version,
        policy_type,
        nbr_addr,
        afi_safi,
        routes: results,
    });
}

// Applies redistribution import routing policies to the provided route and
// sends the resulting policy decision to the specified channel.
pub(crate) fn redistribute_apply(
    version: u64,
    afi_safi: AfiSafi,
    source: RedistributionSource,
    prefix: IpNetwork,
    rpinfo: RoutePolicyInfo,
    policies: &[Arc<Policy>],
    match_sets: &MatchSets,
    default_policy: DefaultPolicyType,
    policy_resultp: &UnboundedSender<PolicyResultMsg>,
) {
    // Process routing policies.
    let result = process_policies(
        None,
        PolicyType::Import,
        afi_safi,
        prefix,
        &rpinfo,
        policies,
        match_sets,
        default_policy,
    )
    .map(Cow::into_owned);

    // Send the resulting policy decision to the specified channel.
    let _ = policy_resultp.send(PolicyResultMsg::Redistribute {
        version,
        afi_safi,
        source,
        prefix,
        result,
    });
}

// ===== helper functions =====

// Processes routing policies for a specific route and returns the policy
// result.
//
// The route policy info is cloned only when a policy action modifies it; the
// borrowed variant of the returned copy-on-write value means the route was
// accepted unmodified.
fn process_policies<'a>(
    export_validation: Option<(u32, &holo_utils::rpki::VrpTable)>,
    policy_type: PolicyType,
    afi_safi: AfiSafi,
    prefix: IpNetwork,
    rpinfo: &'a RoutePolicyInfo,
    policies: &[Arc<Policy>],
    match_sets: &MatchSets,
    default_policy: DefaultPolicyType,
) -> PolicyResult<Cow<'a, RoutePolicyInfo>> {
    let mut rpinfo = Cow::Borrowed(rpinfo);

    let mut accepted = false;
    // On export, evaluate ROV statements against the final origin after the
    // ordinary outbound transformations. A terminal ordinary reject still wins.
    let rov_condition = holo_utils::policy::PolicyConditionType::Bgp(
        holo_utils::policy::BgpPolicyConditionType::OriginValidation,
    );
    let stages: &[bool] = if policy_type == PolicyType::Export {
        &[false, true]
    } else {
        &[false]
    };
    for &validation_stage in stages {
        let mut matched_validation = None;
        let mut export_state = None;
        for stmt in policies.iter().flat_map(|policy| policy.stmts.values()) {
            if policy_type == PolicyType::Export
                && stmt.conditions.contains_key(&rov_condition)
                    != validation_stage
            {
                continue;
            }
            let validation = if validation_stage {
                export_validation.map(|(asn, table)| {
                    *export_state.get_or_insert_with(|| {
                        table.validate(prefix, rpinfo.attrs.base.origin_as(asn))
                    })
                })
            } else {
                rpinfo.validation
            };
            // Check if all conditions in the policy statement are satisfied.
            if !stmt.conditions.values().all(|condition| {
                process_stmt_condition(
                    afi_safi, &prefix, &rpinfo, condition, match_sets,
                    validation,
                )
            }) {
                continue;
            }

            if validation_stage {
                matched_validation = validation;
            }
            // Process actions defined in the policy statement.
            let mut accept = false;
            for action in stmt.actions.values() {
                // The "policy-result" action doesn't modify the route, so
                // handle it here to keep the route policy info borrowed.
                if let PolicyAction::Accept(value) = action {
                    if !*value {
                        return PolicyResult::Reject;
                    }
                    accept = true;
                    continue;
                }

                process_stmt_action(
                    &prefix,
                    rpinfo.origin,
                    &mut rpinfo.to_mut().attrs,
                    action,
                    policy_type,
                    match_sets,
                );
            }

            // An "accept-route" action terminates the evaluation of the policy
            // chain.
            if accept {
                accepted = true;
                break;
            }
        }
        // A conditional path rewrite must not advertise a route whose final
        // state contradicts the condition that permitted it.
        if let (Some(matched), Some((asn, table))) =
            (matched_validation, export_validation)
            && table.validate(prefix, rpinfo.attrs.base.origin_as(asn))
                != matched
        {
            return PolicyResult::Reject;
        }
    }

    // Apply the default policy once the end of the policy chain is reached
    // without a final route disposition.
    if !accepted && default_policy == DefaultPolicyType::RejectRoute {
        return PolicyResult::Reject;
    }

    PolicyResult::Accept(rpinfo)
}

// Processes a single condition statement within a routing policy.
//
// Returns a boolean value indicating whether the condition is met.
fn process_stmt_condition(
    afi_safi: AfiSafi,
    prefix: &IpNetwork,
    rpinfo: &RoutePolicyInfo,
    condition: &PolicyCondition,
    match_sets: &MatchSets,
    validation: Option<holo_utils::rpki::ValidationState>,
) -> bool {
    let attrs = &rpinfo.attrs;
    match condition {
        // "source-protocol"
        PolicyCondition::SrcProtocol(value) => {
            let RouteOrigin::Protocol(protocol) = &rpinfo.origin else {
                return true;
            };

            protocol == value
        }
        // "match-interface"
        PolicyCondition::MatchInterface(_value) => {
            // TODO
            true
        }
        // "match-prefix-set"
        PolicyCondition::MatchPrefixSet(value) => {
            let af = prefix.address_family();
            match_sets
                .prefixes
                .get(&(value.clone(), af))
                .is_some_and(|set| set.matches(prefix))
        }
        // "match-neighbor-set"
        PolicyCondition::MatchNeighborSet(value) => {
            let RouteOrigin::Neighbor { remote_addr, .. } = &rpinfo.origin
            else {
                return true;
            };

            match_sets
                .neighbors
                .get(value)
                .is_some_and(|set| set.addrs.contains(remote_addr))
        }
        // "match-tag-set"
        PolicyCondition::MatchTagSet(value) => {
            if let Some(tag) = &rpinfo.tag
                && let Some(set) = match_sets.tags.get(value)
            {
                set.tags.contains(tag)
            } else {
                false
            }
        }
        // "match-route-type"
        PolicyCondition::MatchRouteType(_value) => {
            let Some(_opaque_attrs) = &rpinfo.opaque_attrs else {
                return true;
            };

            // TODO
            true
        }
        // "bgp-conditions"
        PolicyCondition::Bgp(condition) => {
            if let BgpPolicyCondition::OriginValidation(state) = condition {
                return validation == Some(*state);
            }
            let RouteOrigin::Neighbor { remote_addr, .. } = &rpinfo.origin
            else {
                return true;
            };

            match condition {
                BgpPolicyCondition::OriginValidation(_) => unreachable!(),
                // "local-pref"
                BgpPolicyCondition::LocalPref { value, op } => attrs
                    .base
                    .local_pref
                    .is_some_and(|local_pref| op.compare(&local_pref, value)),
                // "med"
                BgpPolicyCondition::Med { value, op } => {
                    attrs.base.med.is_some_and(|med| op.compare(&med, value))
                }
                // "origin-eq"
                BgpPolicyCondition::Origin(origin) => {
                    attrs.base.origin == *origin
                }
                // "match-afi-safi"
                BgpPolicyCondition::MatchAfiSafi { values, match_type } => {
                    match_type.compare(values, &afi_safi)
                }
                // "match-neighbor"
                BgpPolicyCondition::MatchNeighbor { value, match_type } => {
                    match_type.compare(value, remote_addr)
                }
                // "route-type"
                BgpPolicyCondition::RouteType(value) => {
                    rpinfo.route_type == *value
                }
                // "community-count"
                BgpPolicyCondition::CommCount { value, op } => {
                    let count = attrs
                        .comm
                        .as_ref()
                        .map_or(0, |comm| comm.0.len() as u32);
                    op.compare(&count, value)
                }
                // "as-path-length"
                BgpPolicyCondition::AsPathLen { value, op } => {
                    op.compare(&(attrs.base.as_path.path_length()), value)
                }
                // "match-community-set"
                BgpPolicyCondition::MatchCommSet { value, match_type } => {
                    let set = match_sets.bgp.comms.get(value).unwrap();
                    match_comm_set(*match_type, set, &attrs.comm)
                }
                // "match-ext-community-set"
                BgpPolicyCondition::MatchExtCommSet { value, match_type } => {
                    let set = match_sets.bgp.ext_comms.get(value).unwrap();
                    match_comm_set(*match_type, set, &attrs.ext_comm)
                }
                // "match-ipv6-ext-community-set"
                BgpPolicyCondition::MatchExtv6CommSet { value, match_type } => {
                    let set = match_sets.bgp.extv6_comms.get(value).unwrap();
                    match_comm_set(*match_type, set, &attrs.extv6_comm)
                }
                // "match-large-community-set"
                BgpPolicyCondition::MatchLargeCommSet { value, match_type } => {
                    let set = match_sets.bgp.large_comms.get(value).unwrap();
                    match_comm_set(*match_type, set, &attrs.large_comm)
                }
                // "match-as-path-set"
                BgpPolicyCondition::MatchAsPathSet { value, match_type } => {
                    let set = match_sets.bgp.as_paths.get(value).unwrap();
                    let asns = attrs.base.as_path.iter().collect();
                    match_type.compare(set, &asns)
                }
                // "match-next-hop-set"
                BgpPolicyCondition::MatchNexthopSet { value, match_type } => {
                    let nexthop = match attrs.base.nexthop {
                        Some(nexthop) => BgpNexthop::Addr(nexthop),
                        None => BgpNexthop::NexthopSelf,
                    };
                    let set = match_sets.bgp.nexthops.get(value).unwrap();
                    match_type.compare(set, &nexthop)
                }
            }
        }
        // Ignore unsupported conditions.
        _ => true,
    }
}

// Processes a single action statement within a routing policy, updating the
// route's attributes accordingly.
fn process_stmt_action(
    prefix: &IpNetwork,
    origin: RouteOrigin,
    attrs: &mut Attrs,
    action: &PolicyAction,
    policy_type: PolicyType,
    match_sets: &MatchSets,
) {
    match action {
        // "set-metric"
        PolicyAction::SetMetric { value, mod_type } => match mod_type {
            MetricModification::Set => {
                attrs.base.med = Some(*value);
            }
            MetricModification::Add => {
                if let Some(med) = &mut attrs.base.med {
                    *med = med.saturating_add(*value);
                }
            }
            MetricModification::Subtract => {
                if let Some(med) = &mut attrs.base.med {
                    *med = med.saturating_sub(*value);
                }
            }
        },
        // "bgp-actions"
        PolicyAction::Bgp(action) => match action {
            // "set-route-origin"
            BgpPolicyAction::SetRouteOrigin(origin) => {
                attrs.base.origin = *origin
            }
            // "set-local-pref"
            BgpPolicyAction::SetLocalPref(local_pref) => {
                attrs.base.local_pref = Some(*local_pref);
            }
            // "set-next-hop"
            BgpPolicyAction::SetNexthop(set_nexthop) => {
                match set_nexthop {
                    BgpNexthop::Addr(addr) => {
                        // Ignore an address of another address family than
                        // the route's. An IPv4 route can only have an IPv6
                        // next hop with the extended next hop encoding of RFC
                        // 8950, which isn't supported yet, and an IPv6 route
                        // can't have an IPv4 next hop.
                        if addr.address_family() != prefix.address_family() {
                            return;
                        }

                        attrs.base.nexthop = Some(*addr);
                    }
                    BgpNexthop::NexthopSelf => {
                        // Ignore the action in the import direction, as it
                        // would install a route with a local address as next
                        // hop.
                        if policy_type == PolicyType::Import {
                            return;
                        }

                        // Unsetting the next hop leaves it to be resolved to
                        // the source address of the session at transmission
                        // time.
                        attrs.base.nexthop = None;
                    }
                    BgpNexthop::Special(special) => {
                        // Ignore the action in the export direction, as
                        // discarding traffic is a local decision that can't
                        // be advertised, and for redistributed routes, which
                        // BGP doesn't install.
                        if policy_type == PolicyType::Export
                            || origin.is_local()
                        {
                            return;
                        }

                        // The next hop, and the link-local next hop if any,
                        // are left unchanged, as they're still the ones
                        // advertised to peers, and a later statement can
                        // still set them.
                        attrs.base.nexthop_special = Some(*special);
                        return;
                    }
                }

                // The link-local next hop identifies the router that
                // advertised the route, which is no longer the requested
                // next hop.
                attrs.base.ll_nexthop = None;
            }
            // "set-med"
            BgpPolicyAction::SetMed(set_med) => match set_med {
                BgpSetMed::Add(value) => {
                    if let Some(med) = &mut attrs.base.med {
                        *med = med.saturating_add(*value);
                    }
                }
                BgpSetMed::Subtract(value) => {
                    if let Some(med) = &mut attrs.base.med {
                        *med = med.saturating_sub(*value);
                    }
                }
                BgpSetMed::Set(value) => {
                    attrs.base.med = Some(*value);
                }
                BgpSetMed::Igp => {
                    // TODO
                }
                BgpSetMed::MedPlusIgp => {
                    // TODO
                }
            },
            // "set-as-path-prepend"
            BgpPolicyAction::SetAsPathPrepent { asn, repeat } => {
                for _ in 0..repeat.unwrap_or(1) {
                    attrs.base.as_path.prepend(*asn);
                }
            }
            // "set-community"
            BgpPolicyAction::SetComm { options, method } => {
                action_set_comm(
                    options,
                    method,
                    &match_sets.bgp.comms,
                    &mut attrs.comm,
                );
            }
            // "set-ext-community"
            BgpPolicyAction::SetExtComm { options, method } => {
                action_set_comm(
                    options,
                    method,
                    &match_sets.bgp.ext_comms,
                    &mut attrs.ext_comm,
                );
            }
            // "set-ipv6-ext-community"
            BgpPolicyAction::SetExtv6Comm { options, method } => {
                action_set_comm(
                    options,
                    method,
                    &match_sets.bgp.extv6_comms,
                    &mut attrs.extv6_comm,
                );
            }
            // "set-large-community"
            BgpPolicyAction::SetLargeComm { options, method } => {
                action_set_comm(
                    options,
                    method,
                    &match_sets.bgp.large_comms,
                    &mut attrs.large_comm,
                );
            }
        },
        // Ignore unsupported actions.
        _ => {}
    }
}

// Matches the communities of a route against a set of communities. A route
// without the communities attribute has no communities.
fn match_comm_set<T>(
    match_type: MatchSetType,
    set: &BTreeSet<T>,
    comm_list: &Option<CommList<T>>,
) -> bool
where
    T: CommType,
{
    match comm_list {
        Some(comm_list) => match_type.compare(set, &comm_list.0),
        None => match_type.compare(set, &BTreeSet::new()),
    }
}

// Modifies the list of communities based on the specified method and options.
fn action_set_comm<T>(
    options: &BgpSetCommOptions,
    method: &BgpSetCommMethod<T>,
    comm_sets: &BTreeMap<String, BTreeSet<T>>,
    comm_list: &mut Option<CommList<T>>,
) where
    T: CommType,
{
    // Get list of communities.
    let comms = match method {
        BgpSetCommMethod::Inline(comms) => comms,
        BgpSetCommMethod::Reference(set) => comm_sets.get(set).unwrap(),
    };

    // Add, remove or replace communities.
    match options {
        BgpSetCommOptions::Add => {
            if let Some(comm_list) = comm_list {
                comm_list.0.extend(comms.clone());
            } else {
                *comm_list = Some(CommList(comms.clone()));
            }
        }
        BgpSetCommOptions::Remove => {
            if let Some(comm_list) = comm_list {
                comm_list.0.retain(|c| !comms.contains(c))
            }
        }
        BgpSetCommOptions::Replace => {
            *comm_list = Some(CommList(comms.clone()));
        }
    }

    // Remove the community list if it exists and is empty.
    if let Some(list) = comm_list.as_ref()
        && list.0.is_empty()
    {
        *comm_list = None;
    }
}

#[cfg(test)]
mod rpki_tests {
    use holo_utils::policy::{BgpPolicyAction, PolicyStmt};
    use holo_utils::protocol::Protocol;
    use holo_utils::rpki::{ValidationState, VrpTable};

    use super::*;

    #[test]
    fn validate_redistribution_and_final_export_origin() {
        let prefix: IpNetwork = "2001:db8::/32".parse().unwrap();
        let asn = 64512;
        let mut vrps = VrpTable::default();
        vrps.update(prefix, asn, 32, true);
        let mut route = RoutePolicyInfo::new(
            RouteOrigin::Protocol(Protocol::DIRECT),
            RouteType::Internal,
            None,
            None,
            Default::default(),
        );
        let mut guard = PolicyStmt::new("10".into());
        guard.condition_add(PolicyCondition::Bgp(
            BgpPolicyCondition::OriginValidation(ValidationState::Invalid),
        ));
        guard.action_add(PolicyAction::Accept(false));
        let mut policy = Policy {
            name: "rov".into(),
            stmts: BTreeMap::from([(guard.name.clone(), guard)]),
        };
        route.validation = Some(ValidationState::Invalid);
        let apply = |kind, r: &RoutePolicyInfo, policy: Policy| {
            matches!(
                process_policies(
                    Some((asn, &vrps)),
                    kind,
                    AfiSafi::Ipv6Unicast,
                    prefix,
                    r,
                    &[Arc::new(policy)],
                    &MatchSets::default(),
                    DefaultPolicyType::AcceptRoute
                ),
                PolicyResult::Accept(_)
            )
        };
        assert!(!apply(PolicyType::Import, &route, policy.clone()));
        route.validation = None;
        assert!(apply(PolicyType::Import, &route, policy.clone()));
        assert!(apply(PolicyType::Export, &route, policy.clone()));
        let mut rewrite = PolicyStmt::new("20".into());
        rewrite.action_add(PolicyAction::Bgp(
            BgpPolicyAction::SetAsPathPrepent {
                asn: 64513,
                repeat: None,
            },
        ));
        rewrite.action_add(PolicyAction::Accept(true));
        policy.stmts.insert(rewrite.name.clone(), rewrite);
        assert!(!apply(PolicyType::Export, &route, policy));
    }
}
