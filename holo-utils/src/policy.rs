//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use enum_as_inner::EnumAsInner;
use holo_yang::TryFromYang;
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};

use crate::bgp::{self, AfiSafi, Comm, ExtComm, Extv6Comm, LargeComm, Origin};
use crate::ip::AddressFamily;
use crate::protocol::Protocol;
use crate::southbound::NexthopSpecial;

// Type aliases.
pub type Policies = BTreeMap<String, Arc<Policy>>;

// Routing policy configuration.
#[derive(Clone, Debug, Default)]
pub struct ApplyPolicyCfg {
    // TODO: "ordered-by user"
    pub import_policy: BTreeSet<String>,
    pub default_import_policy: DefaultPolicyType,
    // TODO: "ordered-by user"
    pub export_policy: BTreeSet<String>,
    pub default_export_policy: DefaultPolicyType,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[derive(Deserialize, Serialize)]
pub enum PolicyType {
    Import,
    Export,
}

#[derive(Debug)]
#[derive(Deserialize, Serialize)]
pub enum PolicyResult<T> {
    Accept(T),
    Reject,
}

// Default policy type.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[derive(Deserialize, Serialize)]
pub enum DefaultPolicyType {
    AcceptRoute,
    #[default]
    RejectRoute,
}

// Route type.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[derive(Deserialize, Serialize)]
pub enum RouteType {
    IsisLevel1,
    IsisLevel2,
    OspfInternal,
    OspfExternal,
    OspfExternalType1,
    OspfExternalType2,
    OspfNssa,
    OspfNssaType1,
    OspfNssaType2,
    BgpInternal,
    BgpExternal,
}

// Indicates how to modify the metric.
#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum MetricModification {
    Set,
    Add,
    Subtract,
}

// Route metric types.
#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum MetricType {
    OspfType1,
    OspfType2,
    IsisInternal,
    IsisExternal,
}

// Route level.
#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum RouteLevel {
    OspfNormal,
    OspfNssaOnly,
    OspfNormalNssa,
    IsisLevel1,
    IsisLevel2,
    IsisLevel12,
}

// Range of IP prefixes.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[derive(Deserialize, Serialize)]
pub struct IpPrefixRange {
    pub prefix: IpNetwork,
    pub masklen_lower: u8,
    pub masklen_upper: u8,
}

// Behavior of a match statement.
#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum MatchSetType {
    // Match is true if given value matches any member of the defined set.
    Any,
    // Match is true if given value matches all members of the defined set.
    All,
    // Match is true if given value does not match any member of the defined set.
    Invert,
}

// Behavior of a match statement.
#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum MatchSetRestrictedType {
    // Match is true if given value matches any member of the defined set.
    Any,
    // Match is true if given value does not match any member of the defined set.
    Invert,
}

// Sets of attributes used in policy match statements.
#[derive(Clone, Debug, Default)]
#[derive(Deserialize, Serialize)]
pub struct MatchSets {
    #[serde(with = "vectorize")]
    pub prefixes: BTreeMap<(String, AddressFamily), PrefixSet>,
    pub neighbors: BTreeMap<String, NeighborSet>,
    pub tags: BTreeMap<String, TagSet>,
    pub bgp: BgpMatchSets,
}

// List of IPv4 or IPv6 prefixes that are matched as part of a policy.
#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub struct PrefixSet {
    pub name: String,
    pub mode: AddressFamily,
    pub prefixes: BTreeSet<IpPrefixRange>,
}

impl PrefixSet {
    // Returns `true` if `prefix` matches any range in the set.
    //
    // A range matches when `prefix` is covered by the range's `ip-prefix`
    // and its length falls within `[masklen_lower, masklen_upper]`.
    pub fn matches(&self, prefix: &IpNetwork) -> bool {
        self.prefixes.iter().any(|range| {
            range.prefix.contains(prefix.ip())
                && prefix.prefix() >= range.masklen_lower
                && prefix.prefix() <= range.masklen_upper
        })
    }
}

// List of IPv4 or IPv6 neighbors that can be matched in a routing policy.
#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub struct NeighborSet {
    pub name: String,
    pub addrs: BTreeSet<IpAddr>,
}

// List of tags that can be matched in policies.
#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub struct TagSet {
    pub name: String,
    pub tags: BTreeSet<u32>,
}

// Route tag expressed as either a decimal or hexadecimal integer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteTag(pub u32);

// BGP sets of attributes used in policy match statements.
#[derive(Clone, Debug, Default)]
#[derive(Deserialize, Serialize)]
pub struct BgpMatchSets {
    pub as_paths: BTreeMap<String, BTreeSet<u32>>,
    pub comms: BTreeMap<String, BTreeSet<Comm>>,
    pub ext_comms: BTreeMap<String, BTreeSet<ExtComm>>,
    pub extv6_comms: BTreeMap<String, BTreeSet<Extv6Comm>>,
    pub large_comms: BTreeMap<String, BTreeSet<LargeComm>>,
    pub nexthops: BTreeMap<String, BTreeSet<BgpNexthop>>,
}

// Policy definition.
#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub struct Policy {
    // Name of the policy.
    pub name: String,
    // List of statements.
    // TODO: "ordered-by user"
    pub stmts: BTreeMap<String, PolicyStmt>,
}

// Policy statements.
#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub struct PolicyStmt {
    pub name: String,
    pub prefix_set_match_type: MatchSetRestrictedType,
    pub tag_set_match_type: MatchSetType,
    #[serde(with = "vectorize")]
    pub conditions: BTreeMap<PolicyConditionType, PolicyCondition>,
    #[serde(with = "vectorize")]
    pub actions: BTreeMap<PolicyActionType, PolicyAction>,
}

// Policy condition statement type.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[derive(Deserialize, Serialize)]
pub enum PolicyConditionType {
    CallPolicy,
    SrcProtocol,
    MatchInterface,
    MatchPrefixSet,
    MatchNeighborSet,
    MatchTagSet,
    MatchRouteType,
    Bgp(BgpPolicyConditionType),
}

// Policy condition statement.
#[derive(Clone, Debug, EnumAsInner)]
#[derive(Deserialize, Serialize)]
pub enum PolicyCondition {
    CallPolicy(String),
    SrcProtocol(Protocol),
    MatchInterface(String),
    MatchPrefixSet(String),
    MatchNeighborSet(String),
    MatchTagSet(String),
    MatchRouteType(BTreeSet<RouteType>),
    Bgp(BgpPolicyCondition),
}

// BGP policy condition statement type.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[derive(Deserialize, Serialize)]
pub enum BgpPolicyConditionType {
    OriginValidation,
    LocalPref,
    Med,
    Origin,
    MatchAfiSafi,
    MatchNeighbor,
    RouteType,
    CommCount,
    AsPathLen,
    MatchCommSet,
    MatchExtCommSet,
    MatchExtv6CommSet,
    MatchLargeCommSet,
    MatchAsPathSet,
    MatchNexthopSet,
}

// BGP policy condition statement.
#[derive(Clone, Debug, EnumAsInner)]
#[derive(Deserialize, Serialize)]
pub enum BgpPolicyCondition {
    OriginValidation(crate::rpki::ValidationState),
    LocalPref {
        value: u32,
        op: BgpEqOperator,
    },
    Med {
        value: u32,
        op: BgpEqOperator,
    },
    Origin(Origin),
    MatchAfiSafi {
        values: BTreeSet<AfiSafi>,
        match_type: MatchSetRestrictedType,
    },
    MatchNeighbor {
        value: BTreeSet<IpAddr>,
        match_type: MatchSetRestrictedType,
    },
    RouteType(bgp::RouteType),
    CommCount {
        value: u32,
        op: BgpEqOperator,
    },
    AsPathLen {
        value: u32,
        op: BgpEqOperator,
    },
    MatchCommSet {
        value: String,
        match_type: MatchSetType,
    },
    MatchExtCommSet {
        value: String,
        match_type: MatchSetType,
    },
    MatchExtv6CommSet {
        value: String,
        match_type: MatchSetType,
    },
    MatchLargeCommSet {
        value: String,
        match_type: MatchSetType,
    },
    MatchAsPathSet {
        value: String,
        match_type: MatchSetType,
    },
    MatchNexthopSet {
        value: String,
        match_type: MatchSetRestrictedType,
    },
}

// Policy action statement type.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[derive(Deserialize, Serialize)]
pub enum PolicyActionType {
    Accept,
    SetMetric,
    SetMetricType,
    SetRouteLevel,
    SetRoutePref,
    SetTag,
    SetAppTag,
    Bgp(BgpPolicyActionType),
}

// Policy action statement.
#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub enum PolicyAction {
    Accept(bool),
    SetMetric {
        value: u32,
        mod_type: MetricModification,
    },
    SetMetricType(MetricType),
    SetRouteLevel(RouteLevel),
    SetRoutePref(u16),
    SetTag(u32),
    SetAppTag(u32),
    Bgp(BgpPolicyAction),
}

// BGP policy action statement type.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[derive(Deserialize, Serialize)]
pub enum BgpPolicyActionType {
    SetRouteOrigin,
    SetLocalPref,
    SetNexthop,
    SetMed,
    SetAsPathPrepent,
    SetComm,
    SetExtComm,
    SetExtv6Comm,
    SetLargeComm,
}

// BGP policy action statement.
#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub enum BgpPolicyAction {
    SetRouteOrigin(Origin),
    SetLocalPref(u32),
    SetNexthop(BgpNexthop),
    SetMed(BgpSetMed),
    SetAsPathPrepent {
        asn: u32,
        repeat: Option<u8>,
    },
    SetComm {
        options: BgpSetCommOptions,
        method: BgpSetCommMethod<Comm>,
    },
    SetExtComm {
        options: BgpSetCommOptions,
        method: BgpSetCommMethod<ExtComm>,
    },
    SetExtv6Comm {
        options: BgpSetCommOptions,
        method: BgpSetCommMethod<Extv6Comm>,
    },
    SetLargeComm {
        options: BgpSetCommOptions,
        method: BgpSetCommMethod<LargeComm>,
    },
}

#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum BgpEqOperator {
    Equal,
    LessThanOrEqual,
    GreaterThanOrEqual,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[derive(Deserialize, Serialize)]
pub enum BgpNexthop {
    Addr(IpAddr),
    NexthopSelf,
    Special(NexthopSpecial),
}

#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum BgpSetMed {
    Add(u32),
    Subtract(u32),
    Set(u32),
    Igp,
    MedPlusIgp,
}

#[derive(Clone, Copy, Debug)]
#[derive(Deserialize, Serialize)]
pub enum BgpSetCommOptions {
    Add,
    Remove,
    Replace,
}

#[derive(Clone, Debug)]
#[derive(Deserialize, Serialize)]
pub enum BgpSetCommMethod<T: Eq + Ord + PartialEq + PartialOrd> {
    Inline(BTreeSet<T>),
    Reference(String),
}

// ===== impl PolicyResult =====

impl<T> PolicyResult<T> {
    // Maps a `PolicyResult<T>` to a `PolicyResult<U>` by applying a function
    // to the accepted value, leaving a rejection unchanged.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> PolicyResult<U> {
        match self {
            PolicyResult::Accept(value) => PolicyResult::Accept(f(value)),
            PolicyResult::Reject => PolicyResult::Reject,
        }
    }
}

// ===== impl DefaultPolicyType =====

impl TryFromYang for DefaultPolicyType {
    fn try_from_yang(value: &str) -> Option<DefaultPolicyType> {
        match value {
            "accept-route" => Some(DefaultPolicyType::AcceptRoute),
            "reject-route" => Some(DefaultPolicyType::RejectRoute),
            _ => None,
        }
    }
}

// ===== impl RouteType =====

impl TryFromYang for RouteType {
    fn try_from_yang(identity: &str) -> Option<RouteType> {
        match identity {
            "ietf-routing-policy:isis-level-1-type" => {
                Some(RouteType::IsisLevel1)
            }
            "ietf-routing-policy:isis-level-2-type" => {
                Some(RouteType::IsisLevel2)
            }
            "ietf-routing-policy:ospf-internal-type" => {
                Some(RouteType::OspfInternal)
            }
            "ietf-routing-policy:ospf-external-type" => {
                Some(RouteType::OspfExternal)
            }
            "ietf-routing-policy:ospf-external-t1-type" => {
                Some(RouteType::OspfExternalType1)
            }
            "ietf-routing-policy:ospf-external-t2-type" => {
                Some(RouteType::OspfExternalType2)
            }
            "ietf-routing-policy:ospf-nssa-type" => Some(RouteType::OspfNssa),
            "ietf-routing-policy:ospf-nssa-t1-type" => {
                Some(RouteType::OspfNssaType1)
            }
            "ietf-routing-policy:ospf-nssa-t2-type" => {
                Some(RouteType::OspfNssaType2)
            }
            "ietf-routing-policy:bgp-internal" => Some(RouteType::BgpInternal),
            "ietf-routing-policy:bgp-external" => Some(RouteType::BgpExternal),
            _ => None,
        }
    }
}

// ===== impl MetricModification =====

impl TryFromYang for MetricModification {
    fn try_from_yang(value: &str) -> Option<MetricModification> {
        match value {
            "set-metric" => Some(MetricModification::Set),
            "add-metric" => Some(MetricModification::Add),
            "subtract-metric" => Some(MetricModification::Subtract),
            _ => None,
        }
    }
}

// ===== impl MetricType =====

impl TryFromYang for MetricType {
    fn try_from_yang(identity: &str) -> Option<MetricType> {
        match identity {
            "ietf-routing-policy:ospf-type-1-metric" => {
                Some(MetricType::OspfType1)
            }
            "ietf-routing-policy:ospf-type-2-metric" => {
                Some(MetricType::OspfType2)
            }
            "ietf-routing-policy:isis-internal-metric" => {
                Some(MetricType::IsisInternal)
            }
            "ietf-routing-policy:isis-external-metric" => {
                Some(MetricType::IsisExternal)
            }
            _ => None,
        }
    }
}

// ===== impl RouteLevel =====

impl TryFromYang for RouteLevel {
    fn try_from_yang(identity: &str) -> Option<RouteLevel> {
        match identity {
            "ietf-routing-policy:ospf-normal" => Some(RouteLevel::OspfNormal),
            "ietf-routing-policy:ospf-nssa-only" => {
                Some(RouteLevel::OspfNssaOnly)
            }
            "ietf-routing-policy:ospf-normal-nssa" => {
                Some(RouteLevel::OspfNormalNssa)
            }
            "ietf-routing-policy:isis-level-1" => Some(RouteLevel::IsisLevel1),
            "ietf-routing-policy:isis-level-2" => Some(RouteLevel::IsisLevel2),
            "ietf-routing-policy:isis-level-1-2" => {
                Some(RouteLevel::IsisLevel12)
            }
            _ => None,
        }
    }
}

// ===== impl MatchSetType =====

impl MatchSetType {
    // Matches the route's values against the defined set.
    pub fn compare<T>(&self, set: &BTreeSet<T>, values: &BTreeSet<T>) -> bool
    where
        T: Eq + Ord + PartialEq + PartialOrd,
    {
        match self {
            MatchSetType::Any => !set.is_disjoint(values),
            MatchSetType::All => values.is_superset(set),
            MatchSetType::Invert => set.is_disjoint(values),
        }
    }
}

impl TryFromYang for MatchSetType {
    fn try_from_yang(identity: &str) -> Option<MatchSetType> {
        match identity {
            "any" => Some(MatchSetType::Any),
            "all" => Some(MatchSetType::All),
            "invert" => Some(MatchSetType::Invert),
            _ => None,
        }
    }
}

// ===== impl MatchSetRestrictedType =====

impl MatchSetRestrictedType {
    // Matches the route's value against the defined set.
    pub fn compare<T>(&self, set: &BTreeSet<T>, value: &T) -> bool
    where
        T: Eq + Ord + PartialEq + PartialOrd,
    {
        match self {
            MatchSetRestrictedType::Any => set.contains(value),
            MatchSetRestrictedType::Invert => !set.contains(value),
        }
    }
}

impl TryFromYang for MatchSetRestrictedType {
    fn try_from_yang(identity: &str) -> Option<MatchSetRestrictedType> {
        match identity {
            "any" => Some(MatchSetRestrictedType::Any),
            "invert" => Some(MatchSetRestrictedType::Invert),
            _ => None,
        }
    }
}

// ===== impl RouteTag =====

impl TryFromYang for RouteTag {
    fn try_from_yang(value: &str) -> Option<RouteTag> {
        // Parse tag in the decimal format.
        if let Ok(tag) = value.parse::<u32>() {
            return Some(RouteTag(tag));
        }

        // Parse tag in the hexadecimal format (colon separated byte groups).
        let bytes = value
            .split(':')
            .map(|byte| u8::from_str_radix(byte, 16).ok())
            .collect::<Option<Vec<_>>>()?;
        if bytes.len() > 4 {
            return None;
        }
        let tag = bytes
            .into_iter()
            .fold(0u32, |tag, byte| (tag << 8) | u32::from(byte));
        Some(RouteTag(tag))
    }
}

// ===== impl BgpNexthop =====

impl TryFromYang for BgpNexthop {
    fn try_from_yang(value: &str) -> Option<BgpNexthop> {
        match value {
            "self" => Some(BgpNexthop::NexthopSelf),
            value => NexthopSpecial::try_from_yang(value)
                .map(BgpNexthop::Special)
                .or_else(|| value.parse().ok().map(BgpNexthop::Addr)),
        }
    }
}

// ===== impl BgpSetMed =====

impl TryFromYang for BgpSetMed {
    fn try_from_yang(value: &str) -> Option<BgpSetMed> {
        match value {
            "igp" => Some(BgpSetMed::Igp),
            "med-plus-igp" => Some(BgpSetMed::MedPlusIgp),
            value => {
                if let Some(value) = value.strip_prefix('+') {
                    value.parse().ok().map(BgpSetMed::Add)
                } else if let Some(value) = value.strip_prefix('-') {
                    value.parse().ok().map(BgpSetMed::Subtract)
                } else {
                    value.parse().ok().map(BgpSetMed::Set)
                }
            }
        }
    }
}

// ===== impl BgpSetCommOptions =====

impl TryFromYang for BgpSetCommOptions {
    fn try_from_yang(value: &str) -> Option<BgpSetCommOptions> {
        match value {
            "add" => Some(BgpSetCommOptions::Add),
            "remove" => Some(BgpSetCommOptions::Remove),
            "replace" => Some(BgpSetCommOptions::Replace),
            _ => None,
        }
    }
}

// ===== impl PolicyStmt =====

impl PolicyStmt {
    pub fn new(name: String) -> Self {
        // TODO: get defaults from the YANG module.
        let prefix_set_match_type = MatchSetRestrictedType::Any;
        let tag_set_match_type = MatchSetType::Any;

        Self {
            name,
            prefix_set_match_type,
            tag_set_match_type,
            conditions: Default::default(),
            actions: Default::default(),
        }
    }

    pub fn condition_add(&mut self, cond: PolicyCondition) {
        self.conditions.insert(cond.as_type(), cond);
    }

    pub fn condition_remove(&mut self, cond_type: PolicyConditionType) {
        self.conditions.remove(&cond_type);
    }

    pub fn action_add(&mut self, action: PolicyAction) {
        self.actions.insert(action.as_type(), action);
    }

    pub fn action_remove(&mut self, action_type: PolicyActionType) {
        self.actions.remove(&action_type);
    }
}

// ===== impl PolicyCondition =====

impl PolicyCondition {
    fn as_type(&self) -> PolicyConditionType {
        match self {
            PolicyCondition::CallPolicy(..) => PolicyConditionType::CallPolicy,
            PolicyCondition::SrcProtocol(..) => {
                PolicyConditionType::SrcProtocol
            }
            PolicyCondition::MatchInterface(..) => {
                PolicyConditionType::MatchInterface
            }
            PolicyCondition::MatchPrefixSet(..) => {
                PolicyConditionType::MatchPrefixSet
            }
            PolicyCondition::MatchNeighborSet(..) => {
                PolicyConditionType::MatchNeighborSet
            }
            PolicyCondition::MatchTagSet(..) => {
                PolicyConditionType::MatchTagSet
            }
            PolicyCondition::MatchRouteType(..) => {
                PolicyConditionType::MatchRouteType
            }
            PolicyCondition::Bgp(cond) => {
                PolicyConditionType::Bgp(cond.as_type())
            }
        }
    }
}

// ===== impl PolicyAction =====

impl PolicyAction {
    fn as_type(&self) -> PolicyActionType {
        match self {
            PolicyAction::Accept(..) => PolicyActionType::Accept,
            PolicyAction::SetMetric { .. } => PolicyActionType::SetMetric,
            PolicyAction::SetMetricType(..) => PolicyActionType::SetMetricType,
            PolicyAction::SetRouteLevel(..) => PolicyActionType::SetRouteLevel,
            PolicyAction::SetRoutePref(..) => PolicyActionType::SetRoutePref,
            PolicyAction::SetTag(..) => PolicyActionType::SetTag,
            PolicyAction::SetAppTag(..) => PolicyActionType::SetAppTag,
            PolicyAction::Bgp(action) => {
                PolicyActionType::Bgp(action.as_type())
            }
        }
    }
}

// ===== impl BgpPolicyCondition =====

impl BgpPolicyCondition {
    fn as_type(&self) -> BgpPolicyConditionType {
        match self {
            BgpPolicyCondition::LocalPref { .. } => {
                BgpPolicyConditionType::LocalPref
            }
            BgpPolicyCondition::Med { .. } => BgpPolicyConditionType::Med,
            BgpPolicyCondition::OriginValidation(..) => {
                BgpPolicyConditionType::OriginValidation
            }
            BgpPolicyCondition::Origin(..) => BgpPolicyConditionType::Origin,
            BgpPolicyCondition::MatchAfiSafi { .. } => {
                BgpPolicyConditionType::MatchAfiSafi
            }
            BgpPolicyCondition::MatchNeighbor { .. } => {
                BgpPolicyConditionType::MatchNeighbor
            }
            BgpPolicyCondition::RouteType(..) => {
                BgpPolicyConditionType::RouteType
            }
            BgpPolicyCondition::CommCount { .. } => {
                BgpPolicyConditionType::CommCount
            }
            BgpPolicyCondition::AsPathLen { .. } => {
                BgpPolicyConditionType::AsPathLen
            }
            BgpPolicyCondition::MatchCommSet { .. } => {
                BgpPolicyConditionType::MatchCommSet
            }
            BgpPolicyCondition::MatchExtCommSet { .. } => {
                BgpPolicyConditionType::MatchExtCommSet
            }
            BgpPolicyCondition::MatchExtv6CommSet { .. } => {
                BgpPolicyConditionType::MatchExtv6CommSet
            }
            BgpPolicyCondition::MatchLargeCommSet { .. } => {
                BgpPolicyConditionType::MatchLargeCommSet
            }
            BgpPolicyCondition::MatchAsPathSet { .. } => {
                BgpPolicyConditionType::MatchAsPathSet
            }
            BgpPolicyCondition::MatchNexthopSet { .. } => {
                BgpPolicyConditionType::MatchNexthopSet
            }
        }
    }
}

// ===== impl BgpPolicyAction =====

impl BgpPolicyAction {
    fn as_type(&self) -> BgpPolicyActionType {
        match self {
            BgpPolicyAction::SetRouteOrigin(..) => {
                BgpPolicyActionType::SetRouteOrigin
            }
            BgpPolicyAction::SetLocalPref(..) => {
                BgpPolicyActionType::SetLocalPref
            }
            BgpPolicyAction::SetNexthop(..) => BgpPolicyActionType::SetNexthop,
            BgpPolicyAction::SetMed(..) => BgpPolicyActionType::SetMed,
            BgpPolicyAction::SetAsPathPrepent { .. } => {
                BgpPolicyActionType::SetAsPathPrepent
            }
            BgpPolicyAction::SetComm { .. } => BgpPolicyActionType::SetComm,
            BgpPolicyAction::SetExtComm { .. } => {
                BgpPolicyActionType::SetExtComm
            }
            BgpPolicyAction::SetExtv6Comm { .. } => {
                BgpPolicyActionType::SetExtv6Comm
            }
            BgpPolicyAction::SetLargeComm { .. } => {
                BgpPolicyActionType::SetLargeComm
            }
        }
    }
}

// ===== impl BgpEqOperator =====

impl BgpEqOperator {
    // Compares the route's value against the configured one.
    pub fn compare<T>(&self, route_value: &T, cfg_value: &T) -> bool
    where
        T: Eq + Ord + PartialEq + PartialOrd,
    {
        match self {
            BgpEqOperator::Equal => *route_value == *cfg_value,
            BgpEqOperator::LessThanOrEqual => *route_value <= *cfg_value,
            BgpEqOperator::GreaterThanOrEqual => *route_value >= *cfg_value,
        }
    }
}

// ===== tests =====

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use const_addrs::net;

    use super::*;

    fn range(prefix: IpNetwork, lower: u8, upper: u8) -> IpPrefixRange {
        IpPrefixRange {
            prefix,
            masklen_lower: lower,
            masklen_upper: upper,
        }
    }

    fn set_from(ranges: impl IntoIterator<Item = IpPrefixRange>) -> PrefixSet {
        let mut prefixes = BTreeSet::new();
        prefixes.extend(ranges);
        PrefixSet {
            name: "TEST".to_owned(),
            mode: AddressFamily::Ipv4,
            prefixes,
        }
    }

    #[test]
    fn exact_length_matches_only_that_length() {
        let set = set_from([range(net!("192.0.2.0/24"), 24, 24)]);
        assert!(set.matches(&net!("192.0.2.0/24")));
        // Same covering prefix, different length — rejected by length bound.
        assert!(!set.matches(&net!("192.0.2.0/25")));
        // Sub-network with same length, different network-address — rejected.
        assert!(!set.matches(&net!("192.0.2.0/26")));
        // Completely unrelated network.
        assert!(!set.matches(&net!("198.51.100.0/24")));
    }

    #[test]
    fn range_accepts_covered_subprefixes() {
        // `203.0.113.0/24 [24, 32]` must accept any prefix tree-wise
        // covered by 203.0.113.0/24 whose length is in [24, 32].
        let set = set_from([range(net!("203.0.113.0/24"), 24, 32)]);
        assert!(set.matches(&net!("203.0.113.0/24")));
        assert!(set.matches(&net!("203.0.113.0/25")));
        assert!(set.matches(&net!("203.0.113.128/25")));
        assert!(set.matches(&net!("203.0.113.0/26")));
        assert!(set.matches(&net!("203.0.113.64/27")));
        assert!(set.matches(&net!("203.0.113.1/32")));
    }

    #[test]
    fn range_rejects_length_outside_bounds() {
        let set = set_from([range(net!("203.0.113.0/24"), 26, 28)]);
        // Length below `masklen_lower`.
        assert!(!set.matches(&net!("203.0.113.0/24")));
        assert!(!set.matches(&net!("203.0.113.0/25")));
        // Length inside bounds.
        assert!(set.matches(&net!("203.0.113.0/26")));
        assert!(set.matches(&net!("203.0.113.0/27")));
        assert!(set.matches(&net!("203.0.113.0/28")));
        // Length above `masklen_upper`.
        assert!(!set.matches(&net!("203.0.113.0/29")));
        assert!(!set.matches(&net!("203.0.113.0/32")));
    }

    #[test]
    fn range_rejects_supernets_and_disjoint_prefixes() {
        let set = set_from([range(net!("203.0.113.0/24"), 8, 32)]);
        // Supernet of the covering prefix — not contained.
        assert!(!set.matches(&net!("203.0.0.0/16")));
        assert!(!set.matches(&net!("203.0.112.0/23")));
        // Sibling /24 at the same tree depth.
        assert!(!set.matches(&net!("203.0.112.0/24")));
        // Completely disjoint address space.
        assert!(!set.matches(&net!("198.51.100.0/24")));
    }

    #[test]
    fn multiple_entries_match_any() {
        let set = set_from([
            range(net!("192.0.2.0/24"), 24, 24),
            range(net!("203.0.113.0/24"), 24, 32),
        ]);
        assert!(set.matches(&net!("192.0.2.0/24")));
        assert!(set.matches(&net!("203.0.113.64/27")));
        assert!(!set.matches(&net!("192.0.2.64/27")));
        assert!(!set.matches(&net!("198.51.100.0/24")));
    }

    #[test]
    fn ipv6_ranges_match_like_ipv4() {
        let set = PrefixSet {
            name: "TEST6".to_owned(),
            mode: AddressFamily::Ipv6,
            prefixes: [range(net!("2001:db8::/32"), 32, 128)]
                .into_iter()
                .collect(),
        };
        assert!(set.matches(&net!("2001:db8::/32")));
        assert!(set.matches(&net!("2001:db8::/48")));
        assert!(set.matches(&net!("2001:db8:1::/48")));
        assert!(set.matches(&net!("2001:db8::1/128")));
        assert!(!set.matches(&net!("2001:db9::/48")));
        assert!(!set.matches(&net!("2001:db8::/31")));
    }

    #[test]
    fn default_zero_prefix_matches_any_in_range() {
        // `0.0.0.0/0 [0, 32]` is the "match any IPv4 prefix" pattern
        // commonly used to redistribute everything of the configured
        // address family.
        let set = set_from([range(net!("0.0.0.0/0"), 0, 32)]);
        assert!(set.matches(&net!("0.0.0.0/0")));
        assert!(set.matches(&net!("10.0.0.0/8")));
        assert!(set.matches(&net!("192.0.2.0/24")));
        assert!(set.matches(&net!("198.51.100.1/32")));
    }

    #[test]
    fn empty_prefix_set_never_matches() {
        let set = PrefixSet {
            name: "EMPTY".to_owned(),
            mode: AddressFamily::Ipv4,
            prefixes: BTreeSet::new(),
        };
        assert!(!set.matches(&net!("192.0.2.0/24")));
        assert!(!set.matches(&net!("0.0.0.0/0")));
    }

    #[test]
    fn non_canonical_anchor_is_interpreted_as_its_covering_network() {
        // Holo's northbound does not canonicalize `ip-prefix` on
        // ingest, so a configured range like `192.0.2.1/24` is stored
        // verbatim with host bits set. Under containment semantics the
        // stored anchor is interpreted as the covering network
        // (`192.0.2.0/24`), because `IpNetwork::contains` masks the
        // candidate before comparing. This test pins that behavior.
        let set = set_from([range(net!("192.0.2.1/24"), 24, 32)]);
        assert!(set.matches(&net!("192.0.2.0/24")));
        assert!(set.matches(&net!("192.0.2.64/27")));
        assert!(set.matches(&net!("192.0.2.255/32")));
        assert!(!set.matches(&net!("198.51.100.0/24")));
    }

    #[test]
    fn any_requires_a_member_of_the_set() {
        let set = BTreeSet::from([1, 2]);
        assert!(MatchSetType::Any.compare(&set, &BTreeSet::from([1, 2])));
        assert!(MatchSetType::Any.compare(&set, &BTreeSet::from([1, 3])));
        assert!(!MatchSetType::Any.compare(&set, &BTreeSet::from([3])));
        assert!(!MatchSetType::Any.compare(&set, &BTreeSet::new()));
    }

    #[test]
    fn all_requires_every_member_of_the_set() {
        let set = BTreeSet::from([1, 2]);
        assert!(MatchSetType::All.compare(&set, &BTreeSet::from([1, 2])));
        assert!(MatchSetType::All.compare(&set, &BTreeSet::from([1, 2, 3])));
        assert!(!MatchSetType::All.compare(&set, &BTreeSet::from([1])));
        assert!(!MatchSetType::All.compare(&set, &BTreeSet::from([1, 3])));
        assert!(!MatchSetType::All.compare(&set, &BTreeSet::new()));
    }

    #[test]
    fn invert_requires_no_member_of_the_set() {
        let set = BTreeSet::from([1, 2]);
        assert!(MatchSetType::Invert.compare(&set, &BTreeSet::from([3])));
        assert!(MatchSetType::Invert.compare(&set, &BTreeSet::new()));
        assert!(!MatchSetType::Invert.compare(&set, &BTreeSet::from([1, 3])));
        assert!(!MatchSetType::Invert.compare(&set, &BTreeSet::from([1, 2])));
    }

    #[test]
    fn restricted_options_check_if_the_value_is_in_the_set() {
        let set = BTreeSet::from([1, 2]);
        assert!(MatchSetRestrictedType::Any.compare(&set, &1));
        assert!(!MatchSetRestrictedType::Any.compare(&set, &3));
        assert!(MatchSetRestrictedType::Invert.compare(&set, &3));
        assert!(!MatchSetRestrictedType::Invert.compare(&set, &1));
    }

    #[test]
    fn empty_set_matches_all_and_invert() {
        // A route has all the members of an empty set, and none of them.
        let set = BTreeSet::new();
        let values = BTreeSet::from([1]);
        assert!(!MatchSetType::Any.compare(&set, &values));
        assert!(MatchSetType::All.compare(&set, &values));
        assert!(MatchSetType::Invert.compare(&set, &values));
        assert!(!MatchSetRestrictedType::Any.compare(&set, &1));
        assert!(MatchSetRestrictedType::Invert.compare(&set, &1));
    }
}
