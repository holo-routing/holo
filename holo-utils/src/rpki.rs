// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;

use ipnetwork::IpNetwork;
use prefix_trie::joint::map::JointPrefixMap;
use serde::{Deserialize, Serialize};

#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    Deserialize
)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationState {
    Valid,
    Invalid,
    NotFound,
}

impl ValidationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::NotFound => "not-found",
        }
    }
}

impl holo_yang::TryFromYang for ValidationState {
    fn try_from_yang(value: &str) -> Option<Self> {
        match value {
            "valid" => Some(Self::Valid),
            "invalid" => Some(Self::Invalid),
            "not-found" => Some(Self::NotFound),
            _ => None,
        }
    }
}

/// All authorizations at a prefix participate, including less-specific covers.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VrpTable {
    pub prefixes: JointPrefixMap<IpNetwork, BTreeSet<(u32, u8)>>,
    pub ipv4_count: u32,
    pub ipv6_count: u32,
}

impl VrpTable {
    pub fn validate(
        &self,
        prefix: IpNetwork,
        origin: Option<u32>,
    ) -> ValidationState {
        let mut state = ValidationState::NotFound;
        for entries in self.prefixes.cover_values(&prefix) {
            state = ValidationState::Invalid;
            if entries.iter().any(|&(asn, max_len)| {
                asn != 0 && Some(asn) == origin && prefix.prefix() <= max_len
            }) {
                return ValidationState::Valid;
            }
        }
        state
    }

    pub fn update(
        &mut self,
        prefix: IpNetwork,
        asn: u32,
        max_len: u8,
        announce: bool,
    ) -> bool {
        let record = (asn, max_len);
        let count = if prefix.is_ipv4() {
            &mut self.ipv4_count
        } else {
            &mut self.ipv6_count
        };
        if announce {
            if !self.prefixes.entry(prefix).or_default().insert(record) {
                return false;
            }
            *count += 1;
        } else {
            let Some(entries) = self.prefixes.get_mut(&prefix) else {
                return false;
            };
            if !entries.remove(&record) {
                return false;
            }
            if entries.is_empty() {
                self.prefixes.remove(&prefix);
            }
            *count -= 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use ValidationState::{Invalid, NotFound, Valid};

    use super::*;

    #[test]
    fn all_covering_vrps_authorize_independently() {
        let mut table = VrpTable::default();
        for (cover, specific, announced, too_long) in [
            (
                "192.0.2.0/24",
                "192.0.2.0/25",
                "192.0.2.0/25",
                "192.0.2.0/26",
            ),
            (
                "2001:db8::/32",
                "2001:db8:1::/48",
                "2001:db8:1::/48",
                "2001:db8:1::/64",
            ),
        ] {
            let prefix: IpNetwork = announced.parse().unwrap();
            assert_eq!(table.validate(prefix, Some(4200000001)), NotFound);
            table.update(specific.parse().unwrap(), 0, prefix.prefix(), true);
            assert_eq!(table.validate(prefix, Some(0)), Invalid);
            assert_eq!(table.validate(prefix, None), Invalid);
            table.update(
                cover.parse().unwrap(),
                4200000001,
                prefix.prefix(),
                true,
            );
            assert_eq!(table.validate(prefix, Some(4200000001)), Valid);
            assert_eq!(
                table.validate(too_long.parse().unwrap(), Some(4200000001)),
                Invalid
            );
            table.update(
                cover.parse().unwrap(),
                4200000001,
                prefix.prefix(),
                false,
            );
            assert_eq!(table.validate(prefix, Some(4200000001)), Invalid);
        }
    }
}
