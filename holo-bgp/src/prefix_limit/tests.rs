//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_yang::TryFromYang;

use super::*;
use crate::neighbor::{Neighbors, PeerType};
use crate::rib::PrefixCounters;

fn fixture() -> (Neighbor, InstanceCfg, Rib) {
    let addr = "192.0.2.1".parse().unwrap();
    let mut neighbors = Neighbors::default();
    neighbors.insert(addr, PeerType::External);
    (
        neighbors.remove(&addr).unwrap(),
        InstanceCfg::default(),
        Rib::default(),
    )
}

fn counts(rib: &mut Rib, nbr: &Neighbor, v4: u32, v6: u32) {
    rib.tables.ipv4_unicast.prefix_counters.insert(
        nbr.index,
        PrefixCounters {
            received: v4,
            ..Default::default()
        },
    );
    rib.tables.ipv6_unicast.prefix_counters.insert(
        nbr.index,
        PrefixCounters {
            received: v6,
            ..Default::default()
        },
    );
}

#[test]
fn threshold_boundaries_and_withdrawals_reset_warning_state() {
    let (mut nbr, config, mut rib) = fixture();
    nbr.config.prefix_limit = PrefixLimitCfg {
        max_prefixes: Some(10),
        warning_threshold_pct: Some(80),
        ..Default::default()
    };
    for (count, warning, exceeded) in [
        (7, false, false),
        (8, true, false),
        (10, true, false),
        (11, true, true),
        (7, false, false),
        (8, true, false),
    ] {
        counts(&mut rib, &nbr, count, 0);
        assert!(nbr.check_prefix_limits(&config, &rib).is_ok());
        let state = &nbr.prefix_limits[&None];
        assert_eq!((state.warning, state.exceeded), (warning, exceeded));
    }
}

#[test]
fn aggregate_counts_do_not_overflow_and_include_both_families() {
    let (mut nbr, config, mut rib) = fixture();
    nbr.config.prefix_limit = PrefixLimitCfg {
        max_prefixes: Some(u32::MAX),
        warning_threshold_pct: Some(100),
        teardown: true,
        ..Default::default()
    };
    counts(&mut rib, &nbr, u32::MAX, u32::MAX);
    let exceeded = nbr.check_prefix_limits(&config, &rib).unwrap_err();
    assert_eq!(exceeded.max, u32::MAX);
    assert!(exceeded.afi_safi.is_none());
}

#[test]
fn global_family_defaults_can_be_overridden_without_bypassing_neighbor_limits()
{
    let (mut nbr, mut config, mut rib) = fixture();
    let limit = PrefixLimitCfg {
        max_prefixes: Some(1),
        teardown: true,
        ..Default::default()
    };
    config
        .afi_safi
        .entry(AfiSafi::Ipv4Unicast)
        .or_default()
        .prefix_limit = limit;
    counts(&mut rib, &nbr, 2, 0);
    assert_eq!(
        nbr.check_prefix_limits(&config, &rib).unwrap_err().afi_safi,
        Some(AfiSafi::Ipv4Unicast)
    );
    nbr.config
        .afi_safi
        .entry(AfiSafi::Ipv4Unicast)
        .or_default()
        .prefix_limit = PrefixLimitCfg {
        max_prefixes: Some(2),
        ..limit
    };
    assert!(nbr.check_prefix_limits(&config, &rib).is_ok());
    counts(&mut rib, &nbr, 2, 1);
    nbr.config.prefix_limit = PrefixLimitCfg {
        max_prefixes: Some(2),
        ..limit
    };
    assert!(
        nbr.check_prefix_limits(&config, &rib)
            .unwrap_err()
            .afi_safi
            .is_none()
    );
}

#[test]
fn another_neighbors_routes_do_not_count_towards_the_limit() {
    let (mut nbr, config, mut rib) = fixture();
    nbr.config.prefix_limit = PrefixLimitCfg {
        max_prefixes: Some(0),
        teardown: true,
        ..Default::default()
    };
    let mut peers = Neighbors::default();
    peers.insert("192.0.2.1".parse().unwrap(), PeerType::External);
    peers.insert("192.0.2.2".parse().unwrap(), PeerType::External);
    let other = peers.get(&"192.0.2.2".parse().unwrap()).unwrap();
    counts(&mut rib, other, 100, 100);
    assert!(nbr.check_prefix_limits(&config, &rib).is_ok());
}

#[test]
fn idle_time_parses_forever_and_the_full_uint32_range() {
    assert_eq!(
        PrefixLimitIdleTime::try_from_yang("forever"),
        Some(PrefixLimitIdleTime::Forever)
    );
    assert_eq!(
        PrefixLimitIdleTime::try_from_yang("0"),
        Some(PrefixLimitIdleTime::Seconds(0))
    );
    assert_eq!(
        PrefixLimitIdleTime::try_from_yang("4294967295"),
        Some(PrefixLimitIdleTime::Seconds(u32::MAX))
    );
    assert_eq!(PrefixLimitIdleTime::try_from_yang("4294967296"), None);
}
