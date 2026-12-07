//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_bgp::instance::Instance;
use holo_protocol::test::stub::run_test;

mod topologies;

// Input:
//  * Ibus: fe80::2 becomes unresolvable
//  * Protocol: run the Decision Process, then expire rt2's IPv6 session and
//    rt3's, running the Decision Process after each expiration
// Output:
//  * Ibus: scoped routes remain installed when fe80::2 becomes unresolvable;
//    the shared prefix retains rt3's scoped nexthop after rt2 expires and is
//    uninstalled after rt3 expires. IPv4 routes remain installed
#[tokio::test]
async fn link_local_nexthop() {
    run_test::<Instance>("link-local-nexthop", "topo3-1", "rt1").await;
}
