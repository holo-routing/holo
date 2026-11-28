//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

mod topologies;

use holo_ospf::instance::Instance;
use holo_ospf::version::Ospfv3;
use holo_protocol::test::stub::run_test;

// Test description:
//
// Input:
//  * Protocol: received a self-originated Router-LSA (lsa-id 0.0.0.0) that is
//    newer than the database copy
// Output:
//  * Protocol:
//    - send an LS Update to all adjacencies containing the received
//      self-originated Router-LSA
//    - send another LS Update to all adjacencies containing the updated
//      self-originated Router-LSA
//  * Northbound: the retransmission queue length of all adjacencies increases
//    to 1
#[tokio::test]
async fn packet_lsupd_self_orig1() {
    run_test::<Instance<Ospfv3>>("packet-lsupd-self-orig1", "topo2-1", "rt3")
        .await;
}

// Test description:
//
// Input:
//  * Protocol: received a self-originated Router-LSA (lsa-id 0.0.0.1) that
//    isn't present in the LSDB
// Output:
//  * Protocol:
//    - send an LS Update to all adjacencies containing the received
//      self-originated Router-LSA
//    - send another LS Update to all adjacencies containing the same
//      self-originated Router-LSA, now with MaxAge
//  * Northbound:
//    - Router-LSA (lsa-id 0.0.0.1) is present in the LSDB with MaxAge
//    - the retransmission queue length of all adjacencies increases to 1
//    - the SPF Delay FSM state transitions from "quiet" to "short-wait"
#[tokio::test]
async fn packet_lsupd_self_orig2() {
    run_test::<Instance<Ospfv3>>("packet-lsupd-self-orig2", "topo2-1", "rt3")
        .await;
}

// Test description:
//
// Input:
//  * Northbound: delete the virtual link to 5.5.5.5 through area 0.0.0.1
// Output:
//  * Protocol:
//    - send LS Updates out the eth-rt1 and vlink-0.0.0.2-5.5.5.5 interfaces
//      containing the updated self-originated Router-LSA for the backbone area
//    - send an LS Update out the eth-rt3 interface containing the updated
//      self-originated Router-LSA and Intra-Area-Prefix-LSA for area 0.0.0.1
//  * Northbound:
//    - the virtual link to 5.5.5.5 through area 0.0.0.1 was removed
//    - the self-originated Router-LSA for the backbone area no longer has a
//      virtual link to 5.5.5.5 through area 0.0.0.1
//    - the self-originated Router-LSA for area 0.0.0.1 no longer has the V-bit
//      set
//    - the self-originated Intra-Area-Prefix-LSA for area 0.0.0.1 no longer
//      has the fc00:0:0:2::2/128 prefix with the LA-bit set
//    - the retransmission queue length of the 1.1.1.1 and 5.5.5.5 (virtual
//      link through area 0.0.0.2) adjacencies increases to 1, and of the
//      3.3.3.3 adjacency to 2
//    - the SPF Delay FSM state transitions from "quiet" to "short-wait"
//
// Input:
//  * Northbound: recreate the virtual link to 5.5.5.5 through area 0.0.0.1
// Output:
//  * Protocol:
//    - send an LS Update out the eth-rt3 interface containing the updated
//      self-originated Intra-Area-Prefix-LSA for area 0.0.0.1
//    - send LS Updates out the eth-rt1 and vlink-0.0.0.2-5.5.5.5 interfaces
//      containing the reoriginated self-originated Intra-Area-Prefix-LSA for
//      the backbone area
//  * Northbound:
//    - the virtual link to 5.5.5.5 through area 0.0.0.1 is back, in the
//      point-to-point state
//    - the self-originated Intra-Area-Prefix-LSA for area 0.0.0.1 has the
//      fc00:0:0:2::2/128 prefix with the LA-bit set again
//    - the retransmission queue length of the 1.1.1.1 and 5.5.5.5 (virtual
//      link through area 0.0.0.2) adjacencies increases to 2
#[tokio::test]
async fn nb_config_vlink1() {
    run_test::<Instance<Ospfv3>>("nb-config-vlink1", "topo3-3", "rt2").await;
}
