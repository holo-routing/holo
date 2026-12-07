//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//
// Sponsored by NLnet as part of the Next Generation Internet initiative.
// See: https://nlnet.nl/NGI0
//

#![cfg_attr(
    any(feature = "testing", network_backend = "null"),
    allow(dead_code, unused_variables, unused_imports)
)]

pub mod adjacency;
pub mod collections;
pub mod debug;
pub mod error;
pub mod events;
pub mod flooding;
pub mod ibus;
pub mod instance;
pub mod interface;
pub mod lsdb;
pub mod network;
pub mod northbound;
pub mod packet;
pub mod route;
pub mod spf;
pub mod sr;
pub mod tasks;
pub mod vrf;
