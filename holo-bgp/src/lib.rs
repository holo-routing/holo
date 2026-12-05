//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

#![cfg_attr(
    any(feature = "testing", network_backend = "null"),
    allow(dead_code, unused_variables, unused_imports)
)]

pub mod af;
pub mod debug;
pub mod error;
pub mod events;
pub mod ibus;
pub mod instance;
pub mod neighbor;
pub mod network;
pub mod northbound;
pub mod packet;
pub mod policy;
pub mod prefix_limit;
pub mod rib;
pub mod tasks;
