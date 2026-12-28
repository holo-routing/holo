//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

#![cfg_attr(
    feature = "testing",
    allow(dead_code, unused_variables, unused_imports)
)]

use std::sync::Arc;

pub mod auth;
pub mod bfd;
pub mod bgp;
pub mod bier;
pub mod bytes;
pub mod capabilities;
pub mod crypto;
pub mod db;
pub mod ibus;
pub mod ip;
pub mod keychain;
pub mod ls_backoff;
pub mod mac_addr;
pub mod mpls;
pub mod num;
pub mod option;
pub mod policy;
pub mod protocol;
pub mod rpki;
pub mod socket;
pub mod southbound;
pub mod spf_delay;
pub mod sr;
pub mod task;
pub mod yang;

pub type Database = Arc<redb::Database>;
pub type DatabaseError = redb::Error;
