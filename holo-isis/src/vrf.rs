//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//
// Sponsored by NLnet as part of the Next Generation Internet initiative.
// See: https://nlnet.nl/NGI0
//

use crate::collections::{VrfId, VrfIndex};
use crate::debug::Debug;

#[derive(Debug)]
pub struct Vrf {
    pub index: VrfIndex,
    pub id: VrfId,
    pub name: String,
    pub system: VrfSys,
}

#[derive(Debug, Default)]
pub struct VrfSys {
    pub ifindex: Option<u32>,
    pub table: Option<u32>,
}

// ===== impl Vrf =====

impl Vrf {
    pub(crate) fn new(index: VrfIndex, id: VrfId, name: String) -> Vrf {
        Debug::VrfCreate(&name).log();

        Vrf {
            index,
            id,
            name,
            system: VrfSys::default(),
        }
    }
}

impl Drop for Vrf {
    fn drop(&mut self) {
        Debug::VrfDelete(&self.name).log();
    }
}
