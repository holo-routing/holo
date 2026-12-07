//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::{BTreeMap, HashMap};

use derive_new::new;
use generational_arena::{Arena, Index};
use holo_utils::ibus::IbusSender;

use crate::ibus;
use crate::interface::Owner;

#[derive(Debug, Default)]
pub struct Vrfs {
    // VRF arena.
    arena: Arena<Vrf>,
    // VRF binary tree keyed by name (1:1).
    name_tree: BTreeMap<String, Index>,
    // VRF hash table keyed by ifindex (1:1).
    ifindex_tree: HashMap<u32, Index>,
    // VRF hash table keyed by ifindex (1:1).
    table_tree: HashMap<u32, Index>,
    // VRF subscriptions.
    pub subscriptions: HashMap<usize, VrfSub>,
}

#[derive(Debug)]
pub struct Vrf {
    pub name: String,
    pub ifindex: Option<u32>,
    pub table: Option<u32>,
    pub owner: Owner,
    pub subscriptions: HashMap<usize, VrfSub>,
}

#[derive(Debug)]
#[derive(new)]
pub struct VrfSub {
    tx: IbusSender,
}

// ===== impl VRFs =====

impl Vrfs {
    // Adds a VRF.
    #[allow(unused)]
    pub(crate) fn add(&mut self, vrfname: String) {
        if let Some(vrf) = self.get_mut_by_name(&vrfname) {
            vrf.owner.insert(Owner::CONFIG);
            return;
        }

        // If the VRF does not exist, create a new entry.
        let vrf = Vrf {
            name: vrfname.clone(),
            ifindex: None,
            table: None,
            owner: Owner::CONFIG,
            subscriptions: Default::default(),
        };

        let iface_idx = self.arena.insert(vrf);
        self.name_tree.insert(vrfname, iface_idx);
    }

    // Adds or updates the VRF with the specified attributes.
    #[allow(unused)]
    pub(crate) fn update(&mut self, vrfname: String, ifindex: u32, table: u32) {
        match self
            .ifindex_tree
            .get(&ifindex)
            .or_else(|| self.name_tree.get(&vrfname))
            .copied()
        {
            Some(vrf_idx) => {
                let vrf = &mut self.arena[vrf_idx];

                // If nothing of interest has changed, return early.
                if vrf.name == vrfname && vrf.table == Some(table) {
                    return;
                }

                // Update the existing VRF with the new information.
                if vrf.name != vrfname {
                    self.name_tree.remove(&vrf.name);
                    vrf.name.clone_from(&vrfname);
                    self.name_tree.insert(vrfname.clone(), vrf_idx);
                }

                if vrf.table != Some(table) {
                    if let Some(prev) = vrf.table {
                        self.table_tree.remove(&prev);
                    }
                    vrf.table = Some(table);
                    self.table_tree.insert(table, vrf_idx);
                }
                vrf.owner.insert(Owner::SYSTEM);

                // Notify subscribers about the VRF update.
                for sub in self
                    .subscriptions
                    .values()
                    .chain(vrf.subscriptions.values())
                {
                    ibus::notify_vrf_update(&sub.tx, vrf);
                }

                // In case the VRF exists only in the configuration,
                // initialize its ifindex and apply any pre-existing
                // configuration options.
                if vrf.ifindex.is_none() {
                    vrf.ifindex = Some(ifindex);
                }
            }
            None => {
                // If the VRF does not exist, create a new entry.
                let vrf = Vrf {
                    name: vrfname.clone(),
                    ifindex: Some(ifindex),
                    table: Some(table),
                    owner: Owner::SYSTEM,
                    subscriptions: Default::default(),
                };

                // Notify subscribers about the interface update.
                for sub in self
                    .subscriptions
                    .values()
                    .chain(vrf.subscriptions.values())
                {
                    ibus::notify_vrf_update(&sub.tx, &vrf);
                }

                let vrf_idx = self.arena.insert(vrf);
                self.name_tree.insert(vrfname.clone(), vrf_idx);
                self.ifindex_tree.insert(ifindex, vrf_idx);
                self.table_tree.insert(table, vrf_idx);
            }
        }
    }

    // Removes the specified interface identified by its ifindex.
    #[allow(unused)]
    pub(crate) fn remove(&mut self, vrfname: &str, owner: Owner) {
        let Some(vrf_idx) = self.name_tree.get(vrfname).copied() else {
            return;
        };
        let vrf = &mut self.arena[vrf_idx];

        // Remove interface only when it's both not present in the configuration
        // and not available in the kernel.
        vrf.owner.remove(owner);
        if !vrf.owner.is_empty() {
            return;
        }

        // Notify subscribers about the interface update.
        for sub in self
            .subscriptions
            .values()
            .chain(vrf.subscriptions.values())
        {
            ibus::notify_vrf_del(&sub.tx, vrf.name.clone());
        }

        // Remove interface.
        self.name_tree.remove(&vrf.name);
        if let Some(ifindex) = vrf.ifindex {
            self.ifindex_tree.remove(&ifindex);
        }
        if let Some(table) = vrf.table {
            self.table_tree.remove(&table);
        }
        self.arena.remove(vrf_idx);
    }

    // Returns a reference to the interface corresponding to the given name.
    #[allow(unused)]
    pub(crate) fn get_by_name(&self, vrfname: &str) -> Option<&Vrf> {
        self.name_tree
            .get(vrfname)
            .copied()
            .map(|vrf_idx| &self.arena[vrf_idx])
    }

    // Returns a mutable reference to the interface corresponding to the given
    // name.
    pub(crate) fn get_mut_by_name(
        &mut self,
        vrfname: &str,
    ) -> Option<&mut Vrf> {
        self.name_tree
            .get(vrfname)
            .copied()
            .map(move |vrf_idx| &mut self.arena[vrf_idx])
    }

    // Returns a reference to the VRF corresponding to the given ifindex.
    #[allow(unused)]
    pub(crate) fn get_by_ifindex(&self, ifindex: u32) -> Option<&Vrf> {
        self.ifindex_tree
            .get(&ifindex)
            .copied()
            .map(|vrf_idx| &self.arena[vrf_idx])
    }

    // Returns a mutable reference to the VRF corresponding to the given
    // ifindex.
    #[allow(unused)]
    pub(crate) fn get_mut_by_ifindex(
        &mut self,
        ifindex: u32,
    ) -> Option<&mut Vrf> {
        self.ifindex_tree
            .get(&ifindex)
            .copied()
            .map(move |vrf_idx| &mut self.arena[vrf_idx])
    }

    // Returns an iterator visiting all VRFs.
    //
    // VRFs are ordered by their names.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &'_ Vrf> + '_ {
        self.name_tree.values().map(|vrf_idx| &self.arena[*vrf_idx])
    }

    // Returns an iterator visiting all VRFs with mutable references.
    //
    // Order of iteration is not defined.
    pub(crate) fn iter_mut(
        &mut self,
    ) -> impl Iterator<Item = &'_ mut Vrf> + '_ {
        self.arena.iter_mut().map(|(_, iface)| iface)
    }
}
