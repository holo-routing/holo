//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::net::Ipv4Addr;

use holo_utils::mpls::Label;
use holo_utils::sr::{PrefixSidAlgo, Sid};

use crate::area::Area;
use crate::collections::Arena;
use crate::error::Error;
use crate::ibus;
use crate::instance::InstanceUpView;
use crate::interface::Interface;
use crate::lsdb::LsaEntry;
use crate::neighbor::Neighbor;
use crate::northbound::notification;
use crate::packet::lsa::{AdjSidVersion, PrefixSidVersion};
use crate::packet::tlv::{PrefixSidFlags, SidLabelRangeTlv};
use crate::route::RouteNet;
use crate::version::Version;

// ===== global functions =====

// Update the Prefix-SID labels of the provided route.
pub(crate) fn prefix_sid_update<V>(
    area: &Area<V>,
    instance: &InstanceUpView<'_, V>,
    adv_rtr: Ipv4Addr,
    route: &mut RouteNet<V>,
    prefix_sid: &V::PrefixSid,
    local: bool,
    last_hop: bool,
    lsa_entries: &Arena<LsaEntry<V>>,
) where
    V: Version,
{
    // A router receiving a Prefix-SID from a remote node and with an algorithm
    // value that the remote node has not advertised in the SR-Algorithm TLV
    // MUST ignore the Prefix-SID Sub- TLV.
    let ri = V::area_router_information(&area.state.lsdb, adv_rtr, lsa_entries);
    if !ri.sr_algo.is_some_and(|sr_algo| {
        sr_algo.get().contains(&(PrefixSidAlgo::Spf as u8))
    }) {
        return;
    }

    // Update SR Prefix-SID.
    route.prefix_sid = Some(*prefix_sid);

    // Update SR input label.
    match prefix_sid_input_label(area, instance, prefix_sid, local, lsa_entries)
    {
        Ok(label) => route.sr_label = label,
        Err(error) => error.log(),
    }

    // Update SR output labels.
    for nexthop in route.nexthops.values_mut() {
        // Skip nexthops without a neighbor (directly attached networks).
        let Some(nbr_router_id) = nexthop.nbr_router_id else {
            continue;
        };

        match prefix_sid_output_label(
            area,
            instance,
            nbr_router_id,
            prefix_sid,
            last_hop,
            lsa_entries,
        ) {
            Ok(label) => nexthop.sr_label = Some(label),
            Err(error) => error.log(),
        }
    }
}

// Adds SR Adj-SID.
pub(crate) fn adj_sid_add<V>(
    nbr: &mut Neighbor<V>,
    iface: &Interface<V>,
    instance: &InstanceUpView<'_, V>,
) where
    V: Version,
{
    // Ignore virtual links.
    if iface.is_virtual_link() {
        return;
    }

    let mut label_manager = instance.shared.label_manager.lock().unwrap();
    let label = match label_manager.label_request() {
        Ok(label) => label,
        Err(error) => {
            Error::<V>::AdjSidAllocFailed(
                iface.name.clone(),
                nbr.router_id,
                error,
            )
            .log();
            return;
        }
    };
    let nbr_router_id = iface.is_broadcast_or_nbma().then_some(nbr.router_id);
    let adj_sid = V::AdjSid::new(label, 0, nbr_router_id);
    ibus::tx::adj_sid_install(&instance.tx.ibus, iface, nbr.src, label);
    nbr.adj_sids.push(adj_sid);
}

// Deletes all Adj-SIDs associated to the provided neighbor.
pub(crate) fn adj_sid_del_all<V>(
    nbr: &mut Neighbor<V>,
    iface: &Interface<V>,
    instance: &InstanceUpView<'_, V>,
) where
    V: Version,
{
    // Ignore virtual links.
    if iface.is_virtual_link() {
        return;
    }

    let adj_sids = std::mem::take(&mut nbr.adj_sids);
    for label in adj_sids
        .into_iter()
        .filter_map(|adj_sid| adj_sid.sid().as_label().copied())
    {
        let mut label_manager = instance.shared.label_manager.lock().unwrap();
        label_manager.label_release(label);
        ibus::tx::adj_sid_uninstall::<V>(&instance.tx.ibus, label);
    }
}

// ===== helper functions =====

// Resolve Prefix-SID to MPLS input label.
fn prefix_sid_input_label<V>(
    area: &Area<V>,
    instance: &InstanceUpView<'_, V>,
    prefix_sid: &V::PrefixSid,
    local: bool,
    lsa_entries: &Arena<LsaEntry<V>>,
) -> Result<Option<Label>, Error<V>>
where
    V: Version,
{
    // Do not assign a label for local Prefix-SIDs unless the NP-Flag is
    // set and the E-Flag is unset.
    if local
        && (!prefix_sid.flags().contains(PrefixSidFlags::NP)
            || prefix_sid.flags().contains(PrefixSidFlags::E))
    {
        return Ok(None);
    }

    // Get resolved MPLS label.
    let label = match prefix_sid.sid() {
        Sid::Index(index) => {
            // Get local SRGB.
            let router_id = instance.state.router_id;
            let ri = V::area_router_information(
                &area.state.lsdb,
                router_id,
                lsa_entries,
            );
            if ri.srgb.is_empty() {
                return Err(Error::SrgbNotFound(area.area_id, router_id));
            }
            index_to_label(instance, router_id, index, &ri.srgb)?
        }
        Sid::Label(label) => {
            // V/L SIDs have local significance, so only the advertising router
            // can use them as input labels.
            if !local {
                return Ok(None);
            }
            label
        }
    };

    Ok(Some(label))
}

// Resolve Prefix-SID to MPLS output label.
fn prefix_sid_output_label<V>(
    area: &Area<V>,
    instance: &InstanceUpView<'_, V>,
    nbr_router_id: Ipv4Addr,
    prefix_sid: &V::PrefixSid,
    last_hop: bool,
    lsa_entries: &Arena<LsaEntry<V>>,
) -> Result<Label, Error<V>>
where
    V: Version,
{
    if last_hop {
        // TODO: handle the M-Flag (Mapping Server Flag).

        // Handle the NP-Flag.
        if !prefix_sid.flags().contains(PrefixSidFlags::NP) {
            return Ok(Label::implicit_null());
        }

        // Handle the E-Flag.
        if prefix_sid.flags().contains(PrefixSidFlags::E) {
            return Ok(Label::explicit_null(instance.state.af));
        }
    }

    // Get resolved MPLS label.
    match prefix_sid.sid() {
        Sid::Index(index) => {
            // Get SRGB of the nexthop router.
            let ri = V::area_router_information(
                &area.state.lsdb,
                nbr_router_id,
                lsa_entries,
            );
            if ri.srgb.is_empty() {
                return Err(Error::SrgbNotFound(area.area_id, nbr_router_id));
            }
            index_to_label(instance, nbr_router_id, index, &ri.srgb)
        }
        Sid::Label(label) => {
            // V/L SIDs have local significance, so only adjacent routers can
            // use them.
            if last_hop {
                Ok(label)
            } else {
                Ok(Label::implicit_null())
            }
        }
    }
}

// Maps SID index to MPLS label value.
fn index_to_label<V>(
    instance: &InstanceUpView<'_, V>,
    nbr_router_id: Ipv4Addr,
    mut index: u32,
    srgbs: &[&SidLabelRangeTlv],
) -> Result<Label, Error<V>>
where
    V: Version,
{
    for srgb in srgbs {
        let first = match srgb.first {
            Sid::Label(label) => label,
            Sid::Index(_) => {
                // SID ranges are rather obscure. What are they useful for?
                continue;
            }
        };

        if index >= srgb.range {
            // SID index falls outside the MPLS label range. Check the next one.
            index -= srgb.range;
            continue;
        }

        // Compute the MPLS label by adding the SID index (minus the previous
        // SRGB ranges sizes) to the current SRGB lower bound.
        let label = first.get() + index;
        return Ok(Label::new(label));
    }

    notification::sr_index_out_of_range(instance, nbr_router_id, index);
    Err(Error::InvalidSidIndex(index))
}
