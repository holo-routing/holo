//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::num::NonZeroI32;

use capctl::caps::CapState;
use futures::TryStreamExt;
use futures::executor::block_on;
use futures::future::join_all;
use holo_utils::capabilities;
use holo_utils::mpls::Label;
use holo_utils::protocol::Protocol;
use holo_utils::southbound::{Nexthop, RouteKind};
use ipnetwork::IpNetwork;
use netlink_packet_core::ErrorMessage;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{
    MplsLabel, RouteMessage, RouteNextHop, RouteProtocol, RouteType,
};
use rtnetlink::{
    Error, Handle, RouteMessageBuilder, RouteNextHopBuilder, new_connection,
};
use sysctl::{Ctl, Sysctl, SysctlError};
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::task::JoinHandle;
use tracing::{error, warn};

use crate::dataplane::Dataplane;
use crate::interface::Interfaces;
use crate::rib::Route;

// Error code returned by the kernel when the route to delete is already gone.
const ESRCH: NonZeroI32 = NonZeroI32::new(-libc::ESRCH).unwrap();

// Metric of the IP routes installed by Holo. Installing a route replaces any
// route with the same prefix and metric, so this must differ from the metric
// of the connected routes the kernel adds itself, to avoid overwriting them.
const ROUTE_METRIC: u32 = 20;

// Non-standard protocol numbers, unknown to iproute2, the same ones FRR uses.
// Static routes need their own to avoid conflicts with other sources that use
// the standard number for static routes.
const ROUTE_PROTOCOL_LDP: u8 = 193;
const ROUTE_PROTOCOL_STATIC: u8 = 196;

// Handle used to program the Linux dataplane via netlink.
#[derive(Debug)]
pub struct LinuxDataplane {
    handle: Handle,
    // Netlink Tx channel.
    tx: Sender<NetlinkRequest>,
    // Netlink Tx task.
    tx_task: JoinHandle<()>,
}

// Netlink request enqueued for asynchronous execution.
#[derive(Debug)]
enum NetlinkRequest {
    IpRouteInstall(IpNetwork, RouteMessage),
    IpRouteUninstall(IpNetwork, RouteMessage),
    MplsRouteInstall(Label, RouteMessage),
    MplsRouteUninstall(Label, RouteMessage),
}

// Limit both outstanding ACKs and the backlog from the blocking RIB worker.
// A small window also bounds the reply traffic queued on the netlink socket.
const TX_WINDOW: usize = 64;
const TX_QUEUE: usize = 16 * TX_WINDOW;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum RouteKey {
    Ip(IpNetwork),
    Mpls(Label),
}

// Take whatever is ready without waiting to fill the window. Never overlap
// operations on the same destination, even across a change of protocol.
async fn transmit<F>(
    mut rx: Receiver<NetlinkRequest>,
    execute: impl Fn(NetlinkRequest) -> F,
) where
    F: Future<Output = ()>,
{
    let mut requests = Vec::with_capacity(TX_WINDOW);
    let mut keys = BTreeSet::new();
    let mut pending = Vec::with_capacity(TX_WINDOW);
    while rx.recv_many(&mut requests, TX_WINDOW).await != 0 {
        for request in requests.drain(..) {
            let key = request.key();
            if !keys.insert(key) {
                join_all(pending.drain(..)).await;
                keys.clear();
                keys.insert(key);
            }
            pending.push(execute(request));
        }
        join_all(pending.drain(..)).await;
        keys.clear();
    }
}

// ===== impl LinuxDataplane =====

impl Dataplane for LinuxDataplane {
    fn init() -> LinuxDataplane {
        // Enable IPv4 and IPv6 forwarding in the kernel.
        if let Err(error) = ipv4_forwarding("1") {
            warn!(%error, "failed to enable IPv4 forwarding");
        }
        if let Err(error) = ipv6_forwarding("1") {
            warn!(%error, "failed to enable IPv6 forwarding");
        }

        // Set the maximum number of MPLS labels available for forwarding.
        if let Err(error) = mpls_platform_labels("1048575") {
            warn!(%error, "failed to set MPLS platform labels");
        }

        // Create netlink connection.
        let (conn, handle, _) = match new_connection() {
            Ok(conn) => conn,
            Err(error) => {
                error!(%error, "failed to create netlink socket");
                std::process::exit(1);
            }
        };

        // Spawn the netlink connection on a separate thread with permanent
        // elevated capabilities.
        std::thread::spawn(|| {
            // Raise capabilities.
            let mut caps = CapState::get_current().unwrap();
            caps.effective = caps.permitted;
            if let Err(error) = caps.set_current() {
                error!("failed to update current capabilities: {}", error);
            }

            // Serve requests initiated by the netlink handle.
            block_on(conn)
        });

        // Start netlink Tx task.
        let (tx, rx) = mpsc::channel(TX_QUEUE);
        let tx_handle = handle.clone();
        let tx_task = tokio::task::spawn(async move {
            transmit(rx, |request| request.execute(&tx_handle)).await;
        });

        LinuxDataplane {
            handle,
            tx,
            tx_task,
        }
    }

    fn ip_route_install(
        &self,
        prefix: &IpNetwork,
        route: &Route,
        interfaces: &Interfaces,
    ) {
        // Create netlink message.
        let protocol = netlink_protocol(route.owner.protocol());
        let af = match prefix {
            IpNetwork::V4(_) => AddressFamily::Inet,
            IpNetwork::V6(_) => AddressFamily::Inet6,
        };
        let nexthops = netlink_nexthops(af, route.nexthops.iter(), interfaces);
        let mut builder = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(prefix.ip(), prefix.prefix())
            .unwrap()
            .protocol(protocol)
            .priority(ROUTE_METRIC)
            .kind(match route.kind {
                RouteKind::Unicast => RouteType::Unicast,
                RouteKind::Blackhole => RouteType::BlackHole,
                RouteKind::Unreachable => RouteType::Unreachable,
                RouteKind::Prohibit => RouteType::Prohibit,
            });

        // Blackhole, unreachable and prohibit routes have no nexthops, and the
        // kernel rejects an empty multipath attribute.
        if !nexthops.is_empty() {
            builder = builder.multipath(nexthops);
        }
        let msg = builder.build();

        // Enqueue netlink request.
        let _ = self
            .tx
            .blocking_send(NetlinkRequest::IpRouteInstall(*prefix, msg));
    }

    fn ip_route_uninstall(&self, prefix: &IpNetwork, protocol: Protocol) {
        // Create netlink message.
        let protocol = netlink_protocol(protocol);
        let msg = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(prefix.ip(), prefix.prefix())
            .unwrap()
            .protocol(protocol)
            .priority(ROUTE_METRIC)
            .kind(RouteType::Unspec)
            .build();

        // Enqueue netlink request.
        let _ = self
            .tx
            .blocking_send(NetlinkRequest::IpRouteUninstall(*prefix, msg));
    }

    fn mpls_route_install(
        &self,
        local_label: Label,
        route: &Route,
        interfaces: &Interfaces,
    ) {
        // Create netlink message.
        let label = MplsLabel {
            label: local_label.get(),
            traffic_class: 0,
            bottom_of_stack: true,
            ttl: 0,
        };
        let protocol = netlink_protocol(route.owner.protocol());
        let nexthops = netlink_nexthops(
            AddressFamily::Mpls,
            route.nexthops.iter(),
            interfaces,
        );
        let msg = RouteMessageBuilder::<MplsLabel>::new()
            .label(label)
            .protocol(protocol)
            .multipath(nexthops)
            .build();

        // Enqueue netlink request.
        let _ = self
            .tx
            .blocking_send(NetlinkRequest::MplsRouteInstall(local_label, msg));
    }

    fn mpls_route_uninstall(&self, local_label: Label, protocol: Protocol) {
        // Create netlink message.
        let label = MplsLabel {
            label: local_label.get(),
            traffic_class: 0,
            bottom_of_stack: true,
            ttl: 0,
        };
        let protocol = netlink_protocol(protocol);
        let msg = RouteMessageBuilder::<MplsLabel>::new()
            .label(label)
            .protocol(protocol)
            .build();

        // Enqueue netlink request.
        let _ = self.tx.blocking_send(NetlinkRequest::MplsRouteUninstall(
            local_label,
            msg,
        ));
    }

    // Purges stale routes that may have been left behind by a previous Holo
    // instance.
    //
    // Normally, `holo-routing` removes all installed routes before exiting. In
    // some cases, however, such as a panic or termination by a signal like
    // SIGKILL, the process may exit abruptly, leaving routes in the kernel
    // routing table.
    //
    // This method should be called during startup to clean up any such stale
    // routes. It filters routes by protocol type (e.g., BGP, OSPF), assuming
    // that only Holo installs routes using those protocols.
    async fn purge_stale_routes(&self) {
        let msg = RouteMessageBuilder::<IpAddr>::new().build();
        let mut routes = self.handle.route().get(msg).execute();
        while let Ok(Some(route)) = routes.try_next().await {
            // Only target routes installed by Holo.
            let protocol = route.header.protocol;
            if !matches!(
                protocol,
                RouteProtocol::Bgp
                    | RouteProtocol::Isis
                    | RouteProtocol::Other(ROUTE_PROTOCOL_LDP)
                    | RouteProtocol::Ospf
                    | RouteProtocol::Rip
                    | RouteProtocol::Other(ROUTE_PROTOCOL_STATIC)
            ) {
                continue;
            }

            // Attempt to uninstall the stale route.
            if let Err(error) = self.handle.route().del(route).execute().await {
                warn!(?protocol, ?error, "failed to purge stale route");
            }
        }
    }

    fn flush(self) {
        drop(self.tx);
        let _ = tokio::runtime::Handle::current().block_on(self.tx_task);
    }
}

// ===== impl NetlinkRequest =====

impl NetlinkRequest {
    fn key(&self) -> RouteKey {
        match self {
            Self::IpRouteInstall(prefix, _)
            | Self::IpRouteUninstall(prefix, _) => RouteKey::Ip(*prefix),
            Self::MplsRouteInstall(label, _)
            | Self::MplsRouteUninstall(label, _) => RouteKey::Mpls(*label),
        }
    }

    async fn execute(self, handle: &Handle) {
        match self {
            NetlinkRequest::IpRouteInstall(prefix, msg) => {
                let request = handle.route().add(msg).replace();
                if let Err(error) = request.execute().await {
                    error!(%prefix, %error, "failed to install route");
                }
            }
            NetlinkRequest::IpRouteUninstall(prefix, msg) => {
                let request = handle.route().del(msg);
                if let Err(error) = request.execute().await
                    // Ignore "No such process" error (route is already gone).
                    && !matches!(
                        error,
                        Error::NetlinkError(ErrorMessage {
                            code: Some(code),
                            ..
                        })
                        if code == ESRCH
                    )
                {
                    error!(%prefix, %error, "failed to uninstall route");
                }
            }
            NetlinkRequest::MplsRouteInstall(label, msg) => {
                let request = handle.route().add(msg).replace();
                if let Err(error) = request.execute().await {
                    error!(%label, %error, "failed to install MPLS route");
                }
            }
            NetlinkRequest::MplsRouteUninstall(label, msg) => {
                let request = handle.route().del(msg);
                if let Err(error) = request.execute().await
                    // Ignore "No such process" error (route is already gone).
                    && !matches!(
                        error,
                        Error::NetlinkError(ErrorMessage {
                            code: Some(code),
                            ..
                        })
                        if code == ESRCH
                    )
                {
                    error!(%label, %error, "failed to uninstall MPLS route");
                }
            }
        }
    }
}

// ===== helper functions =====

fn netlink_protocol(protocol: Protocol) -> RouteProtocol {
    match protocol {
        Protocol::BGP => RouteProtocol::Bgp,
        Protocol::ISIS => RouteProtocol::Isis,
        Protocol::LDP => RouteProtocol::Other(ROUTE_PROTOCOL_LDP),
        Protocol::OSPFV2 | Protocol::OSPFV3 => RouteProtocol::Ospf,
        Protocol::RIPV2 | Protocol::RIPNG => RouteProtocol::Rip,
        Protocol::STATIC => RouteProtocol::Other(ROUTE_PROTOCOL_STATIC),
        _ => RouteProtocol::Unspec,
    }
}

fn netlink_nexthops<'a>(
    af: AddressFamily,
    nexthops: impl Iterator<Item = &'a Nexthop>,
    interfaces: &Interfaces,
) -> Vec<RouteNextHop> {
    let mut nl_nexthops = vec![];

    for nexthop in nexthops {
        match nexthop {
            Nexthop::Address {
                addr,
                ifindex,
                labels,
            } => {
                let mut nl_nexthop = RouteNextHopBuilder::new(af)
                    .interface(*ifindex)
                    .via(*addr)
                    .unwrap();

                // Add MPLS labels if present.
                if !labels.is_empty() {
                    nl_nexthop = nl_nexthop.mpls(netlink_label_stack(labels));
                }

                // Use 'onlink' for IPv4 nexthops through unnumbered interfaces,
                // as the nexthop address isn't on any of their subnets.
                //
                // MPLS routes are skipped: the kernel rejects nexthop flags on
                // them, and doesn't check their nexthop address anyway.
                if af != AddressFamily::Mpls
                    && addr.is_ipv4()
                    && let Some(iface) = interfaces.get_by_ifindex(*ifindex)
                    && iface.is_unnumbered()
                {
                    nl_nexthop = nl_nexthop.onlink();
                }

                nl_nexthops.push(nl_nexthop.build());
            }
            Nexthop::Interface { ifindex } => {
                let nl_nexthop =
                    RouteNextHopBuilder::new(af).interface(*ifindex);
                nl_nexthops.push(nl_nexthop.build());
            }
            Nexthop::Recursive { resolved, .. } => nl_nexthops
                .extend(netlink_nexthops(af, resolved.iter(), interfaces)),
        }
    }

    nl_nexthops
}

fn netlink_label_stack(labels: &[Label]) -> Vec<MplsLabel> {
    let mut labels = labels
        .iter()
        .filter(|label| !label.is_implicit_null())
        .map(|label| MplsLabel {
            label: label.get(),
            traffic_class: 0,
            bottom_of_stack: false,
            ttl: 0,
        })
        .collect::<Vec<_>>();
    if let Some(label) = labels.last_mut() {
        label.bottom_of_stack = true;
    }
    labels
}

fn ipv4_forwarding(enable: &str) -> Result<(), SysctlError> {
    capabilities::raise(|| {
        let ctl = Ctl::new("net.ipv4.ip_forward")?;
        ctl.set_value_string(enable)?;
        Ok(())
    })
}

fn ipv6_forwarding(enable: &str) -> Result<(), SysctlError> {
    capabilities::raise(|| {
        let ctl = Ctl::new("net.ipv6.conf.all.forwarding")?;
        ctl.set_value_string(enable)?;
        Ok(())
    })
}

fn mpls_platform_labels(max: &str) -> Result<(), SysctlError> {
    capabilities::raise(|| {
        let ctl = Ctl::new("net.mpls.platform_labels")?;
        ctl.set_value_string(max)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    #[tokio::test]
    async fn window_is_bounded_and_drains_after_close() {
        let (tx, rx) = mpsc::channel(TX_QUEUE);
        for i in 0..TX_QUEUE {
            tx.try_send(NetlinkRequest::MplsRouteInstall(
                Label::new(16 + i as u32),
                RouteMessage::default(),
            ))
            .unwrap();
        }
        assert_eq!(tx.capacity(), 0);
        drop(tx);

        let active = Cell::new(0);
        let peak = Cell::new(0);
        let completed = Cell::new(0);
        transmit(rx, |_| async {
            active.set(active.get() + 1);
            peak.set(peak.get().max(active.get()));
            tokio::task::yield_now().await;
            active.set(active.get() - 1);
            completed.set(completed.get() + 1);
        })
        .await;
        assert_eq!(peak.get(), TX_WINDOW);
        assert_eq!(completed.get(), TX_QUEUE);
    }

    #[tokio::test]
    async fn delete_waits_for_install_of_same_prefix_or_label() {
        use NetlinkRequest::*;
        let (tx, rx) = mpsc::channel(4);
        let prefix = "2001:db8::/32".parse().unwrap();
        let label = Label::new(16);
        for request in [
            IpRouteInstall(prefix, RouteMessage::default()),
            MplsRouteInstall(label, RouteMessage::default()),
            IpRouteUninstall(prefix, RouteMessage::default()),
            MplsRouteUninstall(label, RouteMessage::default()),
        ] {
            tx.try_send(request).unwrap();
        }
        drop(tx);

        let installed = RefCell::new(BTreeSet::new());
        transmit(rx, |request| {
            let installed = &installed;
            async move {
                match request {
                    IpRouteInstall(..) | MplsRouteInstall(..) => {
                        tokio::task::yield_now().await;
                        installed.borrow_mut().insert(request.key());
                    }
                    _ => assert!(installed.borrow_mut().remove(&request.key())),
                }
            }
        })
        .await;
        assert!(installed.into_inner().is_empty());
    }
}
