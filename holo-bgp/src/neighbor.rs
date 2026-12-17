//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{self, AtomicU32};
use std::time::Duration;

use arbitrary::Arbitrary;
use chrono::{DateTime, Utc};
use holo_protocol::InstanceChannelsTx;
use holo_utils::bgp::{AfiSafi, RouteType, WellKnownCommunities};
use holo_utils::ibus::IbusChannelsTx;
use holo_utils::socket::{TTL_MAX, TcpConnInfo, TcpStream, TransportStream};
use holo_utils::task::{IntervalTask, Task, TimeoutTask};
use num_traits::{FromPrimitive, ToPrimitive};
use tokio::sync::mpsc;
use tokio::sync::mpsc::{Sender, UnboundedSender};
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, ServerName,
};
use tokio_rustls::rustls::server::{
    NoServerSessionStorage, WebPkiClientVerifier,
};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::af::{AddressFamily, Ipv4Unicast, Ipv6Unicast};
use crate::debug::Debug;
use crate::error::{Error, NbrTlsError, TlsCfgError, TlsIoError};
use crate::instance::{Instance, InstanceUpView};
use crate::network::BOT_ALPN;
use crate::northbound::configuration::{
    InstanceCfg, NeighborCfg, NeighborTlsCfg,
};
use crate::northbound::notification;
use crate::northbound::rpc::ClearType;
use crate::packet::attribute::{AS_TRANS, Attrs};
use crate::packet::iana::{
    Afi, CeaseSubcode, ErrorCode, FsmErrorSubcode, Safi,
};
use crate::packet::message::{
    Capability, DecodeCxt, EncodeCxt, KeepaliveMsg, Message,
    NegotiatedCapability, NotificationMsg, OpenMsg, RouteRefreshMsg,
};
use crate::prefix_limit::PrefixLimitState;
use crate::rib::{BestRoute, Rib, RouteOrigin};
#[cfg(feature = "testing")]
use crate::tasks::messages::ProtocolOutputMsg;
use crate::tasks::messages::input::{
    NbrTimerMsg, TcpConnectMsg, TlsAcceptMsg, TlsConnectMsg,
};
use crate::tasks::messages::output::NbrTxMsg;
use crate::{events, rib, tasks};

// Large hold-time used during session initialization.
const LARGE_HOLDTIME: u16 = 240;

#[derive(Debug)]
pub struct NeighborTlsState {
    pub server_config: Arc<ServerConfig>,
    pub client_config: Arc<ClientConfig>,
    pub sni: ServerName<'static>,
}

// BGP neighbor.
#[derive(Debug)]
pub struct Neighbor {
    pub index: PeerIndex,
    pub remote_addr: IpAddr,
    pub config: NeighborCfg,
    pub state: fsm::State,
    pub peer_type: PeerType,
    pub conn_info: Option<TcpConnInfo>,
    pub conn_origin: Option<ConnOrigin>,
    pub colliding: Option<CollidingConn>,
    pub shared_subnet: bool,
    // Directly connected peer interface used to scope received IPv6 next hops.
    pub ifindex: Option<u32>,
    pub identifier: Option<Ipv4Addr>,
    pub holdtime_nego: Option<u16>,
    pub capabilities_adv: BTreeSet<Capability>,
    pub capabilities_rcvd: BTreeSet<Capability>,
    pub capabilities_nego: BTreeSet<NegotiatedCapability>,
    pub notification_sent: Option<(DateTime<Utc>, NotificationMsg)>,
    pub notification_rcvd: Option<(DateTime<Utc>, NotificationMsg)>,
    pub last_established: Option<DateTime<Utc>>,
    pub statistics: NeighborStatistics,
    pub tasks: NeighborTasks,
    pub prefix_limits: BTreeMap<Option<AfiSafi>, PrefixLimitState>,
    pub prefix_limit_idle: bool,
    pub prefix_limit_restart: Option<tokio::time::Instant>,
    pub update_queues: NeighborUpdateQueues,
    pub msg_txp: Option<UnboundedSender<NbrTxMsg>>,
    pub tls: Option<Arc<NeighborTlsState>>,
}

// Which end of a TCP connection opened it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnOrigin {
    Local,
    Remote,
}

// A second TCP connection to the neighbor, opened by the other end while the
// first was still being set up. Both are kept until the collision between
// them is resolved, as RFC 4271 section 6.8 describes.
#[derive(Debug)]
pub struct CollidingConn {
    pub conn_info: TcpConnInfo,
    pub origin: ConnOrigin,
    pub msg_txp: UnboundedSender<NbrTxMsg>,
    pub tcp_rx: Task<()>,
}

// BGP peer type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[derive(Arbitrary)]
pub enum PeerType {
    Internal,
    External,
}

// Neighbor statistics.
#[derive(Debug, Default)]
pub struct NeighborStatistics {
    pub established_transitions: u32,
    pub msgs_rcvd: MessageStatistics,
    pub msgs_sent: MessageStatistics,
    pub erroneous_updates_withdrawn: u32,
    pub erroneous_updates_attribute_discarded: u32,
    pub in_update_elapsed_time: Duration,
}

// Inbound and outbound message counters.
#[derive(Debug, Default)]
pub struct MessageStatistics {
    pub total: Arc<AtomicU32>,
    pub updates: u32,
    pub notifications: u32,
    pub route_refreshes: u32,
}

// Neighbor tasks.
#[derive(Debug, Default)]
pub struct NeighborTasks {
    pub autostart: Option<TimeoutTask>,
    pub connect: Option<Task<()>>,
    pub accept: Option<Task<()>>,
    pub connect_retry: Option<TimeoutTask>,
    pub tcp_rx: Option<Task<()>>,
    pub keepalive: Option<IntervalTask>,
    pub holdtime: Option<TimeoutTask>,
}

// Neighbor Tx update queues.
#[derive(Debug, Default)]
pub struct NeighborUpdateQueues {
    pub ipv4_unicast: NeighborUpdateQueue<Ipv4Unicast>,
    pub ipv6_unicast: NeighborUpdateQueue<Ipv6Unicast>,
}

// Neighbor Tx update queue.
#[derive(Debug)]
pub struct NeighborUpdateQueue<A: AddressFamily> {
    pub reach: BTreeMap<Attrs, BTreeSet<A::IpNetwork>>,
    pub unreach: BTreeSet<A::IpNetwork>,
}

// Collection of BGP neighbors.
#[derive(Debug, Default)]
pub struct Neighbors {
    // Neighbor binary tree keyed by remote address (1:1).
    addr_tree: BTreeMap<IpAddr, Neighbor>,
    // Next available peer index.
    next_index: u32,
}

// Identifier assigned to a neighbor, used to key the Adj-RIB tables.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct PeerIndex(u32);

// ===== impl Neighbors =====

impl Neighbors {
    // Creates and inserts a neighbor, assigning it a fresh peer index.
    pub(crate) fn insert(&mut self, addr: IpAddr, peer_type: PeerType) {
        let index = self.next_index();
        let nbr = Neighbor::new(index, addr, peer_type);
        self.addr_tree.insert(addr, nbr);
    }

    // Removes the neighbor corresponding to the given remote address.
    pub(crate) fn remove(&mut self, addr: &IpAddr) -> Option<Neighbor> {
        self.addr_tree.remove(addr)
    }

    // Returns a reference to the neighbor corresponding to the given remote
    // address.
    pub(crate) fn get(&self, addr: &IpAddr) -> Option<&Neighbor> {
        self.addr_tree.get(addr)
    }

    // Returns a mutable reference to the neighbor corresponding to the given
    // remote address.
    pub(crate) fn get_mut(&mut self, addr: &IpAddr) -> Option<&mut Neighbor> {
        self.addr_tree.get_mut(addr)
    }

    // Returns an iterator visiting all neighbors.
    //
    // Neighbors are ordered by their remote addresses.
    pub(crate) fn values(&self) -> impl Iterator<Item = &'_ Neighbor> + '_ {
        self.addr_tree.values()
    }

    // Returns an iterator visiting all neighbors with mutable references.
    //
    // Neighbors are ordered by their remote addresses.
    pub(crate) fn values_mut(
        &mut self,
    ) -> impl Iterator<Item = &'_ mut Neighbor> + '_ {
        self.addr_tree.values_mut()
    }

    // Get next peer index.
    fn next_index(&mut self) -> PeerIndex {
        let index = PeerIndex(self.next_index);
        self.next_index = self.next_index.wrapping_add(1);
        index
    }
}

// Finite State Machine.
pub mod fsm {
    use holo_utils::socket::{TcpConnInfo, TransportStream};
    use serde::{Deserialize, Serialize};

    use super::ConnOrigin;
    use crate::packet::error::DecodeError;
    use crate::packet::message::{NotificationMsg, OpenMsg};

    // FSM states.
    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum State {
        Idle,
        Connect,
        Active,
        OpenSent,
        OpenConfirm,
        Established,
    }

    // FSM events.
    //
    // The original RFC FSM events are listed above each event for clarity.
    #[derive(Debug)]
    pub enum Event {
        // ManualStart
        // ManualStart_with_PassiveTcpEstablishment
        Start,
        // ManualStop
        Stop(Option<NotificationMsg>),
        // Tcp_CR_Acked
        // TcpConnectionConfirmed
        Connected(TransportStream, TcpConnInfo, ConnOrigin),
        // TcpConnectionFails
        ConnFail,
        // BGPHeaderErr
        // BGPOpenMsgErr
        // UpdateMsgErr
        RcvdError(DecodeError),
        // BGPOpen
        RcvdOpen(OpenMsg),
        // NotifMsg
        RcvdNotif(NotificationMsg),
        // KeepAliveMsg
        RcvdKalive,
        // UpdateMsg
        RcvdUpdate,
        // RouteRefreshMsg (not an RFC 4271 event)
        RcvdRouteRefresh,
        // ConnectRetryTimer_Expires
        // HoldTimer_Expires
        // AutomaticStart
        // AutomaticStart_with_PassiveTcpEstablishment
        Timer(Timer),
    }

    // BGP timers.
    //
    // Note: KEEPALIVE messages are sent independently, separate from the FSM.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[derive(Deserialize, Serialize)]
    pub enum Timer {
        ConnectRetry,
        Hold,
        AutoStart,
        PrefixLimitRestart,
    }
}

// ===== impl Neighbor =====

impl Neighbor {
    // Creates a new neighbor in the Idle state with default configuration.
    fn new(
        index: PeerIndex,
        remote_addr: IpAddr,
        peer_type: PeerType,
    ) -> Neighbor {
        Neighbor {
            index,
            remote_addr,
            config: Default::default(),
            state: fsm::State::Idle,
            peer_type,
            conn_info: None,
            conn_origin: None,
            colliding: None,
            shared_subnet: false,
            ifindex: None,
            identifier: None,
            holdtime_nego: None,
            capabilities_adv: Default::default(),
            capabilities_rcvd: Default::default(),
            capabilities_nego: Default::default(),
            notification_sent: None,
            notification_rcvd: None,
            last_established: None,
            statistics: Default::default(),
            tasks: Default::default(),
            prefix_limits: Default::default(),
            prefix_limit_idle: false,
            prefix_limit_restart: None,
            update_queues: Default::default(),
            msg_txp: None,
            tls: None,
        }
    }

    fn tls(&mut self) -> Result<(), NbrTlsError> {
        let tls_cfg: &NeighborTlsCfg =
            self.config.transport.tls_cfg.as_ref().ok_or(
                NbrTlsError::TlsCfgError(
                    self.remote_addr,
                    TlsCfgError::InvalidTlsCfg,
                ),
            )?;

        // For now, draft-wirtgen-bgp-tls-05 does not specify how to handle
        // certificate rotation. We ban it completely for this first
        // implementation.
        // FIXME: Handle TLS certificate rotation when specified.
        if self.tls.is_some() {
            return Ok(());
        }

        let ca_chain = &tls_cfg.ca_chain;
        let cert = &tls_cfg.cert;
        let privkey = &tls_cfg.privkey;

        let chain = CertificateDer::pem_file_iter(ca_chain).map_err(|e| {
            NbrTlsError::TlsIoError(self.remote_addr, TlsIoError::CaChain(e))
        })?;
        let certs = CertificateDer::pem_file_iter(cert).map_err(|e| {
            NbrTlsError::TlsIoError(self.remote_addr, TlsIoError::Cert(e))
        })?;
        let pkey = PrivateKeyDer::from_pem_file(privkey).map_err(|e| {
            NbrTlsError::TlsIoError(self.remote_addr, TlsIoError::PrivKey(e))
        })?;

        // Load own certificate chain.
        let mut my_certs: Vec<CertificateDer<'static>> = Default::default();
        for cert in certs {
            let cert = cert.map_err(|e| {
                NbrTlsError::TlsIoError(self.remote_addr, TlsIoError::Cert(e))
            })?;
            my_certs.push(cert);
        }

        // Fill CertStore.
        let mut root_store = RootCertStore::empty();
        for ca_cert in chain {
            let cert = ca_cert.map_err(|e| {
                NbrTlsError::TlsIoError(
                    self.remote_addr,
                    TlsIoError::CaChain(e),
                )
            })?;
            root_store
                .add(cert)
                .map_err(|e| NbrTlsError::CertStore(self.remote_addr, e))?;
        }

        let sni = ServerName::try_from(tls_cfg.sni.as_str())
            .map(|s| s.to_owned())
            .map_err(|_| {
                NbrTlsError::TlsCfgError(
                    self.remote_addr,
                    TlsCfgError::InvalidSni,
                )
            })?;

        // draft-wirtgen-bgp-tls-05 §4.3:
        // "Implementations MUST support TLS 1.3 [RFC8446] with mutual TLS
        // authentication. The connection MUST NOT proceed for any lower TLS
        // version."
        let versions = [&tokio_rustls::rustls::version::TLS13];

        let crypto_provider = Arc::new(default_provider());
        let root_store = Arc::new(root_store);

        let verifier = WebPkiClientVerifier::builder_with_provider(
            root_store.clone(),
            crypto_provider.clone(),
        )
        .build()
        .map_err(|e| {
            NbrTlsError::TlsCfgError(
                self.remote_addr,
                TlsCfgError::InvalidWebPkiVerifier(e),
            )
        })?;

        let mut server_cfg =
            ServerConfig::builder_with_provider(crypto_provider.clone())
                .with_protocol_versions(&versions)
                .map_err(|e| {
                    NbrTlsError::TlsCfgError(
                        self.remote_addr,
                        TlsCfgError::InvalidTlsServerCfg(e),
                    )
                })?
                .with_client_cert_verifier(verifier)
                .with_single_cert(my_certs.clone(), pkey.clone_key())
                .map_err(|e| {
                    NbrTlsError::TlsCfgError(
                        self.remote_addr,
                        TlsCfgError::InvalidTlsServerCfg(e),
                    )
                })?;

        // draft-wirtgen-bgp-tls-05 §4.5: "For BGP over TLS, the ALPN identifier
        // is the octet sequence 0x62 0x6F 0x74 0x6C 0x73 ("botls") [...]
        // The passive BGP peer MUST indicate the selected protocol in the
        // EncryptedExtensions message:"
        server_cfg.alpn_protocols.push(BOT_ALPN.to_vec());

        // draft-wirtgen-bgp-tls-05 §5.2: "If a new TCP/TLS connection is
        // established, full TLS certificate validation procedures MUST be
        // performed during the new TLS handshake."
        // We disable TLS session resumption.
        server_cfg.session_storage = Arc::new(NoServerSessionStorage {});
        server_cfg.send_tls13_tickets = 0;

        let mut client_cfg =
            ClientConfig::builder_with_provider(crypto_provider)
                .with_protocol_versions(&versions)
                .map_err(|e| {
                    NbrTlsError::TlsCfgError(
                        self.remote_addr,
                        TlsCfgError::InvalidTlsClientCfg(e),
                    )
                })?
                .with_root_certificates(root_store)
                .with_client_auth_cert(my_certs, pkey)
                .map_err(|e| {
                    NbrTlsError::TlsCfgError(
                        self.remote_addr,
                        TlsCfgError::InvalidTlsClientCfg(e),
                    )
                })?;

        // draft-wirtgen-bgp-tls-05 §4.5: "For BGP over TLS, the ALPN identifier
        // is the octet sequence 0x62 0x6F 0x74 0x6C 0x73 ("botls") [...]
        // An active BGP peer initiating the TLS exchange MUST include the
        // following extension in its ClientHello:".
        client_cfg.alpn_protocols.push(BOT_ALPN.to_vec());

        // draft-wirtgen-bgp-tls-05 §5.2: "If a new TCP/TLS connection is
        // established, full TLS certificate validation procedures MUST be
        // performed during the new TLS handshake."
        // We disable TLS session resumption.
        client_cfg.resumption = Resumption::disabled();

        self.tls = Some(Arc::new(NeighborTlsState {
            server_config: Arc::new(server_cfg),
            client_config: Arc::new(client_cfg),
            sni,
        }));

        Ok(())
    }

    // Injects an event into the neighbor's FSM.
    pub(crate) fn fsm_event(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        event: fsm::Event,
    ) {
        if matches!(event, fsm::Event::Timer(fsm::Timer::PrefixLimitRestart)) {
            if self.prefix_limit_idle
                && self.config.enabled
                && self.prefix_limit_restart.is_some_and(|deadline| {
                    tokio::time::Instant::now() >= deadline
                })
            {
                self.reset_prefix_limit();
                self.fsm_event(instance, fsm::Event::Start);
            }
            return;
        }
        if self.prefix_limit_idle && !matches!(event, fsm::Event::Stop(_)) {
            return;
        }
        if self.config.trace_opts.events_resolved {
            Debug::NbrFsmEvent(&self.remote_addr, &event).log();
        }

        // Process FSM event.
        let rib = &mut instance.state.rib;
        let next_state = match self.state {
            // Idle state
            fsm::State::Idle => match event {
                fsm::Event::Start
                | fsm::Event::Timer(fsm::Timer::AutoStart) => {
                    if self.config.transport.passive_mode {
                        Some(fsm::State::Active)
                    } else {
                        self.connect_retry_start(
                            &instance.tx.protocol_input.nbr_timer,
                        );
                        self.connect(&instance.tx.protocol_input.tcp_connect);
                        Some(fsm::State::Connect)
                    }
                }
                _ => None,
            },
            // Connect state
            fsm::State::Connect => match event {
                fsm::Event::Start => None,
                fsm::Event::Stop(_) => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::Connected(stream, conn_info, origin) => {
                    self.connect_retry_stop();
                    self.connection_setup(stream, conn_info, origin, instance);
                    self.open_send(instance.config, instance.state.router_id);
                    self.holdtime_start(
                        LARGE_HOLDTIME,
                        &instance.tx.protocol_input.nbr_timer,
                    );
                    Some(fsm::State::OpenSent)
                }
                fsm::Event::ConnFail => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdError(error) => {
                    let msg = NotificationMsg::from(error);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                fsm::Event::Timer(fsm::Timer::ConnectRetry) => {
                    self.connect(&instance.tx.protocol_input.tcp_connect);
                    self.connect_retry_start(
                        &instance.tx.protocol_input.nbr_timer,
                    );
                    None
                }
                _ => {
                    // FSM error.
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
            },
            // Active state
            fsm::State::Active => match event {
                fsm::Event::Start => None,
                fsm::Event::Stop(_) => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::Connected(stream, conn_info, origin) => {
                    self.connect_retry_stop();
                    self.connection_setup(stream, conn_info, origin, instance);
                    self.open_send(instance.config, instance.state.router_id);
                    self.holdtime_start(
                        LARGE_HOLDTIME,
                        &instance.tx.protocol_input.nbr_timer,
                    );
                    Some(fsm::State::OpenSent)
                }
                fsm::Event::ConnFail => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdError(error) => {
                    let msg = NotificationMsg::from(error);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                fsm::Event::Timer(fsm::Timer::ConnectRetry) => {
                    self.connect(&instance.tx.protocol_input.tcp_connect);
                    self.connect_retry_start(
                        &instance.tx.protocol_input.nbr_timer,
                    );
                    Some(fsm::State::Connect)
                }
                _ => {
                    // FSM error.
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
            },
            // OpenSent state
            fsm::State::OpenSent => match event {
                fsm::Event::Start => None,
                fsm::Event::Stop(msg) => {
                    self.session_close(rib, instance.tx, msg);
                    Some(fsm::State::Idle)
                }
                fsm::Event::ConnFail => {
                    self.session_close(rib, instance.tx, None);
                    if !self.config.transport.passive_mode {
                        self.connect_retry_start(
                            &instance.tx.protocol_input.nbr_timer,
                        );
                    }
                    Some(fsm::State::Active)
                }
                fsm::Event::RcvdError(error) => {
                    let msg = NotificationMsg::from(error);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdOpen(msg) => {
                    let next_state = self.open_process(instance, msg);
                    Some(next_state)
                }
                fsm::Event::Timer(fsm::Timer::Hold) => {
                    let error_code = ErrorCode::HoldTimerExpired;
                    let error_subcode = 0;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                _ => {
                    // FSM error.
                    let error_code = ErrorCode::FiniteStateMachineError;
                    let error_subcode =
                        FsmErrorSubcode::UnexpectedMessageInOpenSent;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
            },
            // OpenConfirm state
            fsm::State::OpenConfirm => match event {
                fsm::Event::Start => None,
                fsm::Event::Stop(msg) => {
                    self.session_close(rib, instance.tx, msg);
                    Some(fsm::State::Idle)
                }
                fsm::Event::ConnFail => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdError(error) => {
                    let msg = NotificationMsg::from(error);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdOpen(_msg) => {
                    let error_code = ErrorCode::FiniteStateMachineError;
                    let error_subcode =
                        FsmErrorSubcode::UnexpectedMessageInOpenConfirm;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdNotif(_) => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdKalive => {
                    self.holdtime_restart();
                    Some(fsm::State::Established)
                }
                fsm::Event::Timer(fsm::Timer::Hold) => {
                    let error_code = ErrorCode::HoldTimerExpired;
                    let error_subcode = 0;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                _ => {
                    // FSM error.
                    let error_code = ErrorCode::FiniteStateMachineError;
                    let error_subcode =
                        FsmErrorSubcode::UnexpectedMessageInOpenConfirm;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
            },
            // Established state
            fsm::State::Established => match event {
                fsm::Event::Start => None,
                fsm::Event::Stop(msg) => {
                    self.session_close(rib, instance.tx, msg);
                    Some(fsm::State::Idle)
                }
                fsm::Event::ConnFail => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdError(error) => {
                    let msg = NotificationMsg::from(error);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdNotif(_) => {
                    self.session_close(rib, instance.tx, None);
                    Some(fsm::State::Idle)
                }
                fsm::Event::RcvdKalive | fsm::Event::RcvdUpdate => {
                    self.holdtime_restart();
                    None
                }
                fsm::Event::RcvdRouteRefresh => None,
                fsm::Event::Timer(fsm::Timer::Hold) => {
                    let error_code = ErrorCode::HoldTimerExpired;
                    let error_subcode = 0;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
                _ => {
                    // FSM error.
                    let error_code = ErrorCode::FiniteStateMachineError;
                    let error_subcode =
                        FsmErrorSubcode::UnexpectedMessageInEstablished;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    self.session_close(rib, instance.tx, Some(msg));
                    Some(fsm::State::Idle)
                }
            },
        };

        // Change to next FSM state when applicable.
        if let Some(next_state) = next_state
            && self.state != next_state
        {
            // Schedule auto-start unless the peer has been manually disabled.
            if next_state == fsm::State::Idle
                && self.config.enabled
                && !self.prefix_limit_idle
            {
                self.autostart_start(&instance.tx.protocol_input.nbr_timer);
            } else {
                self.autostart_stop();
            }

            self.fsm_state_change(instance, next_state);
        }
    }

    // Updates the neighbor's FSM state.
    fn fsm_state_change(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        next_state: fsm::State,
    ) {
        if self.config.log_neighbor_state_changes
            || self.config.trace_opts.events_resolved
        {
            Debug::NbrFsmTransition(
                &self.remote_addr,
                &self.state,
                &next_state,
            )
            .log();
        }

        // Send YANG-modeled notification.
        if next_state == fsm::State::Established {
            notification::established(instance, self);
        } else if self.state == fsm::State::Established {
            notification::backward_transition(instance, self);
        }

        // Keep track of the time that the BGP session last transitioned in or
        // out of the Established state.
        if self.state == fsm::State::Established
            || next_state == fsm::State::Established
        {
            self.last_established = Some(Utc::now());
        }

        if next_state == fsm::State::Established {
            // Update statistics.
            self.statistics.established_transitions += 1;

            // Initialize session.
            self.session_init(instance);
        }

        self.state = next_state;
    }

    // Sets up the connection for the BGP neighbor, spawning necessary tasks for
    // TCP communication.
    fn connection_setup(
        &mut self,
        stream: TransportStream,
        conn_info: TcpConnInfo,
        origin: ConnOrigin,
        instance: &mut InstanceUpView<'_>,
    ) {
        // A connection the neighbor opened replaces the one being opened to
        // it, which would only collide with it.
        if origin == ConnOrigin::Remote {
            self.tasks.connect = None;
        }

        let (msg_txp, tcp_rx_task) =
            self.connection_tasks(stream, &conn_info, instance);

        // Store TCP connection information.
        self.conn_info = Some(conn_info);
        self.conn_origin = Some(origin);
        self.msg_txp = Some(msg_txp);
        self.tasks.tcp_rx = Some(tcp_rx_task);
    }

    // Spawns the tasks that send and receive BGP messages over a Transport
    // stream, returning the channel messages are sent through and the
    // task receiving them.
    fn connection_tasks(
        &self,
        stream: TransportStream,
        conn_info: &TcpConnInfo,
        instance: &mut InstanceUpView<'_>,
    ) -> (UnboundedSender<NbrTxMsg>, Task<()>) {
        // Split TCP stream into two halves.
        let (read_half, write_half) = stream.into_split();

        // Spawn neighbor TCP Tx task.
        let (msg_txp, msg_txc) = mpsc::unbounded_channel();
        let cxt = EncodeCxt {
            capabilities: Default::default(),
        };
        let mut tx_task = tasks::nbr_tx(
            self,
            cxt,
            write_half,
            msg_txc,
            #[cfg(feature = "testing")]
            &instance.tx.protocol_output,
        );

        // Spawn neighbor TCP Rx task.
        let cxt = DecodeCxt {
            peer_type: self.peer_type,
            peer_as: self.config.peer_as,
            reject_as_sets: instance.config.reject_as_sets,
            capabilities: Default::default(),
        };
        let tcp_rx_task = tasks::nbr_rx(
            self,
            conn_info,
            cxt,
            read_half,
            &instance.tx.protocol_input.nbr_msg_rx,
        );

        // No need to keep track of the Tx task since it gracefully exits as
        // soon as the tx end of its mpsc channel is dropped. This ensures that
        // messages sent during neighbor shutdown will be delivered.
        tx_task.detach();

        (msg_txp, tcp_rx_task)
    }

    // Takes a new Transport stream to the neighbor, whichever end opened it.
    //
    // A connection the other end opens while the neighbor's own is still
    // being set up collides with it, and both are kept until the collision
    // is resolved. Any other connection is refused while the neighbor has
    // one: RFC 4271 has a connection that collides with an established
    // session closed, and no end opens more than one at a time.
    pub(crate) fn connection_new(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        stream: TransportStream,
        conn_info: TcpConnInfo,
        origin: ConnOrigin,
    ) {
        if self.conn_info.is_none() {
            let event = fsm::Event::Connected(stream, conn_info, origin);
            self.fsm_event(instance, event);
        } else if matches!(
            self.state,
            fsm::State::OpenSent | fsm::State::OpenConfirm
        ) && self.colliding.is_none()
            && self.conn_origin != Some(origin)
        {
            self.collision_start(instance, stream, conn_info, origin);
        }
    }

    // Keeps a connection colliding with the neighbor's, opening the session
    // over it too, as over any connection being set up.
    fn collision_start(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        stream: TransportStream,
        conn_info: TcpConnInfo,
        origin: ConnOrigin,
    ) {
        Debug::NbrConnCollision(&self.remote_addr).log();

        let (msg_txp, tcp_rx) =
            self.connection_tasks(stream, &conn_info, instance);
        self.colliding = Some(CollidingConn {
            conn_info,
            origin,
            msg_txp,
            tcp_rx,
        });
        let msg = self.open_build(instance.config, instance.state.router_id);
        self.colliding_send(msg);

        // In the OpenConfirm state, the neighbor's BGP Identifier is known
        // already, which is all it takes to resolve the collision.
        if let Some(identifier) = self.identifier {
            self.collision_resolve(instance, identifier);
        }
    }

    // Resolves the collision between the neighbor's connection and the one
    // colliding with it, now that the neighbor's BGP Identifier is known.
    //
    // The connection kept is the one opened by the end with the higher BGP
    // Identifier, or with the higher AS number when both have the same one
    // (RFC 6286), so that both ends keep the same one. The other is closed.
    //
    // Returns whether the connection kept is the one that was colliding,
    // which then replaces the neighbor's.
    pub(crate) fn collision_resolve(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        identifier: Ipv4Addr,
    ) -> bool {
        let Some(colliding) = &self.colliding else {
            return false;
        };

        let local = (u32::from(instance.state.router_id), instance.config.asn);
        let remote = (u32::from(identifier), self.config.peer_as);
        let kept = if local > remote {
            ConnOrigin::Local
        } else {
            ConnOrigin::Remote
        };
        Debug::NbrConnCollisionResolved(&self.remote_addr, kept).log();

        let msg = NotificationMsg::new(
            ErrorCode::Cease,
            CeaseSubcode::ConnectionCollisionResolution,
        );
        if colliding.origin != kept {
            self.colliding_close(Some(msg));
            return false;
        }
        self.message_send(Message::Notification(msg));
        self.colliding_promote(instance);
        true
    }

    // Makes the connection colliding with the neighbor's its own, leaving
    // the one it had to close, and starts the session over from the OPEN
    // already sent over it.
    pub(crate) fn colliding_promote(
        &mut self,
        instance: &mut InstanceUpView<'_>,
    ) {
        let Some(colliding) = self.colliding.take() else {
            return;
        };
        self.conn_info = Some(colliding.conn_info);
        self.conn_origin = Some(colliding.origin);
        self.msg_txp = Some(colliding.msg_txp);
        self.tasks.tcp_rx = Some(colliding.tcp_rx);

        // Forget what was learned over the connection left.
        self.identifier = None;
        self.holdtime_nego = None;
        self.capabilities_rcvd.clear();
        self.tasks.keepalive = None;
        self.holdtime_start(
            LARGE_HOLDTIME,
            &instance.tx.protocol_input.nbr_timer,
        );
        if self.state != fsm::State::OpenSent {
            self.fsm_state_change(instance, fsm::State::OpenSent);
        }
    }

    // Closes the connection colliding with the neighbor's, sending it the
    // given notification first.
    pub(crate) fn colliding_close(&mut self, msg: Option<NotificationMsg>) {
        if let Some(msg) = msg {
            self.colliding_send(Message::Notification(msg));
        }
        self.colliding = None;
    }

    // Initializes the BGP session.
    fn session_init(&mut self, instance: &mut InstanceUpView<'_>) {
        self.ifindex = self
            .conn_info
            .as_ref()
            .and_then(|conn| instance.system.peer_ifindex(conn));

        // Compute the negotiated capabilities.
        self.capabilities_nego = self
            .capabilities_adv
            .iter()
            .map(|cap| cap.as_negotiated())
            .collect::<BTreeSet<_>>()
            .intersection(
                &self
                    .capabilities_rcvd
                    .iter()
                    .map(|cap| cap.as_negotiated())
                    .collect::<BTreeSet<_>>(),
            )
            .cloned()
            .collect();

        // Update the Tx task with the negotiated capabilities.
        let msg = NbrTxMsg::UpdateCapabilities(self.capabilities_nego.clone());
        let _ = self.msg_txp.as_ref().unwrap().send(msg);

        // Send initial routing updates.
        self.initial_routing_update::<Ipv4Unicast>(instance);
        self.initial_routing_update::<Ipv6Unicast>(instance);
    }

    // Closes the BGP session, performing necessary cleanup and releasing resources.
    fn session_close(
        &mut self,
        rib: &mut Rib,
        instance_tx: &InstanceChannelsTx<Instance>,
        send_notif: Option<NotificationMsg>,
    ) {
        // Send a notification message.
        if self.state >= fsm::State::OpenSent
            && let Some(msg) = send_notif
        {
            self.message_send(Message::Notification(msg));
        }

        // Set the ConnectRetryTimer to zero.
        self.connect_retry_stop();

        // Release all resources.
        self.conn_info = None;
        self.ifindex = None;
        self.conn_origin = None;
        self.colliding = None;
        self.identifier = None;
        self.holdtime_nego = None;
        self.capabilities_adv.clear();
        self.capabilities_rcvd.clear();
        self.capabilities_nego.clear();
        self.clear_routes::<Ipv4Unicast>(rib, &instance_tx.ibus);
        self.clear_routes::<Ipv6Unicast>(rib, &instance_tx.ibus);
        if !self.prefix_limit_idle {
            self.prefix_limits.clear();
        }
        self.tasks = Default::default();
        self.msg_txp = None;

        // Trigger the BGP Decision Process.
        instance_tx.protocol_input.trigger_decision_process();
    }

    // Enqueues a single BGP message for transmission.
    pub(crate) fn message_send(&mut self, msg: Message) {
        self.message_sent(&msg);

        // Ignore any possible error as the connection might have gone down
        // already.
        let nbr_addr = self.remote_addr;
        let msg = NbrTxMsg::SendMessage { nbr_addr, msg };
        let _ = self.msg_txp.as_ref().unwrap().send(msg);
    }

    // Enqueues a single BGP message for transmission over the connection
    // colliding with the neighbor's.
    fn colliding_send(&mut self, msg: Message) {
        let Some(colliding) = &self.colliding else {
            return;
        };
        let msg_txp = colliding.msg_txp.clone();
        self.message_sent(&msg);

        // Ignore any possible error as the connection might have gone down
        // already.
        let nbr_addr = self.remote_addr;
        let msg = NbrTxMsg::SendMessage { nbr_addr, msg };
        let _ = msg_txp.send(msg);
    }

    // Logs and accounts for a BGP message enqueued for transmission.
    fn message_sent(&mut self, msg: &Message) {
        if self.config.trace_opts.packets_resolved.load().tx(msg) {
            Debug::NbrMsgTx(&self.remote_addr, msg).log();
        }

        // Update statistics.
        self.statistics.msgs_sent.update(msg);

        // Keep track of the last sent notification.
        if let Message::Notification(msg) = &msg {
            self.notification_sent = Some((Utc::now(), msg.clone()));
        }
    }

    // Enqueues a list of BGP messages for transmission.
    //
    // This method is more efficient for handling a large number of messages,
    // as they are sent all at once.
    pub(crate) fn message_list_send(&mut self, msg_list: Vec<Message>) {
        for msg in &msg_list {
            self.message_sent(msg);
        }

        // Ignore any possible error as the connection might have gone down
        // already.
        let nbr_addr = self.remote_addr;
        let msg = NbrTxMsg::SendMessageList { nbr_addr, msg_list };
        let _ = self.msg_txp.as_ref().unwrap().send(msg);
    }

    // Sends a BGP OPEN message based on the local configuration.
    fn open_send(&mut self, instance_cfg: &InstanceCfg, identifier: Ipv4Addr) {
        let msg = self.open_build(instance_cfg, identifier);
        self.message_send(msg);
    }

    // Builds a BGP OPEN message based on the local configuration.
    fn open_build(
        &mut self,
        instance_cfg: &InstanceCfg,
        identifier: Ipv4Addr,
    ) -> Message {
        // Base capabilities.
        let mut capabilities: BTreeSet<_> = [
            Capability::RouteRefresh,
            Capability::FourOctetAsNumber {
                asn: instance_cfg.asn,
            },
        ]
        .into();

        // Multiprotocol capabilities.
        capabilities.extend(self.mp_capabilities(instance_cfg));

        // Keep track of the advertised capabilities.
        self.capabilities_adv.clone_from(&capabilities);

        // Fill-in message.
        Message::Open(OpenMsg {
            version: OpenMsg::VERSION,
            my_as: instance_cfg.asn.try_into().unwrap_or(AS_TRANS),
            holdtime: self.config.timers.holdtime,
            identifier,
            capabilities,
        })
    }

    // Returns the multiprotocol capabilities of the address families enabled
    // for this neighbor.
    pub(crate) fn mp_capabilities(
        &self,
        instance_cfg: &InstanceCfg,
    ) -> BTreeSet<Capability> {
        [
            self.mp_capability::<Ipv4Unicast>(instance_cfg),
            self.mp_capability::<Ipv6Unicast>(instance_cfg),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    // Returns the multiprotocol capability of the given address family, if
    // it's enabled for this neighbor.
    fn mp_capability<A>(&self, instance_cfg: &InstanceCfg) -> Option<Capability>
    where
        A: AddressFamily,
    {
        self.config
            .afi_safi_enabled(instance_cfg, A::AFI_SAFI)
            .then_some(Capability::MultiProtocol {
                afi: A::AFI,
                safi: A::SAFI,
            })
    }

    // Processes the received OPEN message while in the OpenSent state.
    fn open_process(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        msg: OpenMsg,
    ) -> fsm::State {
        use crate::packet::iana::OpenMessageErrorSubcode as ErrorSubcode;

        // Validate the received message.
        if let Err(error) = self.open_validate(instance, &msg) {
            error.log();

            // Close the session.
            let msg = match error {
                Error::NbrBadAs(..) => {
                    let error_code = ErrorCode::OpenMessageError;
                    let error_subcode = ErrorSubcode::BadPeerAs;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    Some(msg)
                }
                Error::NbrBadIdentifier(..) => {
                    let error_code = ErrorCode::OpenMessageError;
                    let error_subcode = ErrorSubcode::BadBgpIdentifier;
                    let msg = NotificationMsg::new(error_code, error_subcode);
                    Some(msg)
                }
                _ => None,
            };
            self.session_close(&mut instance.state.rib, instance.tx, msg);

            // Transition to the Idle state.
            return fsm::State::Idle;
        }

        // Calculate negotiated hold-time.
        let holdtime_nego =
            std::cmp::min(msg.holdtime, self.config.timers.holdtime);

        // Set the ConnectRetryTimer to zero.
        self.connect_retry_stop();

        // Send Keepalive message.
        self.message_send(Message::Keepalive(KeepaliveMsg {}));

        // Start Keepalive interval and session hold timer.
        if holdtime_nego != 0 {
            self.keepalive_interval_start(holdtime_nego);
            self.holdtime_start(
                holdtime_nego,
                &instance.tx.protocol_input.nbr_timer,
            );
        } else {
            self.holdtime_stop();
        }

        // Keep track of the received data.
        self.identifier = Some(msg.identifier);
        self.holdtime_nego = (holdtime_nego != 0).then_some(holdtime_nego);
        self.capabilities_rcvd = msg.capabilities;

        // Transition to the OpenConfirm state.
        fsm::State::OpenConfirm
    }

    // Performs semantic validation of the received BGP OPEN message.
    // Syntactic errors are detected during the decoding phase.
    fn open_validate(
        &self,
        instance: &InstanceUpView<'_>,
        msg: &OpenMsg,
    ) -> Result<(), Error> {
        // Validate ASN.
        if self.config.peer_as != msg.real_as() {
            return Err(Error::NbrBadAs(
                self.remote_addr,
                msg.real_as(),
                self.config.peer_as,
            ));
        }

        // Validate BGP identifier for internal peers.
        if self.peer_type == PeerType::Internal
            && msg.identifier == instance.state.router_id
        {
            return Err(Error::NbrBadIdentifier(
                self.remote_addr,
                msg.identifier,
            ));
        }

        Ok(())
    }

    // Returns whether the neighbor is an external peer expected to be on a
    // subnet the local router is directly connected to: neither eBGP
    // multi-hop nor a TTL security check of more than one hop lets it be any
    // further away.
    pub(crate) fn is_directly_connected_external(&self) -> bool {
        self.peer_type == PeerType::External
            && !self.config.transport.ebgp_multihop_enabled
            && self
                .config
                .transport
                .ttl_security
                .is_none_or(|hops| hops == 1)
    }

    // Returns the CLUSTER_ID the local router uses with the neighbor: the one
    // configured for it, or else the local BGP Identifier, which identifies a
    // cluster with a single route reflector (RFC 4456 - Section 7).
    pub(crate) fn cluster_id(&self, router_id: Ipv4Addr) -> Ipv4Addr {
        self.config.route_reflector.cluster_id.unwrap_or(router_id)
    }

    // Returns the CLUSTER_ID of the cluster the neighbor is in, if it's a
    // route reflection client.
    pub(crate) fn client_cluster_id(
        &self,
        router_id: Ipv4Addr,
    ) -> Option<Ipv4Addr> {
        if self.peer_type != PeerType::Internal
            || !self.config.route_reflector.client
        {
            return None;
        }

        Some(self.cluster_id(router_id))
    }

    // Returns the neighbor's Tx-TTL value based on the peer type and
    // configuration.
    pub(crate) fn tx_ttl(&self) -> u8 {
        match self.peer_type {
            PeerType::Internal => TTL_MAX,
            PeerType::External => {
                if self.config.transport.ttl_security.is_some() {
                    TTL_MAX
                } else if self.config.transport.ebgp_multihop_enabled
                    && let Some(ttl) = self.config.transport.ebgp_multihop_ttl
                {
                    ttl
                } else {
                    1
                }
            }
        }
    }

    // Starts the auto-start timer.
    fn autostart_start(&mut self, nbr_timerp: &Sender<NbrTimerMsg>) {
        let idle_hold_time = 1;
        let task = tasks::nbr_timer(
            self,
            fsm::Timer::AutoStart,
            idle_hold_time,
            nbr_timerp,
        );
        self.tasks.autostart = Some(task);
    }

    // Stops the auto-start timer.
    fn autostart_stop(&mut self) {
        self.tasks.autostart = None;
    }

    // Starts a TCP connection task to the neighbor's remote address.
    fn connect(&mut self, tcp_connectp: &Sender<TcpConnectMsg>) {
        let task = tasks::tcp_connect(self, tcp_connectp);
        self.tasks.connect = Some(task);
    }

    pub(crate) fn tls_connect(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        tcp_stream: TcpStream,
        conn_info: &TcpConnInfo,
        tls_connectp: &Sender<TlsConnectMsg>,
    ) {
        if let Err(e) = self.tls() {
            e.log();
            let event = fsm::Event::ConnFail;
            self.fsm_event(instance, event);
        } else if let Some(tls) = &self.tls {
            let task = tasks::tls_connect(
                self,
                tls.clone(),
                tls_connectp,
                tcp_stream,
                conn_info,
            );
            self.tasks.connect = Some(task);
        }
    }

    pub(crate) fn tls_accept(
        &mut self,
        stream: TcpStream,
        conn_info: &TcpConnInfo,
        tls_acceptp: &Sender<TlsAcceptMsg>,
    ) {
        if let Err(e) = self.tls() {
            e.log();
        } else if let Some(tls) = &self.tls {
            let task = tasks::tls_accept(
                self,
                tls.clone(),
                tls_acceptp,
                stream,
                conn_info,
            );
            self.tasks.accept = Some(task);
        }
    }

    // Starts the Keepalive Tx interval.
    fn keepalive_interval_start(&mut self, holdtime_nego: u16) {
        let interval =
            self.config.timers.keepalive.unwrap_or(holdtime_nego / 3);
        let task = tasks::nbr_kalive_interval(self, interval);
        self.tasks.keepalive = Some(task);
    }

    // Starts the session hold timer.
    fn holdtime_start(
        &mut self,
        seconds: u16,
        nbr_timerp: &Sender<NbrTimerMsg>,
    ) {
        let task = tasks::nbr_timer(
            self,
            fsm::Timer::Hold,
            seconds.into(),
            nbr_timerp,
        );
        self.tasks.holdtime = Some(task);
    }

    // Restarts the session hold timer if the negotiated HoldTime value is
    // non-zero.
    fn holdtime_restart(&mut self) {
        if let Some(holdtime) = self.tasks.holdtime.as_mut() {
            holdtime.reset(None);
        }
    }

    // Stops the session hold timer.
    fn holdtime_stop(&mut self) {
        self.tasks.holdtime = None;
    }

    // Starts the connect retry timer.
    fn connect_retry_start(&mut self, nbr_timerp: &Sender<NbrTimerMsg>) {
        let task = tasks::nbr_timer(
            self,
            fsm::Timer::ConnectRetry,
            self.config.timers.connect_retry_interval.into(),
            nbr_timerp,
        );
        self.tasks.connect_retry = Some(task);
    }

    // Stops the connect retry timer.
    fn connect_retry_stop(&mut self) {
        self.tasks.connect_retry = None;
    }

    // Sends an initial routing update for the specified address-family after
    // the session is established.
    fn initial_routing_update<A>(&mut self, instance: &mut InstanceUpView<'_>)
    where
        A: AddressFamily,
    {
        // Check if the address-family is enabled for this session.
        if !self.is_af_enabled(A::AFI, A::SAFI) {
            return;
        }

        // Get list of best routes for this address-family.
        let table = A::table(&mut instance.state.rib.tables);
        let routes = table
            .prefixes
            .iter()
            .filter_map(|(prefix, dest)| {
                dest.local.as_ref().map(|route| {
                    let route = BestRoute {
                        origin: route.origin,
                        route_type: route.route_type,
                        client_cluster_id: route.client_cluster_id,
                        attrs: route.attrs.clone(),
                        last_modified: route.last_modified,
                        igp_cost: None,
                    };
                    (prefix, route)
                })
            })
            .filter(|(_, route)| self.distribute_filter(route))
            .collect::<Vec<_>>();

        // Advertise the best routes.
        events::advertise_routes::<A>(
            self,
            table,
            routes
                .iter()
                .map(|(prefix, route)| (*prefix, route))
                .collect(),
            &mut instance.state.rib.attr_sets,
            instance.state.router_id,
            instance.shared,
            &instance.state.policy_apply_tasks,
        );
    }

    // Re-send the current Adj-RIB-Out.
    pub(crate) fn resend_adj_rib_out<A>(
        &mut self,
        instance: &mut InstanceUpView<'_>,
    ) where
        A: AddressFamily,
    {
        let table = A::table(&mut instance.state.rib.tables);

        // Group prefixes whose routes share the same interned attribute set,
        // updating the route's attributes once per distinct set.
        let mut groups: HashMap<_, (Attrs, Vec<_>)> = HashMap::new();
        for (prefix, dest) in &table.prefixes {
            let Some(route) = dest
                .adj_rib
                .get(&self.index)
                .and_then(|adj_rib| adj_rib.out_post())
            else {
                continue;
            };

            // Update route's attributes before transmission.
            let (_, prefixes) =
                groups.entry(route.attrs.key()).or_insert_with(|| {
                    let mut attrs = route.attrs.get();
                    rib::attrs_tx_update::<A>(
                        &mut attrs,
                        self,
                        instance.config.asn,
                    );
                    (attrs, vec![])
                });
            prefixes.push(prefix);
        }

        // Update neighbor's Tx queue.
        let update_queue = A::update_queue(&mut self.update_queues);
        for (attrs, prefixes) in groups.into_values() {
            update_queue
                .reach
                .entry(attrs)
                .or_default()
                .extend(prefixes);
        }
    }

    // Clears the Adj-RIB-In and Adj-RIB-Out for the given address family.
    fn clear_routes<A>(&mut self, rib: &mut Rib, ibus_tx: &IbusChannelsTx)
    where
        A: AddressFamily,
    {
        let table = A::table(&mut rib.tables);
        let nht = &mut table.nht;
        for (prefix, dest) in table.prefixes.iter_mut() {
            // Clear the Adj-RIB-In and Adj-RIB-Out.
            if let Some(adj_rib) = dest.adj_rib.remove(&self.index) {
                // Update nexthop tracking.
                if let Some((route, _)) = adj_rib.in_post() {
                    let nexthop = route.tracking_addr();
                    rib::nexthop_untrack(nht, &prefix, nexthop, ibus_tx);
                }

                // Enqueue prefix for the BGP Decision Process.
                table.queued_prefixes.insert(prefix);
            }
        }

        // Drop the per-peer prefix counters.
        table.prefix_counters.remove(&self.index);
    }

    // Clears the neighbor session.
    pub(crate) fn clear_session(
        &mut self,
        instance: &mut InstanceUpView<'_>,
        clear_type: ClearType,
    ) {
        if matches!(clear_type, ClearType::Admin | ClearType::Hard)
            && self.prefix_limit_idle
        {
            self.reset_prefix_limit();
            if self.config.enabled {
                self.fsm_event(instance, fsm::Event::Start);
            }
            return;
        }
        match clear_type {
            ClearType::Admin => {
                // Close the session with the "Administrative Reset" subcode.
                let msg = NotificationMsg::new(
                    ErrorCode::Cease,
                    CeaseSubcode::AdministrativeReset,
                );
                self.fsm_event(instance, fsm::Event::Stop(Some(msg)));
            }
            ClearType::Hard => {
                // Close the session with the "Hard Reset" subcode.
                let msg = NotificationMsg::new(
                    ErrorCode::Cease,
                    CeaseSubcode::HardReset,
                );
                self.fsm_event(instance, fsm::Event::Stop(Some(msg)));
            }
            ClearType::Soft => {
                // Re-send the current Adj-RIB-Out to this neighbor.
                self.resend_adj_rib_out::<Ipv4Unicast>(instance);
                self.resend_adj_rib_out::<Ipv6Unicast>(instance);
                let msg_list = self.update_queues.build_updates();
                if !msg_list.is_empty() {
                    self.message_list_send(msg_list);
                }
            }
            ClearType::SoftInbound => {
                // Request the Adj-RIB-In for this neighbor to be re-sent.
                for (afi, safi) in self
                    .capabilities_nego
                    .iter()
                    .filter_map(|cap| {
                        if let NegotiatedCapability::MultiProtocol {
                            afi,
                            safi,
                        } = cap
                        {
                            Some((afi.to_u16().unwrap(), safi.to_u8().unwrap()))
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
                {
                    let msg = RouteRefreshMsg { afi, safi };
                    self.message_send(Message::RouteRefresh(msg));
                }
            }
        }
    }

    // Determines whether the given route is eligible for distribution.
    pub(crate) fn distribute_filter(&self, route: &BestRoute) -> bool {
        // Suppress advertisements to peers if their AS number is present
        // in the AS path of the route, unless overridden by configuration.
        if !self.config.as_path_options.disable_peer_as_filter
            && route.attrs.base.value.as_path.contains(self.config.peer_as)
        {
            return false;
        }

        // RFC 4271 - Section 9.2:
        // "When a BGP speaker receives an UPDATE message from an internal
        // peer, the receiving BGP speaker SHALL NOT re-distribute the
        // routing information contained in that UPDATE message to other
        // internal peers".
        //
        // RFC 4456 - Section 6 makes an exception of route reflection:
        // "1) A route from a Non-Client IBGP peer:
        //     Reflect to all the Clients.
        //  2) A route from a Client peer:
        //     Reflect to all the Non-Client peers and also to the Client
        //     peers".
        //
        // A route isn't reflected back to the client it was learned from,
        // which would ignore it for carrying its own ORIGINATOR_ID.
        if route.route_type == RouteType::Internal
            && let RouteOrigin::Neighbor { remote_addr, .. } = route.origin
            && self.peer_type == PeerType::Internal
        {
            let reflect = match route.client_cluster_id {
                Some(_) => remote_addr != self.remote_addr,
                None => self.config.route_reflector.client,
            };
            if !reflect {
                return false;
            }
        }

        // Handle well-known communities.
        if let Some(comm) = &route.attrs.comm {
            for comm in comm
                .value
                .iter()
                .filter_map(|comm| WellKnownCommunities::from_u32(comm.0))
            {
                // Do not advertise to any other peer.
                if comm == WellKnownCommunities::NoAdvertise {
                    return false;
                }

                // Do not advertise to external peers.
                if self.peer_type == PeerType::External
                    && (comm == WellKnownCommunities::NoExport
                        || comm == WellKnownCommunities::NoExportSubconfed)
                {
                    return false;
                }
            }
        }

        true
    }

    // Check if the given address-family is enabled for this session.
    pub(crate) fn is_af_enabled(&self, afi: Afi, safi: Safi) -> bool {
        // Check if the corresponding multi-protocol capability has been
        // negotiated.
        let cap = NegotiatedCapability::MultiProtocol { afi, safi };
        if self.capabilities_nego.contains(&cap) {
            return true;
        }

        // If the peer doesn't support BGP capabilities, the IPv4 unicast
        // address-family is enabled as long as it's enabled locally.
        if self.capabilities_nego.is_empty()
            && afi == Afi::Ipv4
            && safi == Safi::Unicast
        {
            return self.capabilities_adv.contains(
                &Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
            );
        }

        false
    }
}

// ===== impl MessageStatistics =====

impl MessageStatistics {
    pub(crate) fn update(&mut self, msg: &Message) {
        self.total.fetch_add(1, atomic::Ordering::Relaxed);
        match msg {
            Message::Update(_) => {
                self.updates += 1;
            }
            Message::Notification(_) => {
                self.notifications += 1;
            }
            Message::RouteRefresh(_) => {
                self.route_refreshes += 1;
            }
            _ => {}
        }
    }
}

// ===== impl NeighborUpdateQueues =====

impl NeighborUpdateQueues {
    pub(crate) fn build_updates(&mut self) -> Vec<Message> {
        [
            self.ipv4_unicast.build_updates(),
            self.ipv6_unicast.build_updates(),
        ]
        .concat()
    }
}

// ===== impl NeighborUpdateQueue =====

impl<A> NeighborUpdateQueue<A>
where
    A: AddressFamily,
{
    fn build_updates(&mut self) -> Vec<Message> {
        A::build_updates(self)
    }
}

impl<A> Default for NeighborUpdateQueue<A>
where
    A: AddressFamily,
{
    fn default() -> NeighborUpdateQueue<A> {
        NeighborUpdateQueue {
            reach: Default::default(),
            unreach: Default::default(),
        }
    }
}
