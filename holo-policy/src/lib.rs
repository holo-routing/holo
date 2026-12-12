//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

pub mod northbound;
mod rtr;

use std::collections::BTreeMap;

use derive_new::new;
use futures::stream::{SelectAll, StreamExt};
use holo_northbound::{
    NbDaemonReceiver, NbDaemonSender, NbProviderSender, process_northbound_msg,
};
use holo_utils::ibus::{
    IbusChannelsTx, IbusClient, IbusClientId, IbusConnEvent, IbusConnReceiver,
    IbusConnStream, IbusMsg, connection_stream,
};
use holo_utils::policy::{MatchSets, Policy};
use holo_utils::task::Task;
use tokio::sync::mpsc;
use tokio::sync::mpsc::Sender;
use tracing::debug_span;

#[derive(Debug, new)]
pub struct Master {
    events: Sender<EventMsg>,
    #[new(default)]
    caches: rtr::Caches,
    // Northbound Tx channel.
    pub nb_tx: NbProviderSender,
    // Internal bus Tx channels.
    pub ibus_tx: IbusChannelsTx,
    // Sets of attributes used in policy match statements.
    #[new(default)]
    pub match_sets: MatchSets,
    // List of configured policies.
    #[new(default)]
    pub policies: BTreeMap<String, Policy>,
}

#[derive(Debug)]
pub enum EventMsg {
    Rtr(std::net::SocketAddr, u64, rtr::Update),
    Northbound(Option<holo_northbound::api::daemon::Request>),
    Ibus { client: IbusClient, msg: IbusMsg },
    IbusDisconnect { id: IbusClientId },
}

// ===== impl Master =====

impl Master {
    fn run(
        &mut self,
        nb_rx: NbDaemonReceiver,
        ibus_conn_rx: IbusConnReceiver,
        mut agg_rx: mpsc::Receiver<EventMsg>,
    ) {
        // Spawn event aggregator task.
        let _event_aggregator =
            event_aggregator(nb_rx, ibus_conn_rx, self.events.clone());

        let mut pending_changes = vec![];
        loop {
            // Receive event message, exiting when the aggregator task
            // goes away.
            let Some(msg) = agg_rx.blocking_recv() else {
                return;
            };

            let was_available = self.caches.active.is_some();
            // Process event message.
            match msg {
                EventMsg::Northbound(Some(msg)) => {
                    process_northbound_msg(self, &mut pending_changes, msg);
                }
                EventMsg::Northbound(None) => {
                    // Exit when northbound channel closes.
                    return;
                }
                EventMsg::Rtr(addr, generation, update) => {
                    self.caches.update(
                        addr,
                        generation,
                        update,
                        &self.events,
                        &self.ibus_tx,
                    );
                }
                EventMsg::Ibus { .. } => {}
                EventMsg::IbusDisconnect { .. } => {}
            }
            let available = self.caches.active.is_some();
            if available != was_available && !self.caches.config.is_empty() {
                use northbound::yang_gen::cache_availability_change::{
                    self, CacheAvailabilityChange,
                };
                holo_northbound::notification::send(
                    &self.nb_tx,
                    cache_availability_change::PATH,
                    CacheAvailabilityChange {
                        available: Some(available),
                    },
                );
            }
        }
    }
}

// ===== helper functions =====

fn event_aggregator(
    mut nb_rx: NbDaemonReceiver,
    mut ibus_conn_rx: IbusConnReceiver,
    agg_tx: Sender<EventMsg>,
) -> Task<()> {
    Task::spawn(async move {
        let mut connections: SelectAll<IbusConnStream> = SelectAll::new();

        loop {
            let msg = tokio::select! {
                msg = nb_rx.recv() => {
                    EventMsg::Northbound(msg)
                }
                Some(conn) = ibus_conn_rx.recv() => {
                    connections.push(connection_stream(conn));
                    continue;
                }
                Some((id, event)) = connections.next(),
                    if !connections.is_empty() =>
                {
                    match event {
                        IbusConnEvent::Msg { tx, msg } => EventMsg::Ibus {
                            client: IbusClient { id, tx },
                            msg,
                        },
                        IbusConnEvent::Disconnect => {
                            EventMsg::IbusDisconnect { id }
                        }
                    }
                }
            };
            let _ = agg_tx.send(msg).await;
        }
    })
}

// ===== global functions =====

pub fn start(
    nb_provider_tx: NbProviderSender,
    ibus_tx: &IbusChannelsTx,
    ibus_conn_rx: IbusConnReceiver,
) -> NbDaemonSender {
    let (nb_daemon_tx, nb_daemon_rx) = mpsc::channel(4);
    let (ibus_notif_tx, _) = mpsc::unbounded_channel();
    let ibus_tx = IbusChannelsTx::with_client(ibus_tx, ibus_notif_tx);

    tokio::task::spawn_blocking(|| {
        let (events, rx) = mpsc::channel(16);
        let mut master = Master::new(events, nb_provider_tx, ibus_tx);

        // Run task main loop.
        let span = debug_span!("policy");
        let _span_guard = span.enter();
        master.run(nb_daemon_rx, ibus_conn_rx, rx);
    });

    nb_daemon_tx
}
