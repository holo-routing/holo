// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use holo_utils::ibus::IbusChannelsTx;
use holo_utils::rpki::VrpTable;
use holo_utils::task::Task;
use ipnetwork::IpNetwork;
use rpki::rtr::client::{Client, PayloadError, PayloadTarget};
use rpki::rtr::payload::{Action, Payload, Timing};
use rpki::rtr::state::State;
use tls::TlsClient;
use tokio::net::TcpStream;
use tokio::sync::mpsc::Sender;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tokio_rustls::client::TlsStream;
use tokio_util::either::Either;

use crate::EventMsg;

pub(crate) mod tls;

#[derive(Debug)]
pub(crate) struct CacheConfig {
    pub preference: u16,
    pub initial_retry: Duration,
    pub tls: Option<Arc<TlsClient>>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            preference: 100,
            initial_retry: Duration::from_secs(u64::from(
                Timing::default().retry,
            )),
            tls: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct Caches {
    pub(crate) config: BTreeMap<SocketAddr, CacheConfig>,
    sessions: BTreeMap<SocketAddr, Session>,
    generation: u64,
    pub active: Option<(SocketAddr, Snapshot)>,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub table: Arc<VrpTable>,
    // A serial update describes changes relative to this exact previous table.
    // Keep a weak reference so slow consumers cannot pin a chain of snapshots.
    delta: Option<(std::sync::Weak<VrpTable>, Arc<Vec<IpNetwork>>)>,
    pub serial: u32,
    pub last_sync: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    deadline: Instant,
}

#[derive(Debug)]
struct Session {
    tls: Option<Arc<TlsClient>>,
    generation: u64,
    initial_retry: watch::Sender<Duration>,
    _task: Task<()>,
    timer: Option<Task<()>>,
    snapshot: Option<Snapshot>,
    connected: bool,
}

#[derive(Debug)]
pub enum Update {
    Synchronized(Snapshot),
    Disconnected,
    Expire(Instant),
}

impl Caches {
    pub fn configure(
        &mut self,
        events: &Sender<EventMsg>,
        ibus: &IbusChannelsTx,
    ) {
        self.sessions
            .retain(|addr, _| self.config.contains_key(addr));
        for (&addr, config) in &self.config {
            let mut retained = None;
            if let Some(session) = self.sessions.get(&addr) {
                // Updating the bootstrap timer must not reset a live cache.
                session.initial_retry.send_if_modified(|retry| {
                    let changed = *retry != config.initial_retry;
                    *retry = config.initial_retry;
                    changed
                });
                match (&session.tls, &config.tls) {
                    (None, None) => continue,
                    (Some(old), Some(new)) if Arc::ptr_eq(old, new) => continue,
                    (Some(old), Some(new))
                        if old.files.server_name == new.files.server_name
                            && old.files.ca_file == new.files.ca_file =>
                    {
                        // Same authenticated cache, including explicit PEM reload.
                        retained = session.snapshot.clone();
                    }
                    // A change of transport, trust anchors or cache identity
                    // requires a fresh snapshot under the new configuration.
                    _ => {}
                }
            }
            self.generation += 1;
            self.sessions.insert(
                addr,
                Session::start(addr, self.generation, config, retained, events),
            );
        }
        self.select(ibus);
    }

    pub(crate) fn reload_tls(
        &mut self,
        addr: SocketAddr,
        events: &Sender<EventMsg>,
        ibus: &IbusChannelsTx,
    ) -> io::Result<()> {
        let cfg = self.config.get_mut(&addr).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "unknown RTR cache")
        })?;
        let old = cfg.tls.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "RTR cache uses plain TCP",
            )
        })?;
        // Load and validate the entire replacement before touching the session.
        cfg.tls = Some(old.files.load()?);
        self.configure(events, ibus);
        Ok(())
    }

    pub fn update(
        &mut self,
        addr: SocketAddr,
        generation: u64,
        update: Update,
        events: &Sender<EventMsg>,
        ibus: &IbusChannelsTx,
    ) {
        let Some(session) = self.sessions.get_mut(&addr) else {
            return;
        };
        if session.generation != generation {
            return;
        }
        match update {
            Update::Synchronized(snapshot) => {
                session.timer =
                    Some(snapshot.expiry_timer(addr, generation, events));
                session.connected = true;
                session.snapshot = Some(snapshot);
            }
            Update::Disconnected => session.connected = false,
            Update::Expire(deadline) => {
                if session
                    .snapshot
                    .as_ref()
                    .is_some_and(|s| s.deadline == deadline)
                {
                    session.snapshot = None;
                }
            }
        }
        self.select(ibus);
    }

    fn select(&mut self, ibus: &IbusChannelsTx) {
        let now = Instant::now();
        let best = self
            .sessions
            .iter()
            .filter_map(|(addr, session)| {
                let snapshot =
                    session.snapshot.as_ref().filter(|s| s.deadline > now)?;
                Some((
                    (!session.connected, self.config[addr].preference, *addr),
                    snapshot,
                ))
            })
            .min_by_key(|(key, _)| *key)
            .map(|((_, _, addr), snapshot)| (addr, snapshot.clone()));
        let prev = std::mem::replace(&mut self.active, best);
        let table = self.active.as_ref().map(|(_, s)| s.table.clone());
        match (&prev, &self.active) {
            (None, None) => return,
            (Some((_, a)), Some((_, b))) if Arc::ptr_eq(&a.table, &b.table) => {
                return;
            }
            (Some(_), None) if !self.config.is_empty() => {
                tracing::warn!(
                    "RPKI cache data unavailable; continuing ordinary BGP policy"
                );
            }
            (None, Some((addr, _))) => {
                tracing::info!(%addr, "RPKI cache data available")
            }
            _ => {}
        }
        let changed = prev.as_ref().zip(self.active.as_ref()).map(
            |((_, prev), (_, active))| {
                if let Some((base, changed)) = &active.delta
                    && base.ptr_eq(&Arc::downgrade(&prev.table))
                {
                    return changed.clone();
                }
                // Reset or failover between independent caches.
                let next = &active.table;
                let removed_or_changed =
                    prev.table.prefixes.iter().filter_map(|(p, entries)| {
                        (next.prefixes.get(&p) != Some(entries)).then_some(p)
                    });
                let added = next
                    .prefixes
                    .keys()
                    .filter(|p| !prev.table.prefixes.contains_key(p));
                Arc::new(removed_or_changed.chain(added).collect())
            },
        );
        ibus.rpki_update(table, changed);
    }
}

impl Session {
    fn start(
        addr: SocketAddr,
        generation: u64,
        config: &CacheConfig,
        snapshot: Option<Snapshot>,
        events: &Sender<EventMsg>,
    ) -> Self {
        let (initial_retry, retry_rx) = watch::channel(config.initial_retry);
        Self {
            generation,
            initial_retry,
            _task: Task::spawn(run(
                addr,
                generation,
                config.tls.clone(),
                retry_rx,
                events.clone(),
            )),
            tls: config.tls.clone(),
            timer: snapshot
                .as_ref()
                .map(|s| s.expiry_timer(addr, generation, events)),
            snapshot,
            connected: false,
        }
    }
}

impl Snapshot {
    fn expiry_timer(
        &self,
        addr: SocketAddr,
        generation: u64,
        events: &Sender<EventMsg>,
    ) -> Task<()> {
        let deadline = self.deadline;
        let tx = events.clone();
        Task::spawn(async move {
            sleep_until(deadline).await;
            let _ = tx
                .send(EventMsg::Rtr(addr, generation, Update::Expire(deadline)))
                .await;
        })
    }
}

#[derive(Default)]
struct Target {
    table: Arc<VrpTable>,
    timing: Timing,
}

struct Batch {
    reset: bool,
    origins: Vec<(bool, IpNetwork, u32, u8)>,
}

impl rpki::rtr::client::PayloadUpdate for Batch {
    fn push_update(
        &mut self,
        action: Action,
        payload: Payload,
    ) -> Result<(), PayloadError> {
        if let Payload::Origin(origin) = payload {
            let prefix = IpNetwork::new(
                origin.prefix.addr(),
                origin.prefix.prefix_len(),
            )
            .map_err(|_| PayloadError::Corrupt)?;
            self.origins.push((
                action.is_announce(),
                prefix,
                origin.asn.into_u32(),
                origin.prefix.resolved_max_len(),
            ));
        }
        Ok(())
    }
}

impl PayloadTarget for Target {
    type Update = Batch;
    fn start(&mut self, reset: bool) -> Batch {
        Batch {
            reset,
            origins: Vec::new(),
        }
    }

    fn apply(
        &mut self,
        batch: Batch,
        timing: Timing,
    ) -> Result<(), PayloadError> {
        if !(1..=86400).contains(&timing.refresh)
            || !(1..=7200).contains(&timing.retry)
            || !(600..=172800).contains(&timing.expire)
            || timing.expire <= timing.refresh
            || timing.expire <= timing.retry
        {
            return Err(PayloadError::Corrupt);
        }
        let mut next = if batch.reset {
            Arc::default()
        } else {
            self.table.clone()
        };
        for (announce, prefix, asn, max_len) in batch.origins {
            if !Arc::make_mut(&mut next).update(prefix, asn, max_len, announce)
            {
                return Err(if announce {
                    PayloadError::DuplicateAnnounce
                } else {
                    PayloadError::UnknownWithdraw
                });
            }
        }
        self.table = next;
        self.timing = timing;
        Ok(())
    }
}

fn valid_delta(prior: Option<State>, next: State, has_changes: bool) -> bool {
    prior.is_some_and(|p| {
        p.session() == next.session()
            && (next.serial() > p.serial()
                || (!has_changes && next.serial() == p.serial()))
    })
}

async fn connect(
    addr: SocketAddr,
    tls: Option<&TlsClient>,
) -> io::Result<Either<TcpStream, Box<TlsStream<TcpStream>>>> {
    let tcp = TcpStream::connect(addr).await?;
    match tls {
        Some(tls) => {
            let stream = tls.connect(tcp).await?;
            Ok(Either::Right(Box::new(stream)))
        }
        None => Ok(Either::Left(tcp)),
    }
}

// Anchor live configuration changes to the failure, not the edit time.
async fn wait_retry(
    initial: &mut watch::Receiver<Duration>,
    negotiated: Option<Duration>,
) {
    if let Some(interval) = negotiated {
        sleep(interval).await;
        return;
    }
    let failed = Instant::now();
    loop {
        let deadline = failed + *initial.borrow_and_update();
        if !matches!(timeout_at(deadline, initial.changed()).await, Ok(Ok(())))
        {
            return;
        }
    }
}

async fn run(
    addr: SocketAddr,
    generation: u64,
    tls: Option<Arc<TlsClient>>,
    mut initial: watch::Receiver<Duration>,
    tx: Sender<EventMsg>,
) {
    let mut retry = None;
    loop {
        let stream = match timeout(
            Duration::from_secs(10),
            connect(addr, tls.as_deref()),
        )
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%addr, %error, "RTR connection failed");
                wait_retry(&mut initial, retry).await;
                continue;
            }
        };
        // Start a new connection with a reset query. Serial queries on the
        // established session are relative to its last committed table.
        let mut client =
            Client::with_initial_version(1, stream, Target::default(), None);
        let mut deadline = Instant::now() + Duration::from_secs(600);
        loop {
            let prior = client.state();
            let batch = match timeout_at(deadline, client.update()).await {
                Ok(Ok(batch)) => batch,
                Ok(Err(error)) => {
                    tracing::warn!(%addr, %error, "RTR session failed");
                    break;
                }
                Err(_) => break,
            };
            // RFC 8210 starts the timers on receipt of End of Data.
            let received_at = Instant::now();
            let last_sync = Utc::now();
            let Some(state) = client.state() else { break };
            if !batch.reset
                && !valid_delta(prior, state, !batch.origins.is_empty())
            {
                let _ = timeout_at(
                    deadline,
                    client.send_error(PayloadError::Corrupt),
                )
                .await;
                break;
            }
            let delta = (!batch.reset).then(|| {
                let changed: BTreeSet<_> =
                    batch.origins.iter().map(|(_, p, _, _)| *p).collect();
                (
                    Arc::downgrade(&client.target().table),
                    Arc::new(changed.into_iter().collect()),
                )
            });
            if !matches!(
                timeout_at(deadline, client.apply(batch)).await,
                Ok(Ok(()))
            ) {
                break;
            }
            let target = client.target();
            let expire = target.timing.expire;
            retry = Some(Duration::from_secs(u64::from(target.timing.retry)));
            deadline = received_at + Duration::from_secs(u64::from(expire));
            let snapshot = Snapshot {
                delta,
                serial: state.serial().into(),
                table: target.table.clone(),
                last_sync,
                expires: last_sync
                    + chrono::Duration::seconds(i64::from(expire)),
                deadline,
            };
            if tx
                .send(EventMsg::Rtr(
                    addr,
                    generation,
                    Update::Synchronized(snapshot),
                ))
                .await
                .is_err()
            {
                return;
            }
        }
        if tx
            .send(EventMsg::Rtr(addr, generation, Update::Disconnected))
            .await
            .is_err()
        {
            return;
        }
        wait_retry(&mut initial, retry).await;
    }
}

#[cfg(test)]
mod tests;
