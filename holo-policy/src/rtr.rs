// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use holo_utils::rpki::VrpTable;
use ipnetwork::IpNetwork;
use rpki::rtr::client::{Client, PayloadError, PayloadTarget};
use rpki::rtr::payload::{Action, Payload, Timing};
use rpki::rtr::state::State;
use tokio::net::TcpStream;
use tokio::sync::mpsc::Sender;
use tokio::time::{Instant, sleep, timeout, timeout_at};

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub table: Arc<VrpTable>,
    // A serial update describes changes relative to this exact previous table.
    // Keep a weak reference so slow consumers cannot pin a chain of snapshots.
    pub delta: Option<(std::sync::Weak<VrpTable>, Arc<Vec<IpNetwork>>)>,
    pub serial: u32,
    pub last_sync: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub deadline: Instant,
}

#[derive(Debug)]
pub enum Update {
    Synchronized(Snapshot),
    Disconnected,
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

pub async fn run(addr: SocketAddr, tx: Sender<Update>) {
    let mut retry = Duration::from_secs(u64::from(Timing::default().retry));
    loop {
        let stream =
            match timeout(Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::warn!(%addr, %error, "RTR connection failed");
                    sleep(retry).await;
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
            retry = Duration::from_secs(u64::from(target.timing.retry));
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
            if tx.send(Update::Synchronized(snapshot)).await.is_err() {
                return;
            }
        }
        if tx.send(Update::Disconnected).await.is_err() {
            return;
        }
        sleep(retry).await;
    }
}

#[cfg(test)]
mod tests;
