// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use holo_utils::ibus::ibus_channels;
use rpki::rtr::pdu;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::*;

// Exercise the real TCP client, including serial updates, an interrupted
// transaction and a cache reset that replaces the entire dataset.
#[tokio::test]
async fn publish_only_complete_rtr_transactions() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let _task = Task::spawn(run(addr, 1, tx));
    let (mut socket, _) = server.accept().await.unwrap();
    let timing = Timing {
        refresh: 300,
        retry: 30,
        expire: 600,
    };
    let mut state = State::from_parts(17, 1.into());
    pdu::ResetQuery::read(&mut socket).await.unwrap();
    pdu::CacheResponse::new(1, state)
        .write(&mut socket)
        .await
        .unwrap();
    let v4 = "192.0.2.0".parse().unwrap();
    let v6 = "2001:db8::".parse().unwrap();
    pdu::Ipv4Prefix::new(1, 1, 24, 24, v4, 64513.into())
        .write(&mut socket)
        .await
        .unwrap();
    assert!(rx.try_recv().is_err());
    pdu::EndOfData::new(1, state, timing)
        .write(&mut socket)
        .await
        .unwrap();
    let Some(EventMsg::Rtr(_, _, Update::Synchronized(first))) =
        rx.recv().await
    else {
        panic!("missing initial snapshot")
    };
    assert_eq!((first.serial, first.table.ipv4_count), (1, 1));

    state.inc();
    pdu::SerialNotify::new(1, state)
        .write(&mut socket)
        .await
        .unwrap();
    pdu::SerialQuery::read(&mut socket).await.unwrap();
    pdu::CacheResponse::new(1, state)
        .write(&mut socket)
        .await
        .unwrap();
    pdu::Ipv4Prefix::new(1, 0, 24, 24, v4, 64513.into())
        .write(&mut socket)
        .await
        .unwrap();
    pdu::Ipv6Prefix::new(1, 1, 32, 48, v6, 64514.into())
        .write(&mut socket)
        .await
        .unwrap();
    pdu::EndOfData::new(1, state, timing)
        .write(&mut socket)
        .await
        .unwrap();
    let Some(EventMsg::Rtr(_, _, Update::Synchronized(next))) = rx.recv().await
    else {
        panic!("missing delta")
    };
    assert_eq!(
        (next.serial, next.table.ipv4_count, next.table.ipv6_count),
        (2, 0, 1)
    );
    assert_eq!(first.table.ipv4_count, 1);

    pdu::SerialNotify::new(1, state)
        .write(&mut socket)
        .await
        .unwrap();
    pdu::SerialQuery::read(&mut socket).await.unwrap();
    pdu::CacheReset::new(1).write(&mut socket).await.unwrap();
    pdu::ResetQuery::read(&mut socket).await.unwrap();
    state = State::from_parts(18, 0.into());
    pdu::CacheResponse::new(1, state)
        .write(&mut socket)
        .await
        .unwrap();
    pdu::EndOfData::new(1, state, timing)
        .write(&mut socket)
        .await
        .unwrap();
    let Some(EventMsg::Rtr(_, _, Update::Synchronized(empty))) =
        rx.recv().await
    else {
        panic!("missing reset snapshot")
    };
    assert_eq!((empty.table.ipv4_count, empty.table.ipv6_count), (0, 0));

    state.inc();
    pdu::SerialNotify::new(1, state)
        .write(&mut socket)
        .await
        .unwrap();
    pdu::SerialQuery::read(&mut socket).await.unwrap();
    pdu::CacheResponse::new(1, state)
        .write(&mut socket)
        .await
        .unwrap();
    pdu::Ipv4Prefix::new(1, 1, 24, 24, v4, 64513.into())
        .write(&mut socket)
        .await
        .unwrap();
    drop(socket);
    assert!(matches!(
        rx.recv().await,
        Some(EventMsg::Rtr(_, _, Update::Disconnected))
    ));
}

#[tokio::test(start_paused = true)]
async fn switch_caches_and_expire_the_last_complete_snapshot() {
    let (tx, mut events) = mpsc::channel(16);
    let ibus = ibus_channels().0;
    let primary: SocketAddr = "192.0.2.1:323".parse().unwrap();
    let backup: SocketAddr = "192.0.2.2:323".parse().unwrap();
    let mut caches = Caches::default();
    for (addr, pref, expire) in [(primary, 1, 600), (backup, 2, 900)] {
        caches.config.insert(addr, CacheConfig { preference: pref });
        caches.sessions.insert(
            addr,
            Session {
                generation: 1,
                _task: Task::spawn(std::future::pending()),
                timer: None,
                connected: false,
                snapshot: None,
            },
        );
        let last_sync = Utc::now();
        let snap = Snapshot {
            delta: None,
            serial: 1,
            table: Arc::default(),
            last_sync,
            expires: last_sync + chrono::Duration::seconds(expire),
            deadline: Instant::now() + Duration::from_secs(expire as u64),
        };
        caches.update(addr, 1, Update::Synchronized(snap), &tx, &ibus);
    }
    assert_eq!(caches.active.as_ref().unwrap().0, primary);
    caches.update(primary, 1, Update::Disconnected, &tx, &ibus);
    assert_eq!(caches.active.as_ref().unwrap().0, backup);
    caches.update(backup, 1, Update::Disconnected, &tx, &ibus);
    for expected in [Some(backup), None] {
        let Some(EventMsg::Rtr(addr, generation, update)) = events.recv().await
        else {
            panic!("missing expiry")
        };
        caches.update(addr, generation, update, &tx, &ibus);
        assert_eq!(caches.active.as_ref().map(|(addr, _)| *addr), expected);
    }
}

#[test]
fn rejected_delta_preserves_the_committed_table_and_timers() {
    let prefix = "192.0.2.0/24".parse().unwrap();
    let mut target = Target::default();
    let update = Batch {
        reset: true,
        origins: vec![(true, prefix, 64513, 24)],
    };
    target.apply(update, Timing::default()).unwrap();
    let committed = target.table.clone();
    let duplicate = Batch {
        reset: false,
        origins: vec![(true, prefix, 64514, 24), (true, prefix, 64513, 24)],
    };
    assert!(matches!(
        target.apply(duplicate, Timing::default()),
        Err(PayloadError::DuplicateAnnounce)
    ));
    let invalid_timer = Timing {
        refresh: 0,
        ..Timing::default()
    };
    assert!(
        target
            .apply(
                Batch {
                    reset: true,
                    origins: vec![]
                },
                invalid_timer
            )
            .is_err()
    );
    assert!(Arc::ptr_eq(&target.table, &committed));
    assert_ne!(target.timing.refresh, 0);
    let previous = Some(State::from_parts(7, u32::MAX.into()));
    assert!(valid_delta(previous, State::from_parts(7, 0.into()), true));
    assert!(!valid_delta(previous, State::from_parts(8, 0.into()), true));
}
