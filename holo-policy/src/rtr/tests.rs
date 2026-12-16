// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use holo_utils::ibus::ibus_channels;
use rpki::rtr::pdu;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::*;

#[tokio::test(start_paused = true)]
async fn initial_retry_yields_to_cache_timing() {
    let seconds = Duration::from_secs;
    let default = CacheConfig::default().initial_retry;
    assert_eq!(default, seconds(600));
    let (tx, mut rx) = watch::channel(default);
    let start = Instant::now();
    let change = async {
        sleep(seconds(3)).await;
        tx.send(seconds(10)).unwrap();
    };
    tokio::join!(wait_retry(&mut rx, None), change);
    assert_eq!(start.elapsed(), seconds(10));
    wait_retry(&mut rx, None).await;
    assert_eq!(start.elapsed(), seconds(20));
    wait_retry(&mut rx, Some(seconds(30))).await;
    assert_eq!(start.elapsed(), seconds(50));
}

// Exercise the real TCP client, including serial updates, an interrupted
// transaction and a cache reset that replaces the entire dataset.
#[tokio::test]
async fn publish_only_complete_rtr_transactions() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let (_sender, initial) =
        watch::channel(CacheConfig::default().initial_retry);
    let _task = Task::spawn(run(addr, 1, None, initial, tx));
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
        caches.config.insert(
            addr,
            CacheConfig {
                preference: pref,
                ..Default::default()
            },
        );
        caches.sessions.insert(
            addr,
            Session {
                tls: None,
                generation: 1,
                initial_retry: watch::channel(Duration::from_secs(600)).0,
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

mod mutual_tls {
    use std::fs;
    use std::path::Path;

    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, CertifiedIssuer,
        DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, date_time_ymd,
    };
    use rustls::crypto::aws_lc_rs::default_provider;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::server::WebPkiClientVerifier;
    use tokio::io::AsyncReadExt;
    use tokio_rustls::{TlsAcceptor, rustls};

    use super::tls::TlsFiles;
    use super::*;

    type Ca = CertifiedIssuer<'static, KeyPair>;

    fn ca(name: &str) -> Ca {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        Ca::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    fn issue(
        ca: &Ca,
        name: &str,
        usage: ExtendedKeyUsagePurpose,
        expired: bool,
    ) -> (Certificate, KeyPair) {
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        params.extended_key_usages.push(usage);
        if expired {
            params.not_after = date_time_ymd(2001, 1, 1);
        }
        let key = KeyPair::generate().unwrap();
        (params.signed_by(&key, ca).unwrap(), key)
    }

    fn client_files(dir: &Path, ca: &Ca) -> (TlsFiles, Certificate) {
        let (cert, key) =
            issue(ca, "127.0.0.1", ExtendedKeyUsagePurpose::ClientAuth, false);
        let write = |name, pem| {
            let path = dir.join(name);
            fs::write(&path, pem).unwrap();
            path.to_str().unwrap().to_owned()
        };
        (
            TlsFiles {
                server_name: "cache.example".into(),
                ca_file: write("ca.pem", ca.pem()),
                certificate_file: write("client.pem", cert.pem()),
                private_key_file: write("client.key", key.serialize_pem()),
            },
            cert,
        )
    }

    fn acceptor(
        issuer: &Ca,
        trusted_client_ca: Option<&Ca>,
        expired: bool,
    ) -> TlsAcceptor {
        let (cert, key) = issue(
            issuer,
            "cache.example",
            ExtendedKeyUsagePurpose::ServerAuth,
            expired,
        );
        let provider = Arc::new(default_provider());
        let builder =
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap();
        let builder = if let Some(ca) = trusted_client_ca {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.der().clone()).unwrap();
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let server = builder
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        TlsAcceptor::from(Arc::new(server))
    }

    #[tokio::test]
    async fn rtr_reset_and_credential_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let ca = ca("cache CA");
        let (files, first) = client_files(dir.path(), &ca);
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let acceptor = acceptor(&ca, Some(&ca), false);
        let (tx, mut rx) = mpsc::channel(16);
        let mut caches = Caches::default();
        let bus = ibus_channels().0;
        caches.config.insert(
            addr,
            CacheConfig {
                tls: Some(files.load().unwrap()),
                ..Default::default()
            },
        );
        caches.configure(&tx, &bus);
        let handshake = || async {
            let (socket, _) = timeout(Duration::from_secs(5), server.accept())
                .await
                .unwrap()
                .unwrap();
            let mut socket = acceptor.accept(socket).await.unwrap();
            assert_eq!(
                socket.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            pdu::ResetQuery::read(&mut socket).await.unwrap();
            socket
        };
        let mut socket = handshake().await;
        assert_eq!(
            socket.get_ref().1.peer_certificates().unwrap()[0],
            *first.der()
        );
        let state = State::from_parts(17, 1.into());
        pdu::CacheResponse::new(1, state)
            .write(&mut socket)
            .await
            .unwrap();
        pdu::EndOfData::new(1, state, Timing::default())
            .write(&mut socket)
            .await
            .unwrap();
        let EventMsg::Rtr(_, old_generation, event) = rx.recv().await.unwrap()
        else {
            panic!("missing sync")
        };
        caches.update(addr, old_generation, event, &tx, &bus);
        let old = caches.active.as_ref().unwrap().1.clone();

        // A nonmatching key rejects the reload before disconnecting.
        fs::write(
            &files.private_key_file,
            KeyPair::generate().unwrap().serialize_pem(),
        )
        .unwrap();
        assert!(caches.reload_tls(addr, &tx, &bus).is_err());
        assert_eq!(caches.sessions[&addr].generation, old_generation);
        assert!(caches.sessions[&addr].connected);

        let (_, second) = client_files(dir.path(), &ca);
        caches.reload_tls(addr, &tx, &bus).unwrap();
        let current = &caches.active.as_ref().unwrap().1;
        assert!(Arc::ptr_eq(&old.table, &current.table));
        assert_eq!(current.deadline, old.deadline);
        let new_socket = handshake().await;
        assert_eq!(
            new_socket.get_ref().1.peer_certificates().unwrap()[0],
            *second.der()
        );

        // Events from the replaced connection cannot expire its successor.
        let generation = caches.sessions[&addr].generation;
        caches.update(
            addr,
            old_generation,
            Update::Expire(old.deadline),
            &tx,
            &bus,
        );
        assert!(caches.active.is_some());
        tokio::time::pause();
        tokio::time::advance(
            old.deadline.saturating_duration_since(Instant::now())
                + Duration::from_secs(1),
        )
        .await;
        loop {
            let EventMsg::Rtr(addr, source, event) = rx.recv().await.unwrap()
            else {
                panic!()
            };
            assert_eq!(source, generation);
            let expired =
                matches!(event, Update::Expire(d) if d == old.deadline);
            caches.update(addr, source, event, &tx, &bus);
            if expired {
                break;
            }
        }
        assert!(caches.active.is_none());
    }

    #[tokio::test]
    async fn require_cache_to_request_router_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ca = ca("cache CA");
        let (files, _) = client_files(dir.path(), &ca);
        let client = files.load().unwrap();
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let acceptor = acceptor(&ca, None, false);
        let (client, server) =
            tokio::join!(connect(addr, Some(&client)), async {
                acceptor.accept(server.accept().await.unwrap().0).await
            });
        assert!(server.is_ok());
        assert!(
            client
                .unwrap_err()
                .to_string()
                .contains("client certificate authentication")
        );
    }

    #[tokio::test]
    async fn reject_untrusted_expired_or_misnamed_peers() {
        let dir = tempfile::tempdir().unwrap();
        let trusted = ca("trusted");
        let other = ca("other");
        let (mut files, _) = client_files(dir.path(), &trusted);
        for (name, server_ca, client_ca, expired) in [
            ("wrong.example", &trusted, &trusted, false),
            ("cache.example", &other, &trusted, false),
            ("cache.example", &trusted, &trusted, true),
            ("cache.example", &trusted, &other, false),
        ] {
            files.server_name = name.into();
            let client = files.load().unwrap();
            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = server.local_addr().unwrap();
            let acceptor = acceptor(server_ca, Some(client_ca), expired);
            let (client, server) = tokio::join!(
                async {
                    // In TLS 1.3 the client can receive a fatal client-certificate
                    // alert on its first read after the local handshake completes.
                    let mut stream = connect(addr, Some(&client)).await?;
                    timeout(Duration::from_secs(5), stream.read_u8())
                        .await
                        .expect("cache did not complete client authentication")
                },
                async {
                    acceptor.accept(server.accept().await.unwrap().0).await
                }
            );
            assert!(client.is_err());
            assert!(server.is_err());
        }
    }
}
