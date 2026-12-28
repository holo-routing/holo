// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use holo_northbound::api::daemon::{CommitRequest, Request};
use holo_northbound::configuration::{CommitPhase, changes_from_diff};
use holo_utils::ibus::IbusReceiver;
use yang5::data::{
    Data, DataDiffFlags, DataFormat, DataParserFlags, DataTree,
    DataValidationFlags,
};

use super::*;
use crate::instance::ProtocolInputChannelsRx;
use crate::packet::message::{DecodeCxt, NegotiatedCapability};
use crate::tasks::messages::ProtocolInputMsg;

const PEER: &str = "193.0.0.56";
const V6_HOP: &str = "2001:db8::1";

struct Cache {
    server: Child,
    replies: BufReader<ChildStdout>,
    updates: IbusReceiver,
    config: holo_northbound::NbDaemonSender,
    notifications:
        mpsc::UnboundedReceiver<holo_northbound::api::provider::Notification>,
}

impl Cache {
    async fn start(dir: &Path) -> Self {
        let mut server = Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/benches/rpki/cache.py"
            ))
            .arg(dir.join("vrps.tsv"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut replies = BufReader::new(server.stdout.take().unwrap());
        let mut port = String::new();
        replies.read_line(&mut port).unwrap();
        let port: u16 = port.trim().parse().unwrap();
        let (bus, mut connections) = ibus_channels();
        let (alerts, notifications) = mpsc::unbounded_channel();
        let config = holo_policy::start(alerts, &bus, connections.policy);
        let updates = connections.routing.recv().await.unwrap().rx;
        let ctx = holo_yang::YANG_CTX.get().unwrap();
        let old = Arc::new(DataTree::new(ctx));
        let json = serde_json::json!({"ietf-routing-policy:routing-policy": {
            "holo-rpki:rpki":{"cache":[{"address":"127.0.0.1","port": port}]}
        }});
        let new = Arc::new(
            DataTree::parse_string(
                ctx,
                json.to_string(),
                DataFormat::JSON,
                DataParserFlags::NO_VALIDATION,
                DataValidationFlags::NO_STATE,
            )
            .unwrap(),
        );
        let changes = changes_from_diff(
            &old.diff(&new, DataDiffFlags::DEFAULTS).unwrap(),
        );
        for phase in [CommitPhase::Prepare, CommitPhase::Apply] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            config
                .send(Request::Commit(CommitRequest {
                    phase,
                    old_config: old.clone(),
                    new_config: new.clone(),
                    changes: changes.clone(),
                    responder: Some(tx),
                }))
                .await
                .unwrap();
            rx.await.unwrap().unwrap();
        }
        Self {
            server,
            replies,
            updates,
            config,
            notifications,
        }
    }

    fn send(&mut self, command: &str) {
        writeln!(self.server.stdin.as_mut().unwrap(), "{command}").unwrap();
    }

    fn expect(&mut self, msg: &str) {
        let mut line = String::new();
        self.replies.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), msg);
    }

    async fn expect_availability(&mut self, available: bool) {
        let notification = tokio::time::timeout(
            Duration::from_secs(5),
            self.notifications.recv(),
        )
        .await
        .unwrap()
        .unwrap();
        let node = notification
            .data
            .find_path("/holo-rpki:cache-availability-change/available")
            .unwrap();
        assert_eq!(node.value_canonical().unwrap(), available.to_string());
    }

    async fn next(&mut self) -> IbusMsg {
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                let msg = self.updates.recv().await.unwrap();
                if matches!(msg, IbusMsg::RpkiUpdate { .. }) {
                    return msg;
                }
            }
        })
        .await
        .expect("RTR publication timed out")
    }
}

// Use the production policy worker body. A separate results channel closes
// when both workers finish, providing a barrier without polling or sleeps.
fn workers(
    instance: &mut Instance,
) -> mpsc::UnboundedReceiver<crate::tasks::messages::input::PolicyResultMsg> {
    let (tx, jobs) = crossbeam_channel::unbounded::<PolicyApplyMsg>();
    instance.state.as_mut().unwrap().policy_apply_tasks.tx = tx;
    let (results, rx) = mpsc::unbounded_channel();
    for _ in 0..2 {
        let jobs = jobs.clone();
        let results = results.clone();
        tokio::task::spawn_blocking(move || {
            for job in jobs {
                job.apply(&results);
            }
        });
    }
    rx
}

async fn settle(
    instance: &mut Instance,
    mut results: mpsc::UnboundedReceiver<
        crate::tasks::messages::input::PolicyResultMsg,
    >,
) {
    // The test transport has no event loop. Keep the workers alive until
    // all continuations of the input walk have submitted their jobs.
    while {
        let tables = &instance.state.as_ref().unwrap().rib.tables;
        tables.ipv4_unicast.revalidation.is_some()
            || tables.ipv6_unicast.revalidation.is_some()
    } {
        decide(instance);
    }
    instance.state.as_mut().unwrap().policy_apply_tasks.tx =
        crossbeam_channel::unbounded().0;
    // The test transport disables the normal 100 ms decision timer. Drive
    // the same coalescing interval while the real policy results are arriving.
    let delay = Duration::from_millis(100);
    let mut deadline = tokio::time::Instant::now() + delay;
    loop {
        let scheduled = instance
            .state
            .as_ref()
            .unwrap()
            .decision_process_task
            .is_some();
        let result = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline), if scheduled => {
                decide(instance);
                continue;
            }
            result = results.recv() => result,
        };
        let Some(result) = result else {
            break;
        };
        if instance
            .state
            .as_ref()
            .unwrap()
            .decision_process_task
            .is_none()
        {
            deadline = tokio::time::Instant::now() + delay;
        }
        instance.process_protocol_msg(ProtocolInputMsg::PolicyResult(result));
    }
    if instance
        .state
        .as_ref()
        .unwrap()
        .decision_process_task
        .is_some()
    {
        tokio::time::sleep_until(deadline).await;
        decide(instance);
    }
}

fn decide(instance: &mut Instance) {
    // Both families use one reachable management-lab next hop each.
    let tables = &mut instance.state.as_mut().unwrap().rib.tables;
    for nht in tables.ipv4_unicast.nht.values_mut() {
        nht.metric = Some(0);
    }
    for nht in tables.ipv6_unicast.nht.values_mut() {
        nht.metric = Some(0);
    }
    loop {
        instance
            .process_protocol_msg(ProtocolInputMsg::TriggerDecisionProcess(()));
        let tables = &instance.state.as_ref().unwrap().rib.tables;
        if tables.ipv4_unicast.queued_prefixes.is_empty()
            && tables.ipv6_unicast.queued_prefixes.is_empty()
        {
            break;
        }
    }
}

fn router() -> (Instance, ProtocolInputChannelsRx) {
    let (input, channels) = Instance::protocol_input_channels();
    let tx = InstanceChannelsTx::new(
        mpsc::unbounded_channel().0,
        ibus_channels().0,
        input,
        mpsc::channel(16).0,
    );
    let mut instance =
        Instance::new("benchmark".into(), Default::default(), tx);
    instance.config.identifier = Some(Ipv4Addr::LOCALHOST);
    instance.config.asn = 4_293_999_999;
    instance.update();
    let mut stmt = PolicyStmt::new("invalid".into());
    stmt.condition_add(PolicyCondition::Bgp(
        BgpPolicyCondition::OriginValidation(ValidationState::Invalid),
    ));
    stmt.action_add(PolicyAction::Accept(false));
    let policy = Policy {
        name: "rov".into(),
        stmts: BTreeMap::from([(stmt.name.clone(), stmt)]),
    };
    instance
        .shared
        .policies
        .insert(policy.name.clone(), Arc::new(policy));
    let peer = PEER.parse().unwrap();
    instance.neighbors.insert(peer, PeerType::External);
    let nbr = instance.neighbors.get_mut(&peer).unwrap();
    nbr.identifier = Some("193.0.0.56".parse().unwrap());
    nbr.config.peer_as = 3333;
    nbr.state = fsm::State::Established;
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        nbr.capabilities_nego
            .insert(NegotiatedCapability::MultiProtocol {
                afi,
                safi: Safi::Unicast,
            });
    }
    nbr.config.apply_policy.import_policy.insert("rov".into());
    nbr.config.apply_policy.default_import_policy =
        DefaultPolicyType::AcceptRoute;
    (instance, channels)
}

fn decode_attrs(hex: &str, ctx: &DecodeCxt) -> Attrs {
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    Attrs::decode(
        &mut holo_utils::bytes::Bytes::copy_from_slice(&raw),
        ctx,
        &mut None,
        false,
        &mut None,
        &mut None,
    )
    .unwrap()
    .expect("MRT attributes rejected by the BGP decoder")
}

async fn load_routes(instance: &mut Instance, dir: &Path) {
    let ctx = DecodeCxt {
        peer_type: PeerType::External,
        peer_as: 3333,
        reject_as_sets: false,
        capabilities: BTreeSet::from([NegotiatedCapability::FourOctetAsNumber]),
    };
    let attributes: Vec<_> =
        BufReader::new(File::open(dir.join("attributes.txt")).unwrap())
            .lines()
            .map(|s| decode_attrs(&s.unwrap(), &ctx))
            .collect();
    let mut rows =
        BufReader::new(File::open(dir.join("prefixes.tsv")).unwrap()).lines();
    loop {
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for row in rows.by_ref().take(32768) {
            let row = row.unwrap();
            let (prefix, id) = row.split_once('\t').unwrap();
            let prefix: IpNetwork = prefix.parse().unwrap();
            groups
                .entry((prefix.is_ipv4(), id.parse::<usize>().unwrap()))
                .or_default()
                .push(prefix);
        }
        if groups.is_empty() {
            break;
        }
        let rx = workers(instance);
        let peer = PEER.parse().unwrap();
        let nbr = instance.neighbors.get(&peer).unwrap();
        let state = instance.state.as_mut().unwrap();
        for ((ipv4, id), prefixes) in groups {
            let mut attrs = attributes[id].clone();
            attrs.base.nexthop =
                Some(if ipv4 { peer } else { V6_HOP.parse().unwrap() });
            macro_rules! import {
                ($af:ty, $variant:ident) => {
                    process_nbr_reach_prefixes::<$af>(
                        nbr,
                        &mut state.rib,
                        prefixes
                            .into_iter()
                            .map(|p| match p {
                                IpNetwork::$variant(p) => p,
                                _ => unreachable!(),
                            })
                            .collect(),
                        attrs,
                        instance.config.asn,
                        &instance.shared,
                        &state.policy_apply_tasks,
                    )
                };
            }
            if ipv4 {
                import!(Ipv4Unicast, V4);
            } else {
                import!(Ipv6Unicast, V6);
            }
        }
        settle(instance, rx).await;
    }
}

fn memory(field: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|s| s.strip_prefix(field))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

// Verify every route after taking the time and memory measurements.
fn counts<A: AddressFamily>(table: &RoutingTable<A>) -> [usize; 5] {
    assert!(table.queued_prefixes.is_empty() && table.reexport.is_empty());
    let mut counts = [0; 5];
    for dest in table.prefixes.values() {
        let adj = dest.adj_rib.values().next().unwrap();
        let state = adj.in_pre().unwrap().validation;
        let accepted = state != Some(ValidationState::Invalid);
        assert_eq!(adj.in_post().is_some(), accepted);
        assert_eq!(dest.local.is_some(), accepted);
        let index = match state {
            Some(ValidationState::Valid) => 0,
            Some(ValidationState::Invalid) => 1,
            Some(ValidationState::NotFound) => 2,
            None => 3,
        };
        counts[index] += 1;
        counts[4] += usize::from(accepted);
    }
    counts
}

fn verify(instance: &Instance) -> [[usize; 5]; 2] {
    let tables = &instance.state.as_ref().unwrap().rib.tables;
    [counts(&tables.ipv4_unicast), counts(&tables.ipv6_unicast)]
}

#[tokio::test]
#[ignore = "requires a prepared RIS full table and archived VRPs"]
async fn full_table_revalidation() {
    holo_protocol::test::setup();
    let dir = PathBuf::from(std::env::var_os("HOLO_RPKI_BENCH_DATA").unwrap());
    let (mut instance, _channels) = router();
    let mut cache = Cache::start(&dir).await;
    instance.process_ibus_msg(cache.next().await);
    cache.expect_availability(true).await;
    let table = instance.shared.vrps.as_ref().unwrap();
    println!("VRPs {} {}", table.ipv4_count, table.ipv6_count);
    load_routes(&mut instance, &dir).await;
    let initial = verify(&instance);
    assert_eq!(initial[0][..4].iter().sum::<usize>(), 1_081_545);
    assert_eq!(initial[1][..4].iter().sum::<usize>(), 263_838);
    println!("Initial {initial:?}");

    for phase in ["incremental", "expiry", "recovery"] {
        if phase == "expiry" {
            cache.send("disconnect");
            cache.expect("disconnected");
            tokio::task::yield_now().await;
        } else if phase == "recovery" {
            cache.send("reconnect");
            // Reading on another thread lets the RTR client establish TCP.
            cache = tokio::task::spawn_blocking(move || {
                cache.expect("reset");
                cache
            })
            .await
            .unwrap();
        }
        let results = workers(&mut instance);
        fs::write("/proc/self/clear_refs", b"5\n").unwrap();
        let baseline = memory("VmRSS:");
        let start = Instant::now();
        match phase {
            "incremental" => cache.send("incremental"),
            "expiry" => {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(601)).await;
                tokio::time::resume();
            }
            _ => cache.send("recover"),
        }
        let update = cache.next().await;
        match &update {
            IbusMsg::RpkiUpdate { table, changed } => {
                assert_eq!(table.is_some(), phase != "expiry");
                assert_eq!(
                    changed.as_ref().map(|p| p.len()),
                    (phase == "incremental").then_some(2)
                );
            }
            _ => unreachable!(),
        }
        let published = start.elapsed();
        instance.process_ibus_msg(update);
        settle(&mut instance, results).await;
        let elapsed = start.elapsed();
        let peak = memory("VmHWM:");
        let end = memory("VmRSS:");
        if phase != "incremental" {
            cache.expect_availability(phase == "recovery").await;
        }
        let states = verify(&instance);
        match phase {
            "incremental" => {
                for ((state, before), changed) in
                    states.iter().zip(initial).zip([285, 50])
                {
                    assert_eq!(
                        *state,
                        [
                            before[0],
                            before[1] + changed,
                            before[2] - changed,
                            0,
                            before[4] - changed
                        ]
                    );
                }
            }
            "expiry" => {
                for (state, before) in states.iter().zip(initial) {
                    assert_eq!(
                        *state,
                        [
                            0,
                            0,
                            0,
                            before[..4].iter().sum(),
                            before[..4].iter().sum()
                        ]
                    );
                }
            }
            _ => assert_eq!(states, initial),
        }
        println!(
            "RESULT {}",
            serde_json::json!({"phase":phase, "published_ms":published.as_secs_f64()*1000.0,
            "converged_ms":elapsed.as_secs_f64()*1000.0, "baseline_kib":baseline, "peak_kib":peak,
            "end_kib":end, "ipv4":states[0],"ipv6":states[1]})
        );
    }
    cache.send("done");
    assert!(cache.server.wait().unwrap().success());
    drop(cache.config);
    while cache.notifications.recv().await.is_some() {}
}
