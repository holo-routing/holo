# Full-table RPKI revalidation benchmark

This benchmark measures one Holo BGP instance receiving a full dual-stack Internet feed. A separate cache process serves RTR v1 over plain loopback TCP. The Rust process runs Holo’s RTR client, cache selection, BGP import policy, and best-path selection. The endpoint is a converged BGP Loc-RIB.

## Workload

The December 4, 2026 00:00 UTC RRC00 dump contains 1,081,545 IPv4 and 263,838 IPv6 unicast prefixes from AS3333 at 193.0.0.56 (MRT peer index 41). The harness imports one path per prefix, including the recorded AS path and communities. Holo decodes 217,577 distinct input attribute combinations. Each family uses one reachable lab next hop. The same day’s five RIR trust-anchor archives supply 803,743 unique IPv4 VRPs and 239,584 IPv6 VRPs after deduplication. [RIS snapshot](https://data.ris.ripe.net/rrc00/2026.12/bview.20261204.0000.gz) · [RIPE NCC RPKI archive description](https://github.com/RIPE-NCC/internet-dataset-descriptions/blob/main/rpki-repo-archive.md)

The import policy rejects Invalid and otherwise accepts the route. Each trial starts a fresh process, loads the feed, waits for initial best-path selection, then runs the following events in order.

| Event | Timer starts | Work measured |
|---|---|---|
| Incremental update | Cache is instructed to send Serial Notify | Serial query and response, one transaction adding two lab AS0 VRPs, snapshot commit, targeted BGP replay and best-path changes. The additions cover 11.0.0.0/8 (max length 32) and 2403:c00::/32 (max length 128). |
| Last cache expires | Disconnected cache crosses its expiry deadline | Cache selection and publication of unavailable state, full replay under ordinary import policy and best-path changes. The harness advances Tokio’s clock past the 600-second expiry interval. All processing is timed with the wall-clock monotonic timer. |
| Cache recovers | Reconnected cache is instructed to answer Holo’s Reset Query | Transfer and decoding of all 1,043,327 VRPs, snapshot commit, full BGP replay and best-path changes. The cache serves the original snapshot. Connection retry and TCP establishment precede the timer. |

The stop time follows the last policy result and scheduled BGP decision pass for both families. The harness drives two policy workers and the 100 ms BGP decision coalescing interval with test transport enabled. It delivers each policy service update directly to the instance. There is one ingress peer, zero downstream peers, and a null forwarding backend. The scope ends before kernel FIB programming or propagation to other routers.

The Linux kernel resets the benchmark process’s peak resident set before each event via `/proc/self/clear_refs` mode 5. The harness records `VmRSS` before and after each event and reads `VmHWM` at convergence. RSS includes the live RIB, VRPs, both workers, queues, and allocator-retained pages. The separate RTR server and build processes are outside that measurement. Route verification runs after the measurements.

## Results

Five sequential trials ran on December 5, 2026 in an Apple arm64 Linux VM with two vCPUs, 7.74 GiB RAM, and swap disabled. The software was this worktree’s RPKI implementation on Holo base `ad64abe9`, built with Rust 1.98.1 in the release profile (optimization level 3, one codegen unit, LTO disabled). The Linux kernel was 6.8.0-117-generic. Each trial used a fresh process with the same phase order.

| Event | Median convergence | Observed range | Median time to VRP publication | Median starting RSS | Highest peak RSS | Largest rise from phase start |
|---|---:|---:|---:|---:|---:|---:|
| Incremental update | 213 ms | 207 ms–214 ms | 76.66 ms | 1.17 GiB | 1.26 GiB | 96 MiB |
| Last cache expires | 3.52 s | 3.48 s–3.64 s | 0.07 ms | 1.23 GiB | 1.61 GiB | 384 MiB |
| Full cache recovery | 4.40 s | 4.32 s–4.49 s | 613.89 ms | 1.21 GiB | 1.75 GiB | 582 MiB |

The incremental update moved 285 IPv4 and 50 IPv6 routes from NotFound to Invalid and withdrew all 335 from the Loc-RIB. Expiry restored those routes and the 11 IPv4 routes that were already Invalid. All 1,345,383 routes then had an unavailable validation state and an installed best path. Recovery restored the original validation counts and Loc-RIB sizes. Every trial checked pre-policy state, post-policy acceptance, best-path presence, and the cache availability notifications.

| Family | Baseline Valid | Baseline Invalid | Baseline NotFound | Installed initially | Installed after update | Installed after expiry | Installed after recovery |
|---|---:|---:|---:|---:|---:|---:|---:|
| IPv4 | 771,656 | 11 | 309,878 | 1,081,534 | 1,081,249 | 1,081,545 | 1,081,534 |
| IPv6 | 219,638 | 0 | 44,200 | 263,838 | 263,788 | 263,838 | 263,838 |

Each peak is the highest absolute RSS for that event across trials. The rise uses paired peak and starting RSS from the same trial. Results describe this single-peer workload on this VM. [Per-trial measurements](results.jsonl)

## Reproduce

From the repository root, prepare the archived inputs with Python 3 and curl. The checksums identify the exact six downloads.

```sh
dir="$PWD/target/rpki-full"
bench="$PWD/holo-bgp/benches/rpki"
mkdir -p "$dir"
curl -fL --retry 2 -o "$dir/bview.gz" \
  https://data.ris.ripe.net/rrc00/2026.12/bview.20261204.0000.gz
for rir in afrinic apnic arin lacnic ripencc; do
  curl -fL --retry 2 -o "$dir/$rir.xz" \
    "https://ftp.ripe.net/rpki/$rir.tal/2026/12/04/roas.csv.xz"
done
(cd "$dir" && sha256sum -c "$bench/inputs.sha256")
python3 "$bench/prepare.py" "$dir" --peers 41 41
python3 "$bench/prepare.py" "$dir" --vrps
```

On Linux with the Holo build prerequisites and Python 3 installed, run each trial in a fresh test process. The harness checks the input route counts and expected changes for this snapshot. Each successful trial emits three JSON records prefixed with `RESULT`. Address-family arrays list Valid, Invalid, NotFound, unavailable, and installed route counts in that order.

```sh
export HOLO_RPKI_BENCH_DATA="$dir"
export CARGO_PROFILE_RELEASE_LTO=false
for trial in 1 2 3 4 5; do
  cargo test --release --locked -p holo-bgp --lib full_table_revalidation \
    -- --ignored --nocapture > "$dir/trial-$trial.log" 2>&1 || exit 1
done
```
