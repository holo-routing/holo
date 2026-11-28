# kernel-table → BGP direct redistribution acceptance test

End-to-end acceptance test for `kernel-table-id` ingestion with
RIB-scoped (`redistribution-kernel`) redistribution into BGP.

## What it proves

Two `holod` instances in separate network namespaces connected by a veth:

| Scenario | Assertion |
| --- | --- |
| a | routes injected into kernel table 52 are ingested into custom RIBs `tailscale-v4`/`tailscale-v6` |
| b | the default RIBs never contain the imported routes (no leaking: default-RIB routes remain installed routes), and the kernel main table is untouched |
| c | the eBGP session comes up and `redistribution-kernel` places the routes in Adj-RIB-Out-post directly from their source RIB, export-policy-filtered; deleting them from table 52 withdraws them end-to-end |
| e | churn: 500 bulk-added host routes are advertised and withdrawn correctly |
| g | removing the `redistribution-kernel` entry withdraws the routes while ingestion continues |
| h | removing `kernel-table-id` unbinds and empties the custom RIB |

## Requirements

- root (netns, veth, `ip route` manipulation)
- a built `./target/debug/holod` (`cargo build -p holo-daemon`)
- a Python 3 venv with `grpcio` and `grpcio-tools`
- generated gRPC stubs (env `HOLO_GEN`), produced by the repo's proto build

## Running

```sh
sudo HOLO_TEST_VENV=/path/to/venv bash tests/redistribute-kernel-bgp/run.sh
```

Exit code 0 and `PASS: redistribute-kernel-bgp acceptance test` on success; each
assertion prints `ok:`/`FAIL:` lines. Artifacts of the last run (daemon logs,
configs, sockets) are kept under `/tmp/holo-redistribute-kernel-bgp-last/` for
debugging.

## Files

- `run.sh` — the test driver (namespaces, daemons, assertions)
- `config-a.json` / `config-b.json` — full candidate configs committed over
  gRPC (routing-policy, custom RIBs, BGP)
- `../lib/nb.py` — minimal gRPC client shared by all three
  redistribute-kernel tests: `commit` (MERGE), `commit-replace` (REPLACE),
  `get` (GetState), `config` (GetConfig)
