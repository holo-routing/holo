#!/usr/bin/env bash
#
# End-to-end acceptance test for kernel-table ingestion with direct
# (RIB-scoped) redistribution into BGP (no OSPF involved).
#
# Topology (two network namespaces):
#
#   holo-a (AS 64661) --veth-- holo-b (AS 64662)
#     ts0 dummy, kernel table 52 carries the "Tailscale" routes
#
# Asserts:
#   a) routes in table 52 are ingested into RIBs tailscale-v4/v6;
#   b) the default RIBs never contain them (no leaking: the invariant
#      that default-RIB routes are installed routes), and the main
#      table is untouched;
#   c) BGP advertises them from the kernel-table RIB directly
#      (Adj-RIB-Out), export-policy-filtered, and withdraws them when
#      deleted from table 52.
#
# Note: holo-bgp does not re-evaluate export policies for routes
# already in the Loc-RIB when a policy definition changes (upstream
# behavior), so this test does not attempt live policy-widening
# re-advertisement.
#
# Requires root (netns + netlink) and a built target/debug/holod.
#
set -euo pipefail
cd "$(dirname "$0")"
REPO=$(cd ../.. && pwd)

VENV=${HOLO_TEST_VENV:-$HOME/.hermes/cache/scratch/holovenv}
HOLOD=$REPO/target/debug/holod
NS_A=holo-a
NS_B=holo-b
WORK=$(mktemp -d /tmp/holo-redistribute-kernel-bgp.XXXXXX)
GEN=$WORK/gen
SOCK_A=$WORK/a/holod.sock
SOCK_B=$WORK/b/holod.sock
PIDS=()
FAILED=0

fail() { echo "FAIL: $*" >&2; FAILED=1; }
ok()   { echo "ok:   $*"; }

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    ip netns del $NS_A 2>/dev/null || true
    ip netns del $NS_B 2>/dev/null || true
    # veth halves still in the root netns if setup failed between
    # `ip link add` and the `link set ... netns` moves.
    ip link del veth-a 2>/dev/null || true
    ip link del veth-b 2>/dev/null || true
    # Keep the last run's logs around for debugging.
    rm -rf /tmp/holo-redistribute-kernel-bgp-last
    mkdir -p /tmp/holo-redistribute-kernel-bgp-last
    cp -r "$WORK/logs" /tmp/holo-redistribute-kernel-bgp-last/ 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

nb() { "$VENV/bin/python" "$REPO/tests/lib/nb.py" "$@"; }

# Poll `nb get <socket> <path>` until the output contains $3.
assert_contains() {
    local socket=$1 path=$2 pattern=$3 out
    for _ in $(seq 100); do
        out=$(nb get "$socket" "$path" 2>/dev/null || true)
        if grep -q -- "$pattern" <<<"$out"; then
            ok "$path contains $pattern"
            return 0
        fi
        sleep 0.1
    done
    fail "$path never contained $pattern (last: ${out:0:400})"
}

# Assert `nb get <socket> <path>` never contains $3 within the window.
assert_absent() {
    local socket=$1 path=$2 pattern=$3 out
    sleep 1
    for _ in $(seq 20); do
        out=$(nb get "$socket" "$path" 2>/dev/null || true)
        if grep -q -- "$pattern" <<<"$out"; then
            fail "$path unexpectedly contains $pattern"
            return 0
        fi
        sleep 0.1
    done
    ok "$path does not contain $pattern"
}

# --- Toolchain -------------------------------------------------------------
[ -x "$HOLOD" ] || { echo "build holod first: cargo build -p holo-daemon"; exit 1; }
[ -x "$VENV/bin/python" ] || { echo "missing venv $VENV (python3 -m venv + pip install grpcio grpcio-tools)"; exit 1; }
mkdir -p "$GEN" "$WORK/a" "$WORK/b"
# holod drops privileges to the holo user, which owns its state dirs.
chown holo:holoadm "$WORK" "$WORK/a" "$WORK/b"
"$VENV/bin/python" -m grpc_tools.protoc -I "$REPO/proto" \
    --python_out="$GEN" --grpc_python_out="$GEN" "$REPO/proto/holo.proto"
export HOLO_GEN=$GEN

# --- Namespaces ------------------------------------------------------------
ip netns add $NS_A
ip netns add $NS_B
ip link add veth-a type veth peer name veth-b
ip link set veth-a netns $NS_A
ip link set veth-b netns $NS_B
ip netns exec $NS_A ip link set lo up
ip netns exec $NS_A ip link set veth-a up
ip netns exec $NS_A ip addr add 10.128.0.1/24 dev veth-a
ip netns exec $NS_A ip -6 addr add fd10:0:0:1::1/64 dev veth-a
ip netns exec $NS_A ip link add ts0 type dummy
ip netns exec $NS_A ip link set ts0 up
ip netns exec $NS_B ip link set lo up
ip netns exec $NS_B ip link set veth-b up
ip netns exec $NS_B ip -6 addr add fd10:0:0:1::2/64 dev veth-b
ip netns exec $NS_B ip addr add 10.128.0.2/24 dev veth-b

# --- Daemon instances ------------------------------------------------------
mkdir -p "$WORK/logs"
chown holo:holoadm "$WORK/logs"
for inst in a b; do
    cat > "$WORK/$inst.toml" <<EOF
user = "holo"
group = "holoadm"
state_dir = "$WORK/$inst"

[logging.journald]
enabled = false

[logging.file]
enabled = true
dir = "$WORK/logs"
name = "$inst.log"
rotation = "never"
style = "compact"

[logging.stdout]
enabled = false
EOF
done
ip netns exec $NS_A "$HOLOD" -c "$WORK/a.toml" &
PIDS+=($!)
ip netns exec $NS_B "$HOLOD" -c "$WORK/b.toml" &
PIDS+=($!)
for sock in "$SOCK_A" "$SOCK_B"; do
    for _ in $(seq 50); do
        [ -S "$sock" ] && break
        sleep 0.2
    done
    [ -S "$sock" ] || { echo "holod did not create $sock"; exit 1; }
done

# --- Configuration ----------------------------------------------------------
nb commit "$SOCK_A" config-a.json
nb commit "$SOCK_B" config-b.json

# --- Inject the "Tailscale" routes into kernel table 52 ---------------------
ip netns exec $NS_A ip route add 100.64.0.42/32 dev ts0 table 52
ip netns exec $NS_A ip route add 192.168.1.0/24 dev ts0 table 52  # policy-blocked
ip netns exec $NS_A ip -6 route add fd7a:115c:a1e0::42/128 dev ts0 table 52

RIB_A=/ietf-routing:routing/ribs/rib=name=tailscale-v4/routes/route
RIB_B6=/ietf-routing:routing/ribs/rib=name=tailscale-v6/routes/route
# Holo's default RIBs are the implicitly created `ipv4`/`ipv6` ones;
# the `ipv4-unicast`/`ipv6-unicast` entries declared in the configs are
# separate (empty) RIBs. The probe below proves these paths are live.
RIB_4=/ietf-routing:routing/ribs/rib=name=ipv4/routes/route
RIB_6=/ietf-routing:routing/ribs/rib=name=ipv6/routes/route
ADJ4=/ietf-routing:routing/control-plane-protocols/control-plane-protocol=type=ietf-bgp:bgp,name=main/ietf-bgp:bgp/rib/afi-safis/afi-safi=name=iana-bgp-types:ipv4-unicast/ipv4-unicast/neighbors/neighbor=neighbor-address=10.128.0.2/adj-rib-out-post/routes/route
ADJ6=/ietf-routing:routing/control-plane-protocols/control-plane-protocol=type=ietf-bgp:bgp,name=main/ietf-bgp:bgp/rib/afi-safis/afi-safi=name=iana-bgp-types:ipv6-unicast/ipv6-unicast/neighbors/neighbor=neighbor-address=10.128.0.2/adj-rib-out-post/routes/route
NEIGHBOR=/ietf-routing:routing/control-plane-protocols/control-plane-protocol=type=ietf-bgp:bgp,name=main/ietf-bgp:bgp/neighbors/neighbor=remote-address=10.128.0.2/session-state

# a) Ingestion into the kernel-bound RIBs.
assert_contains "$SOCK_A" "$RIB_A" "100.64.0.42/32"
assert_contains "$SOCK_A" "$RIB_A" "192.168.1.0/24"
assert_contains "$SOCK_A" "$RIB_B6" "fd7a:115c:a1e0::42/128"

# b) The default RIBs never see kernel-table routes (no leaking).
#    Probe first: the directly connected subnet must be present, proving
#    the queried default-RIB path is real (a wrong path would return an
#    empty tree and make every absence check vacuous).
assert_contains "$SOCK_A" "$RIB_4" "10.128.0.0/24"
assert_contains "$SOCK_A" "$RIB_6" "fd10:0:0:1::/64"
assert_absent "$SOCK_A" "$RIB_4" "100.64.0.42/32"
assert_absent "$SOCK_A" "$RIB_4" "192.168.1.0/24"
assert_absent "$SOCK_A" "$RIB_6" "fd7a:115c:a1e0::42/128"

# b') No write-back to the main table.
if ip netns exec $NS_A ip route show | grep -q "100.64.0.42"; then
    fail "imported route was written back to the main table"
else
    ok "main table untouched by imported routes"
fi

# c) BGP session up, then Adj-RIB-Out carries the routes directly from
#    the kernel-table RIB; the export policy filters the rest away.
assert_contains "$SOCK_A" "$NEIGHBOR" "established"
assert_contains "$SOCK_A" "$ADJ4" "100.64.0.42/32"
assert_contains "$SOCK_A" "$ADJ6" "fd7a:115c:a1e0::42/128"
assert_absent   "$SOCK_A" "$ADJ4" "192.168.1.0/24"

# d) Withdrawal on deletion from table 52.
ip netns exec $NS_A ip route del 100.64.0.42/32 table 52
ip netns exec $NS_A ip -6 route del fd7a:115c:a1e0::42/128 table 52
assert_absent "$SOCK_A" "$RIB_A" "100.64.0.42/32"
assert_absent "$SOCK_A" "$ADJ4" "100.64.0.42/32"
assert_absent "$SOCK_A" "$ADJ6" "fd7a:115c:a1e0::42/128"

# e) Churn: bulk add/remove of 500 host routes.
for i in $(seq 0 499); do
    o=$((1 + i / 256)); p=$((i % 256))
    ip netns exec $NS_A ip route add "100.64.$o.$p/32" dev ts0 table 52
done
assert_contains "$SOCK_A" "$ADJ4" "100.64.1.100/32"
for i in $(seq 0 499); do
    o=$((1 + i / 256)); p=$((i % 256))
    ip netns exec $NS_A ip route del "100.64.$o.$p/32" table 52
done
assert_absent "$SOCK_A" "$ADJ4" "100.64.1.100/32"
assert_absent "$SOCK_A" "$RIB_A" "100.64.2.244/32"

# f) Dual-source ownership: the same prefix arrives from a holo static
#    route (northbound config, protocol STATIC) and from table 52. The
#    kernel route re-takes the Loc-RIB slot; the later STATIC
#    withdrawal must not clear the KERNEL-owned route (origin guard in
#    process_route_del_af). The prefix sits inside the TS-IPV4
#    export-policy range so it survives outbound filtering.
python3 - <<EOF
import json
d = json.load(open("config-a.json"))
d["ietf-routing:routing"]["control-plane-protocols"]["control-plane-protocol"].append({
    "name": "main", "type": "ietf-routing:static",
    "ietf-routing:static-routes": {"ietf-ipv4-unicast-routing:ipv4": {"route": [{
        "destination-prefix": "100.64.9.9/32",
        "next-hop": {"next-hop-address": "10.128.0.2"}}]}}})
json.dump(d, open("$WORK/static-feed.json", "w"))
EOF
nb commit "$SOCK_A" "$WORK/static-feed.json"
assert_contains "$SOCK_A" "$ADJ4" "100.64.9.9/32"
ip netns exec $NS_A ip route add 100.64.9.9/32 dev ts0 table 52
assert_contains "$SOCK_A" "$RIB_A" "100.64.9.9/32"
sleep 1
nb commit-replace "$SOCK_A" config-a.json
sleep 1
assert_contains "$SOCK_A" "$ADJ4" "100.64.9.9/32"
ip netns exec $NS_A ip route del 100.64.9.9/32 dev ts0 table 52
for _ in $(seq 50); do
    nb get "$SOCK_A" "$ADJ4" 2>/dev/null | grep -q "100.64.9.9/32" || break
    sleep 0.2
done
assert_absent "$SOCK_A" "$ADJ4" "100.64.9.9/32"

# g) Removing the redistribution-kernel entry withdraws the
#    advertisements; ingestion continues. Add a route that passes the
#    export policy first: the only other table-52 route was deleted in
#    (d) and 192.168.1.0/24 is policy-blocked, so without this the
#    absence checks below would pass whether removal works or not.
python3 - <<EOF
import json
d = json.load(open("config-a.json"))
for cpp in d["ietf-routing:routing"]["control-plane-protocols"]["control-plane-protocol"]:
    bgp = cpp.get("ietf-bgp:bgp")
    if not bgp:
        continue
    for af in bgp["global"]["afi-safis"]["afi-safi"]:
        for key in ("ipv4-unicast", "ipv6-unicast"):
            if key in af:
                af[key].pop("holo-bgp:redistribution-kernel", None)
json.dump(d, open("$WORK/config-no-import.json", "w"))
EOF
ip netns exec $NS_A ip route add 100.64.0.99/32 dev ts0 table 52
assert_contains "$SOCK_A" "$RIB_A" "100.64.0.99/32"
assert_contains "$SOCK_A" "$ADJ4" "100.64.0.99/32"

nb commit-replace "$SOCK_A" "$WORK/config-no-import.json" > /dev/null
assert_absent "$SOCK_A" "$ADJ4" "100.64.0.99/32"
assert_contains "$SOCK_A" "$RIB_A" "100.64.0.99/32"
assert_contains "$SOCK_A" "$RIB_A" "192.168.1.0/24"

# h) Removing kernel-table-id unbinds the RIB from the kernel table.
#    Derived from (g)'s config: with redistribution-kernel still
#    present the removal would (correctly) fail validation.
python3 - <<EOF
import json
d = json.load(open("$WORK/config-no-import.json"))
for rib in d["ietf-routing:routing"]["ribs"]["rib"]:
    rib.pop("holo-routing:kernel-table-id", None)
json.dump(d, open("$WORK/config-no-kernel.json", "w"))
EOF
nb commit-replace "$SOCK_A" "$WORK/config-no-kernel.json" > /dev/null
assert_absent "$SOCK_A" "$RIB_A" "192.168.1.0/24"

# i) Negative configuration tests: the documented binding constraints
#    are enforced at commit time (northbound validation + YANG musts).
commit_rejected() {
    if nb commit-replace "$SOCK_A" "$1" > /dev/null 2>&1; then
        fail "$2: commit was accepted"
    else
        ok "$2: commit rejected"
    fi
}

python3 - <<EOF
import json
base = json.load(open("config-a.json"))

def variant(fn, name):
    d = json.loads(json.dumps(base))
    fn(d)
    json.dump(d, open(name, "w"))

def bind_default_rib(d):
    for rib in d["ietf-routing:routing"]["ribs"]["rib"]:
        if rib.get("default-rib"):
            rib["holo-routing:kernel-table-id"] = 60

def dup_v4_table(d):
    # ADD a second IPv4 RIB on table 52 rather than renaming
    # tailscale-v6: renaming would dangle the IPv6 redistribution-kernel
    # leafref and the commit could be rejected for the wrong reason.
    d["ietf-routing:routing"]["ribs"]["rib"].append({
        "name": "tailscale-v4b",
        "address-family": "ietf-routing:ipv4",
        "default-rib": False,
        "holo-routing:kernel-table-id": 52,
    })

def main_table(d):
    for rib in d["ietf-routing:routing"]["ribs"]["rib"]:
        if rib["name"] == "tailscale-v4":
            rib["holo-routing:kernel-table-id"] = 254

def af_mismatch(d):
    for cpp in d["ietf-routing:routing"]["control-plane-protocols"]["control-plane-protocol"]:
        bgp = cpp.get("ietf-bgp:bgp")
        if not bgp:
            continue
        for af in bgp["global"]["afi-safis"]["afi-safi"]:
            if "ipv4-unicast" in af:
                af["ipv4-unicast"]["holo-bgp:redistribution-kernel"] = [{"rib": "tailscale-v6"}]

variant(bind_default_rib, "$WORK/bad-default-rib.json")
variant(dup_v4_table, "$WORK/bad-dup-table.json")
variant(main_table, "$WORK/bad-main-table.json")
variant(af_mismatch, "$WORK/bad-af-mismatch.json")
EOF
commit_rejected "$WORK/bad-default-rib.json" "default RIB binding to a kernel table"
commit_rejected "$WORK/bad-dup-table.json" "two IPv4 RIBs on the same kernel table"
commit_rejected "$WORK/bad-main-table.json" "binding the main table (254)"
commit_rejected "$WORK/bad-af-mismatch.json" "IPv4 redistribution-kernel on an IPv6 RIB"
ok "IPv4 and IPv6 RIBs share table 52 (config-a committed in (a))"

# k) Negative test: a plain `redistribute kernel` entry and a
#    RIB-scoped `redistribution-kernel` entry are mutually exclusive
#    (route notifications carry no RIB identity, so deleting one mode
#    could only over-flush the other's routes).
python3 - <<EOF
import json
d = json.load(open("config-a.json"))
for cpp in d["ietf-routing:routing"]["control-plane-protocols"]["control-plane-protocol"]:
    bgp = cpp.get("ietf-bgp:bgp")
    if not bgp:
        continue
    for a in bgp["global"]["afi-safis"]["afi-safi"]:
        for safi in ("ipv4-unicast", "ipv6-unicast"):
            c = a.get(safi)
            if c and c.get("holo-bgp:redistribution-kernel"):
                c["holo-bgp:redistribution"] = [{"type": "holo-routing:kernel"}]
json.dump(d, open("$WORK/both-kernel.json", "w"))
EOF
if nb commit-replace "$SOCK_A" "$WORK/both-kernel.json" > /dev/null 2>&1; then
    fail "plain kernel + redistribution-kernel: commit was accepted"
else
    ok "plain kernel + redistribution-kernel: commit rejected"
fi

if [ "$FAILED" -eq 0 ]; then
    echo "PASS: redistribute-kernel-bgp acceptance test"
else
    echo "FAIL: redistribute-kernel-bgp acceptance test"
    exit 1
fi
