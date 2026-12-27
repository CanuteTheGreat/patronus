#!/bin/bash
# The one-time move of an existing single router onto the shared HA v2 identity (design-v2.md): clients that learned the
# router from its own link-local address (RA 600/1800 s, as a house router) must now find it at fe80::1 on the virtual MAC.
# Measures what the client sees on IPv6 (probes to 6 far destinations every 20 ms): the gap, and whether the move needs
# the immediate router advertisement (notify action `ra-now`, radvd SIGUSR1) or waits for radvd's own initial advert.
#
#   move.sh MODE RUNS OUTDIR          MODE = ra-now | no-ra-now
# Hand-run bench-lite (namespaces, real keepalived + radvd, the product's v2 config and notify script), not CI.
# Output: OUTDIR/move-MODE.tsv  one line per run: run max_gap_s per-destination gaps... default_route_after(fe80::1?)
set -euo pipefail
MODE=${1:?mode}; RUNS=${2:?runs}; OUT=${3:?outdir}
if [[ ${4:-} != inside ]]; then exec unshare --mount --net --pid --fork --mount-proc bash "$0" "$@" inside; fi
mkdir -p "$OUT"
mount --make-rprivate /
mkdir -p /run/netns; mount -t tmpfs tmpfs /run; mkdir -p /run/netns /run/patronus
work=$(mktemp -d)
PAT=${PATRONUS:-/usr/local/bin/pcli}; ln -sf "$PAT" /usr/local/bin/patronus
VRID=51; BASE=lan0
fail() { echo "FAIL: $*" >&2; exit 1; }
wait_for() { local n=$(($1 * 20)); shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 0.05; done; return 1; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
bgp() { "$@" & echo $! >>"${work:?}/bg.pids"; }
cleanup() { local p; for p in $(cat "${work:?}/bg.pids" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done; rm -rf "${work:?}"; }
trap cleanup EXIT

ip link add name lanbr type bridge; ip link set lanbr up
for m in r c f; do ip netns add $m; ip -n $m link set lo up; done
for m in r c; do ip link add p-$m type veth peer name $BASE netns $m; ip link set p-$m master lanbr up; ip -n $m link set $BASE up; done
ip link add rf-r type veth peer name rf-f; ip link set rf-r netns r; ip link set rf-f netns f
ip -n r link set rf-r up; ip -n f link set rf-f up
ip -n r addr add 10.77.0.2/24 dev $BASE; ip -n c addr add 10.77.0.50/24 dev $BASE
ip -n r addr add fd99::2/64 dev rf-r nodad; ip -n f addr add fd99::1/64 dev rf-f nodad
DESTS="fd99::1 fd99::11 fd99::12 fd99::13 fd99::14 fd99::15"
for d in $DESTS; do ip -n f addr add $d/128 dev rf-f nodad 2>/dev/null || true; done
N f ip -6 route add fd77::/64 via fd99::2
N r sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1
N r sysctl -qw net.ipv6.conf.default.accept_dad=0
N c sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.$BASE.accept_ra=1 net.ipv6.conf.$BASE.accept_ra_defrtr=1 net.ipv6.conf.$BASE.accept_dad=0

old_conf() { cat >"$work/radvd-old.conf" <<CONF
interface $BASE { AdvSendAdvert on; MinRtrAdvInterval 200; MaxRtrAdvInterval 600; AdvDefaultLifetime 1800;
  prefix fd77::/64 { AdvOnLink on; AdvAutonomous on; }; };
CONF
}
new_conf() { cat >"$work/radvd-new.conf" <<CONF
interface hav6_$VRID { AdvSendAdvert on; MinRtrAdvInterval 200; MaxRtrAdvInterval 600; AdvDefaultLifetime 1800;
  AdvRASrcAddress { fe80::1; }; prefix fd77::/64 { AdvOnLink on; AdvAutonomous on; }; };
CONF
}
ll_ready() { local o; o=$(N r ip -6 addr show dev $BASE scope link 2>/dev/null) || return 1; [[ -n $o && $o != *tentative* ]]; }
client_default() { N c ip -6 route show default 2>/dev/null | head -1; }
echo -e "run\tmax_gap_s\tper_destination_gaps_s\tfe80_1_learned_after_s\tdefaults_after" >"$OUT/move-$MODE.tsv"
for run in $(seq 1 "$RUNS"); do
    # reset the router: no identity, old state
    for p in $(cat "$work/bg.pids" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done; : >"$work/bg.pids"
    N r ip link del hav4_$VRID 2>/dev/null || true; N r ip link del hav6_$VRID 2>/dev/null || true
    N r ip addr flush dev $BASE scope global 2>/dev/null || true; ip -n r addr add 10.77.0.2/24 dev $BASE
    N r tc qdisc del dev $BASE clsact 2>/dev/null || true; N r nft delete table inet patronus_ha_guard 2>/dev/null || true
    N c ip -6 route flush default 2>/dev/null || true; N c ip -6 addr flush dev $BASE scope global 2>/dev/null || true
    old_conf; new_conf
    wait_for 10 ll_ready || fail "no link-local"
    bgp N r radvd -n -u root -C "$work/radvd-old.conf" -p "$work/radvd-old.pid" >"$work/radvd-old.log" 2>&1
    echo $(cat "$work/bg.pids" | tail -1) >"$work/old.pid"
    have_ll_default() { [[ $(client_default) == *fe80::* ]]; }
    wait_for 15 have_ll_default || fail "client got no default route from the old router"
    before=$(client_default)
    # the client has been up for a while on the old router: its neighbour entry for the old router is REACHABLE; make the
    # run realistic by waiting a few seconds, then start the probes
    sleep 3
    for i in 1 2 3 4 5 6; do d=$(echo $DESTS | cut -d' ' -f$i); bgp N c ping -6 -i 0.02 -c 700 -W 1 -D $d >"$work/ping-$i.log" 2>&1; done
    sleep 2
    # ---- the move: t0 ----
    t0=$(date +%s.%N)
    "$PAT" ha-identity notify-script --vrid $VRID >"$work/notify"
    [[ $MODE == no-ra-now ]] && sed -i '/ra-now/d' "$work/notify"
    chmod 755 "$work/notify"
    "$PAT" ha-identity render --base $BASE --vrid $VRID --priority 200 --advert-ms 150 --vip 10.77.0.1/24 --vip fd77::1/64 \
        --router-id solo --notify-script "$work/notify" >"$work/ka.conf"
    kill -TERM "$(cat "$work/old.pid")" 2>/dev/null || true       # radvd's goodbye: an RA with router lifetime 0
    N r "$PAT" ha-identity prepare --base $BASE --vrid $VRID
    bgp N r keepalived -n -l -P -f "$work/ka.conf" -p "$work/ka.pid" -r "$work/ka.vrrp" -b "$work/ka.bfd" -c "$work/ka.chk" >"$work/ka.log" 2>&1
    has_hav6() { N r test -e /sys/class/net/hav6_$VRID; }
    wait_for 10 has_hav6 || fail "hav6_$VRID not created"
    bgp N r radvd -n -u root -C "$work/radvd-new.conf" -p "$work/radvd-new.pid" >"$work/radvd-new.log" 2>&1
    # when does the client learn the new router address (fe80::1)? polled every 50 ms for up to 30 s
    learned=""
    for ((k = 0; k < 600; k++)); do
        o=$(N c ip -6 route show default 2>/dev/null)
        if [[ $o == *"via fe80::1 "* ]]; then learned=$(python3 -c "import time; print('%.2f' % (time.time() - $t0))"); break; fi
        sleep 0.05
    done
    [[ -n $learned ]] || learned=never
    sleep $(python3 -c "print(max(0, 12 - ${learned/never/12}))")
    after=$(N c ip -6 route show default 2>/dev/null | tr '\n' ';' | sed 's/proto ra metric [0-9]* //g; s/hoplimit [0-9]* pref medium//g')
    sleep 4
    gaps=""; mx=0
    for i in 1 2 3 4 5 6; do
        g=$(python3 -I - "$work/ping-$i.log" <<'PY'
import re, sys
ts = []
for l in open(sys.argv[1]):
    m = re.match(r'\[(\d+\.\d+)\] .*icmp_seq=(\d+)', l)
    if m: ts.append(float(m.group(1)))
gap = max((b - a for a, b in zip(ts, ts[1:])), default=99)
print("%.2f" % gap)
PY
)
        gaps="$gaps $g"; mx=$(python3 -c "print(max($mx, $g))")
    done
    echo -e "$run\t$mx\t${gaps# }\t$learned\t$after" | tee -a "$OUT/move-$MODE.tsv"
done
