#!/bin/bash
# HA v2 "bench-lite": a real keepalived pair (the product's v2 config and notify script), the real WAN gate, a shared WAN identity
# (one MAC, one address on both members, egress gated), a real radvd and a kernel-RA client, all in namespaces. Hand-run, not CI
# (the VM bench of ci/habench is the full version). Measures the client's gap per fault with the product's pieces:
#
#   series.sh MODE RUNS ADVERT_MS OUTDIR          MODE = planned | kill | pause | link | idle
#
#   planned  SIGTERM of the owner's keepalived (priority 0 advert) and gate
#   kill     the owner vanishes: every process of it killed and both of its NICs down (power loss / VM kill)
#   pause    every process of the owner SIGSTOPped and both NICs down for 8 s, then resumed (VM pause)
#   link     the owner's LAN link pulled, processes alive
#   idle     nothing injected for IDLE_S seconds (default 120): counts role changes (false takeovers); use with LOAD=N
#
# Env: LOAD=N busy loops (run by the caller under `taskset -c 6,7`; this script never loads a host by itself), IDLE_S, PATRONUS, GATE.
# Output: OUTDIR/MODE-ADVERT.tsv one line per run: run v4_gap_s v6_gap_s redirects role_changes owners_max notes
set -euo pipefail
MODE=${1:?mode}
RUNS=${2:?runs}
ADVERT=${3:?advert_ms}
OUT=${4:?outdir}
if [[ ${5:-} != inside ]]; then
    exec unshare --mount --net --pid --fork --mount-proc bash "$0" "$@" inside
fi
mkdir -p "$OUT"
mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/patronus
work=$(mktemp -d)
PAT=${PATRONUS:-/usr/local/bin/pcli}
ln -sf "$PAT" /usr/local/bin/patronus
VRID=51
BASE=lan0
SHARED=02:00:00:00:00:99
fail() { echo "FAIL: $*" >&2; exit 1; }
wait_for() { local n=$(($1 * 20)); shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 0.05; done; return 1; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
bgp() { "$@" & echo $! >>"${work:?}/bg.pids"; }
cleanup() {
    local p
    for p in $(cat "${work:?}/bg.pids" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done
    rm -rf "${work:?}"
}
trap cleanup EXIT

# ---- topology (once) ----
ip link add name lanbr type bridge
ip link set lanbr up
ip link add name synbr type bridge
ip link set synbr up
ip link add name farbr type bridge
ip link set farbr up
for m in a b c f; do ip netns add $m; ip -n $m link set lo up; done
for m in a b c; do
    ip link add p-$m type veth peer name $BASE netns $m
    ip link set p-$m master lanbr up
    ip -n $m link set $BASE up
done
for m in a b; do
    ip link add s-$m type veth peer name sy0 netns $m
    ip link set s-$m master synbr up
    ip -n $m link set sy0 up
    # the WAN: the same MAC on both members, down until the gate is installed
    ip link add w-$m type veth peer name wan0 netns $m
    ip link set w-$m master farbr up
    ip -n $m link set wan0 address $SHARED
done
ip link add w-f type veth peer name f0 netns f
ip link set w-f master farbr up
ip -n f link set f0 up
ip -n a addr add 10.77.0.2/24 dev $BASE
ip -n b addr add 10.77.0.3/24 dev $BASE
ip -n c addr add 10.77.0.50/24 dev $BASE
ip -n c route add default via 10.77.0.1
ip -n a addr add 10.9.9.2/24 dev sy0
ip -n b addr add 10.9.9.3/24 dev sy0
ip -n f addr add 192.0.2.1/24 dev f0
ip -n f addr add fd99::1/64 dev f0 nodad
ip -n f -6 route add fd77::/64 via fd99::2
N f sysctl -qw net.ipv6.conf.all.forwarding=1
N c sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.$BASE.accept_ra=1 net.ipv6.conf.$BASE.accept_ra_defrtr=1 net.ipv6.conf.$BASE.accept_dad=0
printf 'series-secret-%s\n' "$$" >"$work/secret"
# the modem side: radvd on f (frames from the modem for the gate's "I can hear the modem" rule, and the v6 default for nothing else)
cat >"$work/radvd-f.conf" <<CONF
interface f0 { AdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 4; AdvDefaultLifetime 0; };
CONF
N f radvd -n -u root -C "$work/radvd-f.conf" -p "$work/radvd-f.pid" >"$work/radvd-f.log" 2>&1 &
echo $! >>"$work/bg.pids"

member_prepare() { # m
    local m=$1 i own peer
    [[ $m == a ]] && i=2 || i=3
    N $m "$PAT" ha-identity prepare --base $BASE --vrid $VRID
    # the WAN: gate table BEFORE the link comes up, then the shared address (nodad), masquerade, the private-source guard
    N $m "$PAT" ha-gate install wan0
    N $m sysctl -qw net.ipv6.conf.wan0.accept_dad=0 net.ipv6.conf.wan0.accept_ra=0
    ip -n $m addr add 192.0.2.2/24 dev wan0
    ip -n $m addr add fd99::2/64 dev wan0 nodad
    ip -n $m link set wan0 up
    N $m ip route replace default via 192.0.2.1
    if [[ -z ${NO_NEIGH:-} ]]; then
        # the adopted neighbour entries of the modem (record of the owner: its MAC for the v4 and v6 router): STALE, used at once and
        # re-confirmed. Without them the standby's ARP/ND probes are dropped by the closed gate and the entry backs off on a 1 s timer.
        fmac=$(ip -n f link show f0 | awk "/link\/ether/{print \$2}")
        N $m ip neigh replace 192.0.2.1 lladdr "$fmac" dev wan0 nud stale
        N $m ip -6 neigh replace fd99::1 lladdr "$fmac" dev wan0 nud stale
    fi
    N $m ip -6 route replace default via fd99::1
    N $m nft -f - <<NFT
table ip patronus_lab_nat {
    chain post {
        type nat hook postrouting priority 100;
        oifname "wan0" masquerade
    }
}
table inet patronus_lab_guard {
    chain post {
        type filter hook postrouting priority 300;
        oifname "wan0" ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
    }
}
NFT
}

write_member() { # m priority peer own
    local m=$1
    "$PAT" ha-identity notify-script --vrid $VRID >"$work/notify-$m"
    chmod 755 "$work/notify-$m"
    "$PAT" ha-identity render --base $BASE --vrid $VRID --priority "$2" --advert-ms "$ADVERT" --vip 10.77.0.1/24 --vip fd77::1/64 \
        --unicast-src "$4" --unicast-peer "$3" --router-id "m-$m" --no-preempt --notify-script "$work/notify-$m" >"$work/ka-$m.conf"
    cat >"$work/radvd-$m.conf" <<CONF
interface hav6_$VRID {
    AdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 4; AdvDefaultLifetime 1800;
    AdvRASrcAddress { fe80::1; };
    prefix fd77::/64 { AdvOnLink on; AdvAutonomous on; };
};
CONF
    mkdir -p "$work/ctl-$m"
    echo 0 >"$work/ctl-$m/want"
}
gate_cmd() { # m
    local m=$1 i o
    if [[ $m == a ]]; then i=2 o=3; else i=3 o=2; fi
    echo "node=$m peer=$([[ $m == a ]] && echo b || echo a) secret_file=$work/secret wan=wan0 shared_mac=$SHARED member_mac=02:00:00:00:0a:0$i ctl=$work/ctl-$m state=$work/state-$m sync_local=10.9.9.$i:7001 sync_peer=10.9.9.$o:7001 lan_local=10.77.0.$i:7002 lan_peer=10.77.0.$o:7002 ${GATE_ARGS:-}"
}
gate_open() { local s; s=$(cat "$work/ctl-$1/status" 2>/dev/null) || return 1; grep -q 'open=1' <<<"$s"; }
has_addr() { local o; o=$(N "$1" ip addr show 2>/dev/null) || return 1; grep -q "$2" <<<"$o"; }
client_default() { local o; o=$(N c ip -6 route show default 2>/dev/null) || return 1; grep -q 'via fe80::1 ' <<<"$o"; }
owners() { local n=0 m; for m in a b; do if has_addr $m 'inet 10.77.0.1/24'; then n=$((n + 1)); fi; done; echo $n; }
gate_owners() { local n=0 m; for m in a b; do if gate_open $m; then n=$((n + 1)); fi; done; echo $n; }

diag() {
    echo "--- c"; N c ip -br addr; N c ip route; N c ip -6 route; N c ip neigh
    echo "--- c ping v4"; N c ping -c2 -W1 192.0.2.1 || true
    echo "--- c ping v6"; N c ping -6 -c2 -W1 fd99::1 || true
    echo "--- a"; N a ip -br addr; N a ip route; N a ip -6 route; N a nft list ruleset | head -60
    echo "--- a status"; cat "$work/ctl-a/status"
    echo "--- f"; N f ip route; N f ip -6 route; N f ip neigh
}
start_all() {
    local m
    write_member a 200 10.77.0.3 10.77.0.2
    write_member b 100 10.77.0.2 10.77.0.3
    for m in a b; do member_prepare $m; done
    for m in a b; do
        # shellcheck disable=SC2046
        N $m env PATRONUS_HA_GATE_CTL="$work/ctl-$m" "$PAT" ha-gate $(gate_cmd $m) >"$work/gate-$m.log" 2>&1 &
        echo $! >"$work/gate-$m.pid"
        echo $! >>"$work/bg.pids"
    done
    N a env PATRONUS_HA_GATE_CTL="$work/ctl-a" keepalived -n -l -P -f "$work/ka-a.conf" -p "$work/ka-a.pid" -r "$work/ka-a.vrrp" -b "$work/ka-a.bfd" -c "$work/ka-a.chk" >"$work/ka-a.log" 2>&1 &
    wait_for 15 has_addr a 'inet 10.77.0.1/24' || { cat "$work/ka-a.log"; fail "a not MASTER"; }
    N b env PATRONUS_HA_GATE_CTL="$work/ctl-b" keepalived -n -l -P -f "$work/ka-b.conf" -p "$work/ka-b.pid" -r "$work/ka-b.vrrp" -b "$work/ka-b.bfd" -c "$work/ka-b.chk" >"$work/ka-b.log" 2>&1 &
    for m in a b; do
        wait_for 10 bash -c "ip -n $m link show hav6_$VRID >/dev/null 2>&1" || fail "$m: no hav6_$VRID"
        N $m radvd -n -u root -C "$work/radvd-$m.conf" -p "$work/radvd-$m.pid" >"$work/radvd-$m.log" 2>&1 &
    done
    wait_for 30 gate_open a || { cat "$work/gate-a.log" "$work/ctl-a/status"; fail "a's WAN gate never opened"; }
    wait_for 15 client_default || fail "client has no default route via fe80::1"
    wait_for 15 bash -c "ip netns exec c ping -c1 -W1 192.0.2.1 >/dev/null 2>&1 && ip netns exec c ping -6 -c1 -W1 fd99::1 >/dev/null 2>&1" || { diag; fail "client cannot reach the far side v4/v6 through a"; }
}
stop_all() {
    local f p
    for f in "$work"/ka-?.pid "$work"/radvd-?.pid "$work"/gate-?.pid; do
        [[ -s $f ]] || continue
        p=$(cat "$f")
        kill -CONT "$p" 2>/dev/null || true
        kill -TERM "$p" 2>/dev/null || true
    done
    sleep 1.2
    for f in "$work"/ka-?.pid "$work"/ka-?.vrrp "$work"/radvd-?.pid "$work"/gate-?.pid; do
        [[ -s $f ]] || continue
        kill -KILL "$(cat "$f")" 2>/dev/null || true
        rm -f "${f:?}"
    done
    local m l
    for m in a b; do
        for l in hav4_$VRID hav6_$VRID; do N $m ip link del $l 2>/dev/null || true; done
        N $m tc qdisc del dev $BASE clsact 2>/dev/null || true
        N $m nft flush ruleset 2>/dev/null || true
        ip -n $m addr flush dev wan0 2>/dev/null || true
        ip -n $m link set wan0 down 2>/dev/null || true
        ip -n $m link set $BASE up 2>/dev/null || true
    done
    N c ip -6 route flush default 2>/dev/null || true
    sleep 0.5
}

# gap: longest time without a reply in a `ping -D` log (seconds), 999 if no reply at all after t0
gap_of() { python3 - "$1" "$2" <<'PY'
import re,sys
t0=float(sys.argv[2]); ts=[]
for l in open(sys.argv[1]):
    m=re.match(r'\[(\d+\.\d+)\] .*icmp_seq=(\d+)',l)
    if m: ts.append(float(m.group(1)))
before=[t for t in ts if t<=t0]; after=[t for t in ts if t>t0]
if not before: print("nan"); sys.exit()
if not after: print("999"); sys.exit()
prev=before[-1]; g=0.0
for t in after:
    g=max(g,t-prev); prev=t
print("%.3f"%g)
PY
}

result="$OUT/$MODE-$ADVERT.tsv"
echo -e "run\tv4_gap_s\tv6_gap_s\tredirects\trole_changes\towners_max\tnote" >"$result"
for ((run = 1; run <= RUNS; run++)); do
    start_all
    sleep 4
    N c tcpdump -ni $BASE -l "icmp6 and ip6[40]==137" >"$work/redirects" 2>&1 &
    td=$!
    echo $td >>"$work/bg.pids"
    changes0=$(grep -c . /run/patronus/ha-v2-notify.log 2>/dev/null || echo 0)
    N c ping -D -i 0.02 192.0.2.1 >"$work/p4" 2>&1 &
    p4=$!
    N c ping -6 -D -i 0.02 fd99::1 >"$work/p6" 2>&1 &
    p6=$!
    echo "$p4 $p6" >>"$work/bg.pids"
    sleep 2
    t0=$(date +%s.%N)
    t0m=$(python3 -c "import time;print(int(time.monotonic()*1000))")
    note=""
    maxown=1
    A_KA=$(cat "$work/ka-a.pid")
    A_VR=$(cat "$work/ka-a.vrrp" 2>/dev/null || true)
    A_GA=$(cat "$work/gate-a.pid")
    A_RA=$(cat "$work/radvd-a.pid")
    case $MODE in
    planned) kill -TERM "$A_KA" "$A_GA" ;;
    kill)
        kill -KILL "$A_KA" ${A_VR:+"$A_VR"} "$A_GA" "$A_RA"
        ip -n a link set $BASE down
        ip -n a link set wan0 down
        ip -n a link set sy0 down
        ;;
    pause)
        kill -STOP "$A_KA" ${A_VR:+"$A_VR"} "$A_GA" "$A_RA"
        ip -n a link set $BASE down
        ip -n a link set wan0 down
        ip -n a link set sy0 down
        ;;
    link) ip -n a link set $BASE down ;;
    idle) sleep "${IDLE_S:-120}" ;;
    esac
    if [[ $MODE == idle ]]; then
        sleep 1
    else
        wait_for 20 gate_open b || note="b's gate never opened"
        # the other member, if frozen, comes back
        if [[ $MODE == pause ]]; then
            sleep 6
            ip -n a link set $BASE up
            ip -n a link set wan0 up
            ip -n a link set sy0 up
            kill -CONT "$A_KA" ${A_VR:+"$A_VR"} "$A_GA" "$A_RA"
        fi
        sleep 8
        [[ $(gate_owners) -le 1 ]] || { note="$note;TWO gates open"; maxown=2; }
    fi
    kill "$p4" "$p6" "$td" 2>/dev/null || true
    sleep 0.3
    g4=$(gap_of "$work/p4" "$t0")
    g6=$(gap_of "$work/p6" "$t0")
    red=$(grep -c redirect "$work/redirects" || true)
    changes1=$(grep -c . /run/patronus/ha-v2-notify.log 2>/dev/null || echo 0)
    echo -e "$run\t$g4\t$g6\t$red\t$((changes1 - changes0))\t$maxown\t$note" | tee -a "$result"
    if [[ -n ${DEBUG:-} ]]; then
        echo "t0=$t0 t0_mono_ms=$t0m"; echo "--- gate b"; cat "$work/gate-b.log"; echo "--- ka b"; cat "$work/ka-b.log"; echo "--- notify"; cat /run/patronus/ha-v2-notify.log
    fi
    stop_all
done
