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
#   idle     nothing injected for IDLE_S seconds (default 120): counts role changes (false takeovers); use with LOAD=N;
#            also records the CPU time (utime+stime from /proc) of keepalived (parent + vrrp child) and ha-gate of both members
#   stall    the owner's keepalived (parent + vrrp child) is SIGSTOPped for STALL_MS ms (a list is fine: "100 200 400"), RUNS times
#            per length, then continued; a takeover by the other member is a false takeover; after a takeover the pair is restarted.
#            A cell whose first 5 bursts all took over is closed as saturated. Ping traffic is off in this mode.
#
# Double owner (owners_max column, all modes but idle/stall): the nft counter of `ether saddr @owner counter accept` in both members' gate
# egress table (patronus_ha_gate/tx) is sampled every 100 ms from the fault to the end of the settle window. A member that still forwards
# frames from the shared MAC in a window after the first window in which the other one did is a double owner (owners_max=2). The status
# files are not used for this (they go stale when a process is stopped or killed). OUTDIR/MODE-ADVERT.own holds the raw samples of the last run.
#
# Env: LOAD=N busy loops (run by the caller under `taskset -c 6,7`; this script never loads a host by itself), IDLE_S, PATRONUS, GATE,
#   GATE_ARGS (extra key=value for the gate), NO_NEIGH, DEBUG, PING_I (ping interval, default 0.02), KEEP_PING=1 (keep the ping logs),
#   CG_PCT_A=N  member a (the first owner) runs in a cgroup with cpu.max = N % of one CPU (needs a writable cgroup2 with the cpu
#               controller, e.g. a container with `mount -o remount,rw /sys/fs/cgroup`), CG_PERIOD_US (default 100000),
#   CPU_A / CPU_B  taskset list for the members' processes (e.g. 6 and 7).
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
CGDIR=""
cleanup() {
    local p
    for p in $(cat "${work:?}/bg.pids" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done
    if [[ -n $CGDIR ]]; then
        for p in $(cat "$CGDIR/cgroup.procs" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done
        sleep 0.2
        rmdir "$CGDIR" 2>/dev/null || true
    fi
    rm -rf "${work:?}"
}
trap cleanup EXIT
if [[ -n ${CG_PCT_A:-} ]]; then
    CGDIR=/sys/fs/cgroup/series-$MODE-$ADVERT-$RANDOM$RANDOM   # not $$: it is 1 in the pid namespace, two instances shared (and rmdir-ed) one cgroup
    mkdir "$CGDIR" || fail "cannot create $CGDIR (cgroup2 not writable?)"
    echo "$((CG_PCT_A * ${CG_PERIOD_US:-100000} / 100)) ${CG_PERIOD_US:-100000}" >"$CGDIR/cpu.max" || fail "cpu.max not writable (cpu controller not enabled?)"
fi
# prefix command of a member's processes: onto its CPU. (The quota cgroup cannot be entered from inside `ip netns exec`: it remounts /sys and
# /sys/fs/cgroup is gone there, so a's processes are moved by cg_attach from the outside after they started.)
mprefix() { # m  -> words
    local m=$1 cpu=""
    [[ $m == a ]] && cpu=${CPU_A:-} || cpu=${CPU_B:-}
    if [[ -n $cpu ]]; then printf '%s\n' taskset -c "$cpu"; fi
}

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
    "$PAT" ha-identity notify-script --vrid $VRID >"$work/notify-$m.real"
    chmod 755 "$work/notify-$m.real"
    # member-tagged role log (the product's own log has no member name)
    printf '#!/bin/sh\necho "$(date +%%s.%%N) %s $1" >>%s/roles.log\nexec %s/notify-%s.real "$@"\n' "$m" "$work" "$work" "$m" >"$work/notify-$m"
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
# frames the gate let through for the shared MAC (the `ether saddr @owner counter accept` rule), per member; empty if the table is gone
gate_cnt() { N "$1" nft list chain netdev patronus_ha_gate tx 2>/dev/null | awk '/ether saddr @owner/ { for (i = 1; i <= NF; i++) if ($i == "packets") { print $(i + 1); exit } }'; }
own_sampler() { # outfile: "epoch count_a count_b" every ~100 ms until killed
    local ca cb
    while :; do
        ca=$(gate_cnt a); cb=$(gate_cnt b)
        echo "$(date +%s.%N) ${ca:--} ${cb:--}"
        sleep 0.1
    done >"$1"
}
# owners_of FILE -> "maxowners overlap_windows note": 2 owners if a member forwards in a window after the first window the other did
owners_of() { python3 - "$1" <<'PY'
import sys
rows=[]
for l in open(sys.argv[1]):
    f=l.split()
    if len(f)==3: rows.append(f)
def adv(col):
    last=None; out=[]
    for r in rows:
        v=None if r[col]=='-' else int(r[col])
        out.append(bool(v is not None and last is not None and v>last))
        if v is not None: last=v
    return out
a=adv(1); b=adv(2)
n=len(rows)
fa=next((i for i in range(n) if a[i]),None); fb=next((i for i in range(n) if b[i]),None)
same=sum(1 for i in range(n) if a[i] and b[i])
late=0
if fa is not None and fb is not None:
    first=min(fa,fb)
    # the member that started later must be the only one forwarding after the first window of the later one,
    # unless the other one was already the only one before it and stops: a "late" window = a window after the later
    # member's first window in which the earlier member still forwards
    later_first=max(fa,fb); earlier=a if fa<fb else b
    late=sum(1 for i in range(later_first+1,n) if earlier[i])
print(2 if late>0 else 1, same, "samples=%d fwd_a=%d fwd_b=%d late=%d"%(n,sum(a),sum(b),late))
PY
}
# CPU time (clock ticks, utime+stime) of one process from /proc; empty pid -> 0
ticks_of() { [[ -n ${1:-} && -r /proc/$1/stat ]] || { echo 0; return; }; sed 's/^.*) //' /proc/$1/stat | awk '{print $12 + $13}'; }
# on-CPU time in ns of all threads of a process (schedstat, exact; utime+stime is tick-sampled and 10 ms coarse)
ns_of() { local t n=0 v; [[ -n ${1:-} && -d /proc/$1/task ]] || { echo 0; return; }; for t in /proc/$1/task/*/schedstat; do v=$(cut -d' ' -f1 "$t" 2>/dev/null) && n=$((n + ${v:-0})); done; echo $n; }
cpu_snapshot() { # -> "a_ka a_vrrp a_gate b_ka b_vrrp b_gate" ticks, then the same six in ns
    local m out="" outns=""
    for m in a b; do
        out="$out $(ticks_of "$(cat "$work/ka-$m.pid" 2>/dev/null)") $(ticks_of "$(cat "$work/ka-$m.vrrp" 2>/dev/null)") $(ticks_of "$(cat "$work/gate-$m.pid" 2>/dev/null)")"
        outns="$outns $(ns_of "$(cat "$work/ka-$m.pid" 2>/dev/null)") $(ns_of "$(cat "$work/ka-$m.vrrp" 2>/dev/null)") $(ns_of "$(cat "$work/gate-$m.pid" 2>/dev/null)")"
    done
    echo $out $outns
}

diag() {
    echo "--- c"; N c ip -br addr; N c ip route; N c ip -6 route; N c ip neigh
    echo "--- c ping v4"; N c ping -c2 -W1 192.0.2.1 || true
    echo "--- c ping v6"; N c ping -6 -c2 -W1 fd99::1 || true
    echo "--- a"; N a ip -br addr; N a ip route; N a ip -6 route; N a nft list ruleset | head -60
    echo "--- a status"; cat "$work/ctl-a/status"
    echo "--- f"; N f ip route; N f ip -6 route; N f ip neigh
}
cg_attach() { # move member a's keepalived (parent + vrrp child), gate and radvd into the quota cgroup
    local f p
    [[ -n $CGDIR ]] || return 0
    for f in ka-a.pid ka-a.vrrp gate-a.pid radvd-a.pid; do
        p=$(cat "$work/$f" 2>/dev/null) || continue
        [[ -n $p ]] && echo "$p" >"$CGDIR/cgroup.procs" 2>/dev/null || echo "cg_attach: $f ($p) not moved" >&2
    done
    echo "cg_attach: $(wc -l <"$CGDIR/cgroup.procs") processes in $CGDIR" >&2
}
start_all_once() {
    local m
    write_member a 200 10.77.0.3 10.77.0.2
    write_member b 100 10.77.0.2 10.77.0.3
    for m in a b; do member_prepare $m; done
    for m in a b; do
        # shellcheck disable=SC2046
        mapfile -t PFX < <(mprefix $m)
        # the pid file must hold the gate's own pid: `$!` of a backgrounded function is the subshell around it (so SIGSTOP of "the gate"
        # stopped nothing and /proc accounting read the subshell); the sh wrapper writes its pid and execs into the gate
        N $m env PATRONUS_HA_GATE_CTL="$work/ctl-$m" sh -c 'echo $$ >"$0"; exec "$@"' "$work/gate-$m.pid" "${PFX[@]}" "$PAT" ha-gate $(gate_cmd $m) >"$work/gate-$m.log" 2>&1 &
        echo $! >>"$work/bg.pids"
        wait_for 5 test -s "$work/gate-$m.pid" || { startdiag; return 1; }
    done
    # keepalived 2.3.x stays in FAULT when started while the link-local of the base NIC is still tentative (DAD): wait for it
    for m in a b; do wait_for 10 bash -c "! ip -n $m -6 addr show dev $BASE tentative | grep -q inet6" || { startdiag; return 1; }; done
    mapfile -t PFX < <(mprefix a)
    N a env PATRONUS_HA_GATE_CTL="$work/ctl-a" "${PFX[@]}" keepalived -n -l -P -f "$work/ka-a.conf" -p "$work/ka-a.pid" -r "$work/ka-a.vrrp" -b "$work/ka-a.bfd" -c "$work/ka-a.chk" >"$work/ka-a.log" 2>&1 &
    wait_for 15 has_addr a 'inet 10.77.0.1/24' || { startdiag; return 1; }
    mapfile -t PFX < <(mprefix b)
    N b env PATRONUS_HA_GATE_CTL="$work/ctl-b" "${PFX[@]}" keepalived -n -l -P -f "$work/ka-b.conf" -p "$work/ka-b.pid" -r "$work/ka-b.vrrp" -b "$work/ka-b.bfd" -c "$work/ka-b.chk" >"$work/ka-b.log" 2>&1 &
    for m in a b; do
        wait_for 10 bash -c "ip -n $m link show hav6_$VRID >/dev/null 2>&1" || { startdiag; return 1; }
        mapfile -t PFX < <(mprefix $m)
        N $m "${PFX[@]}" radvd -n -u root -C "$work/radvd-$m.conf" -p "$work/radvd-$m.pid" >"$work/radvd-$m.log" 2>&1 &
    done
    wait_for 30 gate_open a || { startdiag; return 1; }
    cg_attach
    wait_for 15 client_default || { startdiag; return 1; }
    wait_for 15 bash -c "ip netns exec c ping -c1 -W1 192.0.2.1 >/dev/null 2>&1 && ip netns exec c ping -6 -c1 -W1 fd99::1 >/dev/null 2>&1" || { diag >>"$OUT/$MODE-$ADVERT.diag" 2>&1; startdiag; return 1; }
}
STARTFAILS=0
# a's gate stays in "listen" for 30 s in about 1 of 15 starts under load (seen: epoch 0, opens 0, fresh state): keep the evidence, restart the pair
startdiag() {
    local d="$OUT/$MODE-$ADVERT.startfail.$((STARTFAILS + 1))" m
    {
        for m in a b; do echo "--- gate-$m.log"; cat "$work/gate-$m.log"; echo "--- ctl-$m/status"; cat "$work/ctl-$m/status"; echo "--- nft $m"; N $m nft list ruleset; echo "--- link $m"; ip -n $m -br link; done
        echo "--- ka-a"; cat "$work/ka-a.log"; echo "--- roles"; cat "$work/roles.log"
        # is the modem heard? (the gate opens only if the NIC received something since its last tick, and the listen phase needs silence)
        echo "--- a wan0 rx_packets now / +2 s"; N a cat /sys/class/net/wan0/statistics/rx_packets; sleep 2; N a cat /sys/class/net/wan0/statistics/rx_packets
        echo "--- a wan0 3 s of frames"; N a timeout 3 tcpdump -eni wan0 -c 40 2>&1 | cut -c1-200
        echo "--- modem side: radvd-f alive? f0 3 s of frames; bridge ports/mdb"
        kill -0 "$(cat "$work/radvd-f.pid" 2>/dev/null)" 2>&1 && echo "radvd-f alive" || echo "radvd-f DEAD"
        cat "$work/radvd-f.log" | tail -5
        N f timeout 3 tcpdump -eni f0 -c 10 2>&1 | cut -c1-160
        bridge -d link show 2>&1 | grep -E "w-|master" | cut -c1-200; bridge mdb show 2>&1 | head; ip -d link show farbr | grep -o "mcast_snooping [0-9]\|multicast_snooping [0-9]"
        echo "--- ctl-a"; ls -l "$work/ctl-a"; head -c 200 "$work"/ctl-a/want "$work"/ctl-a/fault "$work"/ctl-a/provider 2>&1
        echo "--- status after"; cat "$work/ctl-a/status"; cat "$work/gate-a.log"
    } >"$d" 2>&1 || true
}
start_all() {
    local t
    for t in 1 2 3; do
        start_all_once && return 0
        STARTFAILS=$((STARTFAILS + 1))
        stop_all
    done
    fail "pair did not start in 3 tries"
}
stop_all() {
    local f p
    for f in "$work"/ka-?.pid "$work"/radvd-[ab].pid "$work"/gate-?.pid; do
        [[ -s $f ]] || continue
        p=$(cat "$f")
        kill -CONT "$p" 2>/dev/null || true
        kill -TERM "$p" 2>/dev/null || true
    done
    sleep 1.2
    for f in "$work"/ka-?.pid "$work"/ka-?.vrrp "$work"/radvd-[ab].pid "$work"/gate-?.pid; do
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
        # kill and pause take the sync link down and nothing brought it up again: a's gate then sat in "listen" in about 1 of 5 later starts
        ip -n $m link set sy0 up 2>/dev/null || true
    done
    N c ip -6 route flush default 2>/dev/null || true
    # each run is a fresh boot of the pair: the gate's persisted state (owner marker, takeover damping 60 s doubling to 15 min) must not
    # carry over, else from about the 7th run on a's gate sits in "listen" for minutes ("a's WAN gate never opened")
    rm -f "$work"/state-a "$work"/state-b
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
now_ms() { python3 -c "import time;print(int(time.monotonic()*1000))"; }
stall_main() {
    echo -e "stall_ms\tburst\tactual_ms\toutcome\tnote" >"$result"
    local dur n done_n took first5 up=0 rl t1 t2 act
    for dur in ${STALL_MS:-100 200 300 400 500 600 800}; do
        done_n=0; took=0; first5=0; n=0
        while ((done_n < RUNS)); do
            if ((!up)); then start_all; sleep 3; up=1; fi
            n=$((n + 1))
            local base; base=$(grep -c . "$work/roles.log" 2>/dev/null || echo 0)
            local KA VR
            KA=$(cat "$work/ka-a.pid"); VR=$(cat "$work/ka-a.vrrp" 2>/dev/null || true)
            t1=$(now_ms)
            kill -STOP "$KA" ${VR:+"$VR"}
            sleep "$(printf '%d.%03d' $((dur / 1000)) $((dur % 1000)))"
            kill -CONT "$KA" ${VR:+"$VR"}
            t2=$(now_ms); act=$((t2 - t1))
            sleep 2.5
            # a takeover = member b reports master after the burst
            if tail -n +"$((base + 1))" "$work/roles.log" 2>/dev/null | grep -q ' b master'; then
                echo -e "$dur\t$n\t$act\ttakeover\t$(tail -n +"$((base + 1))" "$work/roles.log" | tr '\n' ';')" | tee -a "$result"
                took=$((took + 1)); done_n=$((done_n + 1)); stop_all; up=0
                ((n <= 5)) && first5=$((first5 + 1))
                if ((n == 5 && first5 == 5)); then echo -e "$dur\t-\t-\tsaturated (first 5 bursts all took over, cell closed)\t" | tee -a "$result"; break; fi
            else
                echo -e "$dur\t$n\t$act\tok\t" | tee -a "$result"
                done_n=$((done_n + 1))
            fi
        done
        echo "cell stall=${dur}ms advert=${ADVERT}ms: $took takeovers in $done_n bursts" >&2
    done
    ((up)) && stop_all
    return 0
}
if [[ $MODE == stall ]]; then stall_main; exit 0; fi
if [[ $MODE == startonly ]]; then # RUNS starts of the pair, nothing injected: counts failed starts
    for ((run = 1; run <= RUNS; run++)); do start_all; echo "start $run ok, failures so far $STARTFAILS" | tee -a "$result"; sleep 1; stop_all; done
    exit 0
fi
echo -e "run\tv4_gap_s\tv6_gap_s\tredirects\trole_changes\towners_max\tnote" >"$result"
for ((run = 1; run <= RUNS; run++)); do
    : >"$work/roles.log"
    start_all
    sleep 4
    N c tcpdump -ni $BASE -l "icmp6 and ip6[40]==137" >"$work/redirects" 2>&1 &
    td=$!
    echo $td >>"$work/bg.pids"
    changes0=$(grep -c . /run/patronus/ha-v2-notify.log 2>/dev/null || echo 0)
    N c ping -D -i "${PING_I:-0.02}" 192.0.2.1 >"$work/p4" 2>&1 &
    p4=$!
    N c ping -6 -D -i "${PING_I:-0.02}" fd99::1 >"$work/p6" 2>&1 &
    p6=$!
    echo "$p4 $p6" >>"$work/bg.pids"
    # (not in idle: ~20 nft dumps per second would be the biggest load of a quiet pair, and nft commits of all netns share one kernel mutex)
    smp=""
    if [[ $MODE != idle ]]; then
        own_sampler "$work/own.samples" &
        smp=$!
        echo $smp >>"$work/bg.pids"
    fi
    cpu0=$(cpu_snapshot)
    mono0=$(python3 -c "import time;print(time.monotonic())")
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
        cpu1=$(cpu_snapshot)
        mono1=$(python3 -c "import time;print(time.monotonic())")
        [[ -s $OUT/$MODE-$ADVERT.cpu.tsv ]] || echo -e "run\twindow_s\ta_ka\ta_vrrp\ta_gate\tb_ka\tb_vrrp\tb_gate\tns_a_ka\tns_a_vrrp\tns_a_gate\tns_b_ka\tns_b_vrrp\tns_b_gate\t(first six: utime+stime clock ticks, CLK_TCK=$(getconf CLK_TCK); last six: schedstat on-CPU ns; deltas over the window)" >"$OUT/$MODE-$ADVERT.cpu.tsv"
        python3 - "$run" "$mono0" "$mono1" "$cpu0" "$cpu1" >>"$OUT/$MODE-$ADVERT.cpu.tsv" <<'PY'
import sys
r,m0,m1,c0,c1=sys.argv[1:6]
d=[int(b)-int(a) for a,b in zip(c0.split(),c1.split())]
print("\t".join([r,"%.1f"%(float(m1)-float(m0))]+[str(x) for x in d]))
PY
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
    fi
    [[ -z $smp ]] || kill "$smp" 2>/dev/null || true
    if [[ $MODE != idle ]]; then
        read -r maxown ovl detail < <(owners_of "$work/own.samples")
        [[ $maxown -le 1 ]] || note="$note;TWO owners (counters: $detail, same-window=$ovl)"
        cp "$work/own.samples" "$OUT/$MODE-$ADVERT.own"
    fi
    cp "$work/roles.log" "$OUT/$MODE-$ADVERT.roles.$run" 2>/dev/null || true
    [[ -z $CGDIR ]] || cp "$CGDIR/cpu.stat" "$OUT/$MODE-$ADVERT.cgstat.$run" 2>/dev/null || true
    for m in a b; do cp "$work/gate-$m.log" "$OUT/$MODE-$ADVERT.gate-$m.$run" 2>/dev/null || true; done
    kill "$p4" "$p6" "$td" 2>/dev/null || true
    sleep 0.3
    if [[ -n ${KEEP_PING:-} ]]; then cp "$work/p4" "$OUT/$MODE-$ADVERT.p4.$run"; cp "$work/p6" "$OUT/$MODE-$ADVERT.p6.$run"; fi
    g4=$(gap_of "$work/p4" "$t0")
    g6=$(gap_of "$work/p6" "$t0")
    if [[ $MODE == idle ]]; then
        # every ping gap over 0.5 s in an idle window is a client-visible blip, role change or not: "t=<s after first reply>:<gap s>"
        for f in p4 p6; do
            note="$note;$f:$(python3 - "$work/$f" <<'PY'
import re,sys
ts=[float(m.group(1)) for l in open(sys.argv[1]) for m in [re.match(r'\[(\d+\.\d+)\] .*icmp_seq=\d+',l)] if m]
print(",".join("t=%.1f:%.2f"%(b-ts[0],b-a) for a,b in zip(ts,ts[1:]) if b-a>0.5) or "-")
PY
)"
        done
    fi
    red=$(grep -c redirect "$work/redirects" || true)
    changes1=$(grep -c . /run/patronus/ha-v2-notify.log 2>/dev/null || echo 0)
    note="$note;startfails=$STARTFAILS;host_cpu_psi_avg10=$(awk '/^some/{print $2}' /proc/pressure/cpu 2>/dev/null | cut -d= -f2)"
    echo -e "$run\t$g4\t$g6\t$red\t$((changes1 - changes0))\t$maxown\t$note" | tee -a "$result"
    if [[ -n ${DEBUG:-} ]]; then
        echo "t0=$t0 t0_mono_ms=$t0m"; echo "--- gate b"; cat "$work/gate-b.log"; echo "--- ka b"; cat "$work/ka-b.log"; echo "--- notify"; cat /run/patronus/ha-v2-notify.log
    fi
    stop_all
done
