#!/bin/bash
# Lane G, HA v2: after a planned hand-over the new owner puts the virtual MAC back on its switch port (pairing-faults, fault 3 again:
# "after the hand-over the gateway is silent for up to 20 s; find what is waited for").
# The new owner sends a gratuitous ARP request for its address; the old owner, which still has the address for a few milliseconds,
# answers it from the virtual MAC. That reply is addressed to the same MAC: the switch learns the MAC on the OLD owner's port from its
# source, finds the destination on the same port and drops it. Nobody sees it, the clients' unicast frames go to the old owner's guard,
# and the silence lasts until the clients' own ARP probes give up and fall back to broadcast (15 to 50 s measured on the VM lab).
# The lane has the client send that stolen frame (source and destination the virtual MAC) right after the take-over.
#   control: without the supervisor the gateway stays silent for more than 3 s
#   fix:     with it the new owner announces again 0.2 s and 1.2 s after it took over: the silence stays below 3 s
# Real keepalived (planned hand-over as ha_maint does it: the owner advertises priority 1), real radvd, a kernel client, namespaces.
set -euo pipefail
if [[ ${1:-} != inside ]]; then
    exec unshare --mount --net --pid --fork --mount-proc bash "$0" inside
fi
mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/patronus
work=$(mktemp -d)
cleanup() {
    local f
    for f in "${work:?}"/*.pid "${work:?}"/*.vrrp; do
        if [[ -s $f ]]; then kill -KILL "$(cat "$f")" 2>/dev/null || true; fi
    done
    for f in $(cat "${work:?}/bg.pids" 2>/dev/null); do kill "$f" 2>/dev/null || true; done
    rm -rf "${work:?}"
}
trap cleanup EXIT
PAT=${PATRONUS:-}
if [[ -z $PAT ]]; then
    for c in /t/patronus ./target/debug/patronus-cli ./patronus; do [[ -x $c ]] && PAT=$c && break; done
fi
[[ -x $PAT ]] || { echo "FAIL: no patronus binary (set PATRONUS)"; exit 1; }
mkdir -p /usr/local/bin
ln -sf "$(readlink -f "$PAT")" /usr/local/bin/patronus
for t in keepalived radvd tc ip nft tcpdump; do command -v $t >/dev/null || { echo "FAIL: $t missing"; exit 1; }; done

VRID=51
BASE=lan0
VMAC4=00:00:5e:00:01:33
VMAC6=00:00:5e:00:02:33
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
wait_for() { local n=$(($1 * 10)); shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 0.1; done; return 1; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
bg() { "$@" & echo $! >>"${work:?}/bg.pids"; }
# The shipped units run `patronus ha-identity` as an unprivileged account with exactly CAP_NET_ADMIN, CAP_NET_RAW and CAP_KILL
# (PRIVILEGES.md). The lane runs prepare and the supervisor the same way, so a step that secretly needs root turns it red.
SVC_UID=65534
CAPS=net_admin,net_raw,kill
C=${CAPS//,/,+}
cat >"${work:?}/svc" <<EOS
#!/bin/sh
exec setpriv --reuid=$SVC_UID --regid=$SVC_UID --clear-groups --bounding-set=-all,+$C --inh-caps=-all,+$C --ambient-caps=+$C --no-new-privs -- "\$@"
EOS
chmod 755 "${work:?}/svc"
svc="$work/svc"
chown $SVC_UID:$SVC_UID /run/patronus
chmod 755 "$work"

ip link add name lanbr type bridge
ip link set lanbr up
for m in a b c f; do ip netns add $m; ip -n $m link set lo up; done
for m in a b c; do
    ip link add p-$m type veth peer name $BASE netns $m
    ip link set p-$m master lanbr up
    ip -n $m link set $BASE up
done
ip -n a addr add 10.77.0.2/24 dev $BASE
ip -n b addr add 10.77.0.3/24 dev $BASE
ip -n c addr add 10.77.0.50/24 dev $BASE
# a far side behind member b only (so a frame that b FORWARDS has somewhere to go)
ip link add far0 netns b type veth peer name f0 netns f
ip -n b link set far0 up
ip -n f link set f0 up
ip -n b addr add 10.99.0.1/24 dev far0
ip -n b addr add fd99::1/64 dev far0 nodad
ip -n f addr add 10.99.0.9/24 dev f0
ip -n f addr add fd99::9/64 dev f0 nodad
ip -n f route add 10.77.0.0/24 via 10.99.0.1
ip -n f -6 route add default via fd99::1
N f sysctl -qw net.ipv6.conf.all.accept_ra=0
N c sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.$BASE.accept_ra=1 net.ipv6.conf.$BASE.accept_ra_defrtr=1 net.ipv6.conf.$BASE.accept_dad=0

write_member() { # MEMBER PRIORITY PEER OWN
    local m=$1
    "$PAT" ha-identity notify-script --vrid $VRID --vip 10.77.0.1/24 --vip fd77::1/64 >"$work/notify-$m"
    chmod 755 "$work/notify-$m"
    "$PAT" ha-identity render --base $BASE --vrid $VRID --priority "$2" --advert-ms ${5:-100} --vip 10.77.0.1/24 --vip fd77::1/64 \
        --unicast-src "$4" --unicast-peer "$3" --router-id "m-$m" $([[ ${6:-} == preempt ]] || echo --no-preempt) --notify-script "$work/notify-$m" >"$work/ka-$m.conf"
    cat >"$work/radvd-$m.conf" <<CONF
interface hav6_$VRID {
    AdvSendAdvert on; MinRtrAdvInterval ${RAMIN:-3}; MaxRtrAdvInterval ${RAMAX:-4}; AdvDefaultLifetime 1800;
    AdvRASrcAddress { fe80::1; };
    prefix fd77::/64 { AdvOnLink on; AdvAutonomous on; };
};
CONF
}
has_addr() { local o; o=$(N "$1" ip addr show 2>/dev/null) || return 1; grep -q "$2" <<<"$o"; }
has_link() { local o; o=$(N "$1" ip link show "$2" 2>/dev/null) || return 1; [[ -n $o ]]; }
no_link() { ! has_link "$@"; }
client_has_default() { local o; o=$(N c ip -6 route show default 2>/dev/null) || return 1; grep -q 'via fe80::1 ' <<<"$o"; }
owner_count() {
    local n=0 m
    for m in a b; do if has_addr $m 'inet 10.77.0.1/24'; then n=$((n + 1)); fi; done
    echo $n
}
# keepalived 2.3.4 (the CI image) enters FAULT for good when it starts while the only link-local is still tentative
ll_ready() { local o; o=$(N "$1" ip -6 addr show dev $BASE scope link 2>/dev/null) || return 1; [[ -n $o && $o != *tentative* ]]; }
# The two members are two machines in real life; here they share one /run. The notify script serialises on /run/patronus/ha-notify.lock and a run
# whose start time is older than the last applied one does nothing ("superseded"): with a shared file the standby's BACKUP notify (started a
# few ms later than the new owner's MASTER one, the other way round in about one hand-over in three on a busy box) superseded the MASTER run, the
# guard's `master` set stayed empty and the new owner dropped everything for the rest of the trial (CI: "silent for 42.8 s", passes on rerun).
# Each member's keepalived (and so its notify runs) gets its own /run/patronus and /run/patronus-ha in a private mount namespace.
member_run() { # MEMBER CMD...
    local m=$1 rp="${work:?}/rp-$1"
    shift
    mkdir -p "$rp/patronus" "$rp/ha"
    chmod 755 "$rp" "$rp/patronus" "$rp/ha"
    chown $SVC_UID:$SVC_UID "$rp/patronus"
    N "$m" unshare --mount bash -c 'mount --make-rprivate / && mount --bind "$1" /run/patronus && mount --bind "$2" /run/patronus-ha && shift 2 && exec "$@"' _ "$rp/patronus" "$rp/ha" "$@"
}
start_member() { wait_for 10 ll_ready "$1" || fail "$1: no usable link-local on $BASE (DAD did not finish)"; PATRONUS_HA_STATE="$work/state-$1" member_run "$1" keepalived -n -l -P -f "$work/ka-$1.conf" -p "$work/ka-$1.pid" -r "$work/ka-$1.vrrp" -b "$work/ka-$1.bfd" -c "$work/ka-$1.chk" >"$work/ka-$1.log" 2>&1 & }
start_radvd() {
    wait_for 10 has_link "$1" hav6_$VRID || fail "$1: no hav6_$VRID"
    N "$1" radvd -n -u root -C "$work/radvd-$1.conf" -p "$work/radvd-$1.pid" >"$work/radvd-$1.log" 2>&1 &
}
guard_dump() {
    local o
    # the chain's rules (the counter changes by itself; the master set's elements are the one thing a role change moves)
    o=$(N "$1" nft list chain inet patronus_ha_guard pre 2>/dev/null) || return 0
    grep -v packets <<<"$o" | sha256sum | cut -d' ' -f1
}
kill_pidfile() { # SIGNAL FILE
    if [[ -s $2 ]]; then kill "-$1" "$(cat "$2")" 2>/dev/null || true; fi
}
stop_all() {
    local f m l
    for f in ka-a ka-b radvd-a radvd-b; do kill_pidfile TERM "${work:?}/$f.pid"; done
    sleep 1.5
    for f in ka-a ka-b radvd-a radvd-b; do kill_pidfile KILL "${work:?}/$f.pid"; rm -f "${work:?}/$f.pid"; done
    rm -f "${work:?}/ka-a.vrrp" "${work:?}/ka-b.vrrp"
    for m in a b; do
        for l in hav4_$VRID hav6_$VRID; do N $m ip link del $l 2>/dev/null || true; done
        N $m tc qdisc del dev $BASE clsact 2>/dev/null || true
        N $m nft delete table inet patronus_ha_guard 2>/dev/null || true
    done
    N c ip -6 route flush default 2>/dev/null || true
    N c ip neigh flush dev $BASE || true
    bridge fdb del $VMAC4 dev p-b master 2>/dev/null || true
    bridge fdb del $VMAC6 dev p-b master 2>/dev/null || true
    sleep 1
}
up_pair() {
    local m
    write_member a 200 10.77.0.3 10.77.0.2
    write_member b 100 10.77.0.2 10.77.0.3
    for m in a b; do N $m "$svc" "$PAT" ha-identity prepare --base $BASE --vrid $VRID; done
    start_member a
    wait_for 10 has_addr a 'inet 10.77.0.1/24' || { cat "$work/ka-a.log"; fail "a not MASTER"; }
    start_member b
    start_radvd a
    start_radvd b
    wait_for 15 client_has_default || fail "client has no default route via fe80::1"
}
pids() { # daemons of member $1 that must live through a role change
    cat "$work/ka-$1.pid" "$work/radvd-$1.pid"
    pgrep -P "$(cat "$work/ka-$1.pid")" 2>/dev/null || true
}


gaps() { python3 -I - "$1" "$2" <<'PY'
import re,sys
ts=[float(m.group(1)) for l in open(sys.argv[1]) if (m:=re.match(r'\[(\d+\.\d+)\].*bytes from',l))]
end=float(sys.argv[2])
g=[b-a for a,b in zip(ts,ts[1:])]
if ts: g.append(end-ts[-1])
print(round(max(g,default=999),2))
PY
}
RAMIN=200; RAMAX=600
TRIAL_S=${TRIAL_S:-75}   # priority change, the standby's preempt_delay (30 s), the take-over and 15 s after it
mkdir -p /run/patronus-ha/gate
cat >"$work/steal.py" <<PY
import socket,struct,time
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW)
s.bind(('$BASE',0))
m=bytes.fromhex('00005e0001%02x' % $VRID)
for _ in range(3):
    s.send(m+m+struct.pack('!H',0x88b5)+bytes(46))   # source and destination: the virtual MAC (what the old owner's ARP reply looks like to the switch)
    time.sleep(0.05)
PY
handover_round() { # $1 = supervise (1|0); prints the longest silence of the round in $work/sil
    local sup=$1 end g4 g6
    # state, not time: both families must answer before the hand-over starts, else the round measures a pair that never worked (CI run 73749: v6 silent
    # for 73.95 s of a 75 s window with the supervisor, v4 fine: the v6 side was not there from the start, or died at the take-over; the log could not tell which)
    wait_for 15 N c ping -c1 -W1 10.77.0.1 >/dev/null 2>&1 || fail "precondition: the client gets no IPv4 answer from 10.77.0.1 before the hand-over (supervisor $sup)"
    wait_for 15 N c ping -6 -c1 -W1 "fe80::1%$BASE" >/dev/null 2>&1 || fail "precondition: the client gets no IPv6 answer from fe80::1 before the hand-over (supervisor $sup)"
    end=$(( $(date +%s) + TRIAL_S ))
    bg N c ping -D -O -n -i 0.05 -c $(( TRIAL_S * 20 )) 10.77.0.1 >"$work/p4" 2>&1
    bg N c ping -D -O -n -i 0.05 -c $(( TRIAL_S * 20 )) "fe80::1%$BASE" >"$work/p6" 2>&1
    sleep 1
    # a is the owner (150); the planned hand-over: it advertises priority 1 (a reload), b (100, preempt after its preempt_delay) takes over
    write_member a 1 10.77.0.3 10.77.0.2 100
    kill -HUP "$(cat "$work/ka-a.pid")"
    wait_for 60 has_addr b 'inet 10.77.0.1/24' || fail "b did not take over"
    took=$(date +%s.%N)
    N c python3 "$work/steal.py"
    sleep $(( end - $(date +%s) + 1 ))
    g4=$(gaps "$work/p4" $end); g6=$(gaps "$work/p6" $end)
    # where the silence sits, relative to the take-over (so that a failure says: before it, at it, or never healed)
    for f in p4 p6; do
        python3 -I - "$work/$f" "$took" "$end" "$f" <<'PY'
import re,sys
ts=[float(m.group(1)) for l in open(sys.argv[1]) if (m:=re.match(r'\[(\d+\.\d+)\].*bytes from',l))]
took=float(sys.argv[2]); end=float(sys.argv[3])
if not ts: print("  %s: no reply at all"%sys.argv[4]); sys.exit()
g=max(((b-a,a,b) for a,b in zip(ts,ts[1:])), default=(0,ts[0],ts[0]))
tail=(end-ts[-1],ts[-1],end)
w=max(g,tail)
print("  %s: first reply %+.1f s, last reply %+.1f s, longest silence %.2f s from %+.1f s to %+.1f s (0 = the take-over)"%(sys.argv[4],ts[0]-took,ts[-1]-took,w[0],w[1]-took,w[2]-took))
PY
    done
    echo "  silence v4 ${g4}s v6 ${g6}s (supervisor $sup)"
    awk -v a="$g4" -v b="$g6" 'BEGIN{print (a>b?a:b)}' >"$work/sil"
}
run_case() { # $1 = supervise (1|0)
    local sup=$1
    write_member a 150 10.77.0.3 10.77.0.2 100
    write_member b 100 10.77.0.2 10.77.0.3 100 preempt
    for m in a b; do N $m "$svc" "$PAT" ha-identity prepare --base $BASE --vrid $VRID; done
    start_member a
    wait_for 10 has_addr a 'inet 10.77.0.1/24' || fail "a not MASTER"
    start_member b; start_radvd a; start_radvd b
    wait_for 15 client_has_default || fail "client has no default route via fe80::1"
    if [[ $sup == 1 ]]; then
        for m in a b; do bg N $m "$svc" "$PAT" ha-identity supervise --vrid $VRID --pid "$work/ka-$m.pid" --vrrp-pid "$work/ka-$m.vrrp"; done
    fi
    sleep 4
    handover_round "$sup"
    stop_all
}
echo "=== control: no supervisor"
run_case 0
c=$(cat "$work/sil")
awk -v c="$c" 'BEGIN{exit !(c>3)}' || fail "control: the gateway was silent for only ${c}s after the stolen frame, so the fix proves nothing"
ok "control: after the take-over the gateway stayed silent for ${c}s (the bug is real)"
echo "=== fix: with the supervisor"
run_case 1
f=$(cat "$work/sil")
awk -v f="$f" 'BEGIN{exit !(f<=3)}' || fail "with the supervisor the gateway was silent for ${f}s after the take-over"
ok "with the supervisor the gateway was silent for ${f}s at most after the take-over"
echo "PASS lane-g-ha-takeover"
