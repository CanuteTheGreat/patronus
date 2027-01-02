#!/bin/bash
# Lane G, HA v2: the owner takes its virtual MACs back (pairing-faults, fault 3: "the gateway is silent for up to 20 s").
# A starved owner stops advertising for a few hundred ms, the standby (dead interval 3 x its OWN measured advert interval) becomes
# MASTER for a moment and speaks from the virtual MACs, the switch learns them on the standby's port, the standby falls back, and the
# owner, which never changed state, said nothing new: the clients' frames kept going to the standby's guard until their own neighbour
# entries expired (17 s and more). The shipped supervisor now announces again when another speaker uses the virtual MACs.
#   control: without the supervisor some of the stalls leave the gateway silent for more than 3 s (the bug is real here)
#   fix:     with the supervisor no stall does, the silence stays at design 5.2 (2 s) and below
# (The control forces the bad order; see run_trials.) Real keepalived, real radvd (RAs every 200 to 600 ms so that they do not heal it by accident), a kernel client, namespaces.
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
    "$PAT" ha-identity notify-script --vrid $VRID >"$work/notify-$m"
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
start_member() { wait_for 10 ll_ready "$1" || fail "$1: no usable link-local on $BASE (DAD did not finish)"; PATRONUS_HA_STATE="$work/state-$1" N "$1" keepalived -n -l -P -f "$work/ka-$1.conf" -p "$work/ka-$1.pid" -r "$work/ka-$1.vrrp" -b "$work/ka-$1.bfd" -c "$work/ka-$1.chk" >"$work/ka-$1.log" 2>&1 & }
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
WINDOW=${WINDOW:-10}; HOLD=${HOLD:-0.3}
# one round: owner a (150, 100 ms adverts), standby b (100, 220 ms: measured on its own, never synced), a is frozen until b has taken over
run_trials() { # $1 = trials, $2 = supervise (1|0); prints the number of bad trials in $work/bad
    local trials=$1 sup=$2 i bad=0 ran=0 pa kids g4 g6 end
    write_member a 150 10.77.0.3 10.77.0.2 100
    write_member b 100 10.77.0.2 10.77.0.3 220 preempt
    for m in a b; do N $m "$svc" "$PAT" ha-identity prepare --base $BASE --vrid $VRID; done
    start_member a
    wait_for 10 has_addr a 'inet 10.77.0.1/24' || fail "a not MASTER"
    start_member b; start_radvd a; start_radvd b
    wait_for 15 client_has_default || fail "client has no default route via fe80::1"
    if [[ $sup == 1 ]]; then
        for m in a b; do bg N $m "$svc" "$PAT" ha-identity supervise --vrid $VRID --pid "$work/ka-$m.pid" --vrrp-pid "$work/ka-$m.vrrp"; done
    fi
    sleep 4
    for i in $(seq 1 "$trials"); do
        N c ping -c1 -W1 10.77.0.1 >/dev/null || true; N c ping -6 -c1 -W1 "fe80::1%$BASE" >/dev/null || true
        end=$(( $(date +%s) + WINDOW ))
        bg N c ping -D -O -n -i 0.05 -c $(( WINDOW * 20 )) 10.77.0.1 >"$work/p4" 2>&1
        bg N c ping -D -O -n -i 0.05 -c $(( WINDOW * 20 )) "fe80::1%$BASE" >"$work/p6" 2>&1
        sleep 2
        pa=$(cat "$work/ka-a.pid"); kids=$(pgrep -P "$pa" | tr '\n' ' ')
        # The bad order is forced, not hoped for: a stays frozen until b has really taken the address (so b speaks from the virtual
        # MACs and the switch learns them on b's port), is held there for HOLD s, and only then continues (b falls back, a says nothing new).
        # A fixed stall was too short for b's dead interval in some trials (no takeover, no fault), and the control went red by chance.
        kill -STOP $pa $kids
        if ! wait_for 5 has_addr b 'inet 10.77.0.1/24'; then kill -CONT $pa $kids; fail "trial $i: b did not take the address while a was frozen"; fi
        sleep "$HOLD"; kill -CONT $pa $kids
        sleep "$WINDOW"
        g4=$(gaps "$work/p4" $end); g6=$(gaps "$work/p6" $end)
        echo "  trial $i (supervisor $sup): longest silence v4 ${g4}s v6 ${g6}s"
        awk -v a="$g4" -v b="$g6" 'BEGIN{exit !(a>3||b>3)}' && bad=$((bad+1))
        ran=$i
        # the control only has to SHOW the fault once: the takeover is forced, but whether the client is then silent for more than 3 s
        # still depends on where its router advertisements fall (about every second trial), so it goes on until it has seen one
        if [[ $sup == 0 && $bad -ge 1 ]]; then break; fi
        sleep 3
    done
    echo "$bad" >"$work/bad"; echo "$ran" >"$work/ran"
    stop_all
}
TRIALS=${TRIALS:-8}; CTRIALS=${CTRIALS:-40}
echo "=== control: no supervisor"
run_trials "$CTRIALS" 0
cbad=$(cat "$work/bad"); cran=$(cat "$work/ran")
[[ $cbad -ge 1 ]] || fail "control: none of $CTRIALS forced stalls silenced the gateway for more than 3 s, so the fix proves nothing"
ok "control: $cbad of $cran forced stalls left the gateway silent for more than 3 s (the bug is real)"
echo "=== fix: with the supervisor"
run_trials "$TRIALS" 1
fbad=$(cat "$work/bad")
[[ $fbad -eq 0 ]] || fail "with the supervisor $fbad of $TRIALS stalls still left the gateway silent for more than 3 s"
ok "with the supervisor no stall left the gateway silent for more than 3 s ($TRIALS trials)"
echo "PASS lane-g-ha-reclaim"
