#!/bin/bash
# Lane G, HA v2: every HA process of one member is frozen TOGETHER (SIGSTOP of keepalived and its children, radvd, the supervisor: what a VM pause does to them)
# and continued after a length around the detection limit (master-down = 3 x advert + skew = about 0.35 s at 100 ms). Owner b (100) and standby a (150, nopreempt; the priorities of a real pairing).
#   frozen owner:   up to the limit nothing may change; beyond it the standby takes over, and the thawed owner must give the address up:
#                   exactly one holder, the gateway silent for at most 3 s
#   frozen standby: the live owner keeps the address at every length (a BACKUP that wakes must not take it)
# Real keepalived, real radvd, the supervisor, a kernel client, namespaces.
# Result line per trial: who holds the address 6 s after the thaw, how many holders there were at any time, longest silence of the client (v4 and v6).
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
    umount "${work:?}/mnt-a" "${work:?}/mnt-b" 2>/dev/null || true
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
# The members a and b each have their OWN /run/patronus and /run/patronus-ha (two hosts in real life: the notify lock, the ownership bonus
# and the awake state must not be shared between them); c (client) and f see the common ones.
N() {
    local ns=$1; shift
    case $ns in
        a | b) nsenter --mount="${work:?}/mnt-$ns" -- ip netns exec "$ns" "$@" ;;
        *) ip netns exec "$ns" "$@" ;;
    esac
}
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
chmod 755 "$work"

ip link add name lanbr type bridge
ip link set lanbr up
for m in a b c f; do ip netns add $m; ip -n $m link set lo up; done
for m in a b; do
    : >"$work/mnt-$m"
    unshare --mount="$work/mnt-$m" --propagation private bash -c "mkdir -p /run/patronus /run/patronus-ha && mount -t tmpfs tmpfs /run/patronus && mount -t tmpfs tmpfs /run/patronus-ha && mkdir -p /run/patronus-ha/gate && chown -R $SVC_UID:$SVC_UID /run/patronus /run/patronus-ha && chmod 755 /run/patronus /run/patronus-ha"
done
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
    write_member a 150 10.77.0.3 10.77.0.2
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
WINDOW=${WINDOW:-10}; STALL=${STALL:-0.45}
# one trial: $1 = who is frozen (owner|standby), $2 = seconds
# the pid of the real supervisor process of member $1 (the pid file holds the shell that started it)
sup_pid() {
    local p
    for p in $(pgrep -f '[h]a-identity supervise'); do
        [[ $(ip netns identify "$p" 2>/dev/null) == "$1" ]] && { echo "$p"; return; }
    done
}
sigstop_trial() {
    local rem who=$1 st=$2 victim kill pids p holders first end g4 g6 t hold_a hold_b
    local own=b oth=a
    has_addr a 'inet 10.77.0.1/24' && { own=a; oth=b; }
    [[ $who == owner ]] && victim=$own || victim=$oth
    N c ping -c1 -W1 10.77.0.1 >/dev/null || true; N c ping -6 -c1 -W1 "fe80::1%$BASE" >/dev/null || true
    end=$(( $(date +%s) + WINDOW ))
    bg N c ping -D -O -n -i 0.05 -c $(( WINDOW * 20 )) 10.77.0.1 >"$work/p4" 2>&1
    bg N c ping -D -O -n -i 0.05 -c $(( WINDOW * 20 )) "fe80::1%$BASE" >"$work/p6" 2>&1
    sleep 2
    pids="$(cat "$work/ka-$victim.pid") $(pgrep -P "$(cat "$work/ka-$victim.pid")" | tr '\n' ' ') $(cat "$work/radvd-$victim.pid" 2>/dev/null) $(sup_pid $victim)"
    if [[ ${PAUSE_NIC:-1} == 1 ]]; then
        # a paused VM receives nothing while it is paused: the adverts of the live peer wait outside (in the hypervisor), they do not pile up in the socket.
        # SIGSTOP alone leaves the kernel running, which queues them in the socket and keeps the order "read first" for keepalived.
        N $victim tc qdisc add dev $BASE clsact 2>/dev/null || true
        N $victim tc filter add dev $BASE ingress protocol ip prio 1 u32 match ip protocol 112 0xff action drop
        N $victim tc filter add dev $BASE ingress protocol ipv6 prio 2 u32 match ip6 protocol 112 0xff action drop
    fi
    if [[ -n ${DIAG:-} ]]; then
        local dm; echo "    diag: own=$own victim=$victim"
        for dm in a b; do
            rm -f /tmp/keepalived.data; kill -USR1 "$(cat "$work/ka-$dm.pid")"; sleep 0.4
            echo "    diag $dm: holds=$(has_addr $dm 'inet 10.77.0.1/24' && echo yes || echo no) bonus=$(N $dm cat /run/patronus/ha-owner 2>/dev/null) $(grep -E 'Effective priority|Base priority|Track file|Track File|Weight|Value|Current state|State =' /tmp/keepalived.data 2>/dev/null | tr -s ' \n' ' ' | cut -c1-400)"
        done
    fi
    if [[ -n ${DIAGPS:-} ]]; then echo "    frozen pids: $(ps -o pid=,stat=,args= -p $(echo $pids | tr ' ' ',') 2>&1 | cut -c1-110 | tr '\n' '|')"; fi
    kill -STOP $pids; sleep "$st"; kill -CONT $pids
    if [[ ${PAUSE_NIC:-1} == 1 ]]; then N $victim tc filter del dev $BASE ingress prio 1; N $victim tc filter del dev $BASE ingress prio 2; fi
    holders=0
    for t in $(seq 1 120); do
        hold_a=0; hold_b=0
        has_addr a 'inet 10.77.0.1/24' && hold_a=1; has_addr b 'inet 10.77.0.1/24' && hold_b=1
        [[ $((hold_a + hold_b)) -gt 1 ]] && holders=$((holders + 1))
        sleep 0.05
    done
    rem=$(( end - $(date +%s) - 2 )); [[ $rem -gt 0 ]] && sleep $rem
    hold_a=0; hold_b=0
    has_addr a 'inet 10.77.0.1/24' && hold_a=1; has_addr b 'inet 10.77.0.1/24' && hold_b=1
    rem=$(( end - $(date +%s) + 1 )); [[ $rem -gt 0 ]] && sleep $rem
    g4=$(gaps "$work/p4" $end); g6=$(gaps "$work/p6" $end)
    echo "  $who frozen ${st}s: holders a=$hold_a b=$hold_b, double-holder samples $holders, silence v4 ${g4}s v6 ${g6}s"
    if [[ $((hold_a + hold_b)) -ne 1 ]]; then BAD=$((BAD + 1)); echo "    BAD: not exactly one holder"; fi
    if [[ $holders -gt 40 ]]; then BAD=$((BAD + 1)); echo "    BAD: two holders for more than 2 s"; fi
    if [[ $who == standby ]] && { [[ $own == a && $hold_a -ne 1 ]] || [[ $own == b && $hold_b -ne 1 ]]; }; then BAD=$((BAD + 1)); echo "    BAD: a woken BACKUP took the address from the live owner $own"; fi
    if awk -v a="$g4" -v b="$g6" 'BEGIN{exit !(a>3||b>3)}'; then BAD=$((BAD + 1)); echo "    BAD: the gateway was silent for more than 3 s"; fi
}
BAD=0
write_member b 100 10.77.0.2 10.77.0.3 100
write_member a 150 10.77.0.3 10.77.0.2 100
for m in a b; do N $m "$svc" "$PAT" ha-identity prepare --base $BASE --vrid $VRID; done
start_member b
wait_for 10 has_addr b 'inet 10.77.0.1/24' || fail "b not MASTER"
start_member a; start_radvd a; start_radvd b
wait_for 15 client_has_default || fail "client has no default route via fe80::1"
for m in a b; do
    N $m "$svc" "$PAT" ha-identity supervise --vrid $VRID --pid "$work/ka-$m.pid" --vrrp-pid "$work/ka-$m.vrrp" 2>>"$work/sup-$m.log" &
    echo $! >"$work/sup-$m.pid"; echo $! >>"$work/bg.pids"
done
sleep 4
RAMIN=200; RAMAX=600
WINDOW=${WINDOW:-24}
for who in ${WHO:-standby owner}; do
    for st in ${LENGTHS:-0.2 0.3 0.4 0.6 1.0 3.0}; do
        for t in $(seq 1 100); do [[ $(( $(has_addr a 'inet 10.77.0.1/24' && echo 1 || echo 0) + $(has_addr b 'inet 10.77.0.1/24' && echo 1 || echo 0) )) -eq 1 ]] && break; sleep 0.3; done
        sigstop_trial "$who" "$st"
        sleep 3
    done
done
stop_all
if [[ $BAD -ne 0 ]]; then
    # the evidence of a red run: what the notify script, the resync and the supervisors logged
    for f in "$work"/sup-*.log "$work"/ka-a.log "$work"/ka-b.log; do
        [[ -s $f ]] && { echo "--- $f"; tail -n 60 "$f"; }
    done
    for m in a b; do
        for f in /run/patronus/ha-v2-notify.log /run/patronus/ha-ct-resync.log /run/patronus-ha/gate/awake; do
            echo "--- member $m: $f"; N $m tail -n 40 "$f" 2>/dev/null || true
        done
    done
fi
[[ $BAD -eq 0 ]] || fail "$BAD bad observations"
echo "PASS lane-g-ha-sigstop"
