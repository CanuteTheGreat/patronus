#!/bin/bash
# Lane G, HA v2: a pairing or a switch-off is no role change for the running owner (pairing-faults, fault 2: "the owner loses its lease").
# Adding or removing the unicast peer makes keepalived re-initialise the instance on the SIGHUP reload: BACKUP for a moment, then MASTER
# again. The notify script took that for a role change: the gate's want went to 0, the WAN MAC moved to the member's own MAC and back and
# the WAN client was restarted on a lease that belongs to the other MAC; about 1 run in 3 ended without a lease, and 60 s later with the
# role handed back and no peer to take it (STOP). The applier now leaves a mark before it reloads a MASTER; the notify script ends the
# BACKUP run when MASTER comes back and the MASTER run only repeats the announcements.
#   control: reload without the mark: the gate is told to close (want=0) and the BACKUP run does its work
#   fix:     reload with the mark: want stays 1, the state stays MASTER, the log says "reload-kept-master"
# Real keepalived in namespaces; the member runs the notify script ha-identity renders.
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


gd=/run/patronus-ha/gate
mkdir -p "$gd" /run/patronus
solo_member() { # the member as it is before a pairing: no peer, multicast
    "$PAT" ha-identity notify-script --vrid $VRID --vip 10.77.0.1/24 --vip fd77::1/64 >"$work/notify-a"
    chmod 755 "$work/notify-a"
    "$PAT" ha-identity render --base $BASE --vrid $VRID --priority 150 --advert-ms 100 --vip 10.77.0.1/24 --vip fd77::1/64 \
        --router-id m-a --no-preempt --notify-script "$work/notify-a" >"$work/ka-a.conf"
}
reload_case() { # MARK (1|0): prints the values `want` took, the notify log and the state file in $work/case-*
    local mark=$1
    : >/run/patronus/ha-v2-notify.log; rm -f /run/patronus/ha-reload "$work/state-a"
    solo_member
    N a "$svc" "$PAT" ha-identity prepare --base $BASE --vrid $VRID
    start_member a
    wait_for 10 has_addr a 'inet 10.77.0.1/24' || { cat "$work/ka-a.log"; fail "a not MASTER"; }
    sleep 2
    [[ $(cat "$gd/want" 2>/dev/null) == 1 ]] || { cat /run/patronus/ha-v2-notify.log; grep -i notify "$work/ka-a.log" | tail -5; ls -la "$gd"; fail "before the reload want is $(cat "$gd/want"), want 1 (the test proves nothing)"; }
    : >"$work/want.log"
    bg bash -c 'while :; do cat /run/patronus-ha/gate/want >>"$1" 2>/dev/null; sleep 0.02; done' _ "$work/want.log"
    if [[ $mark == 1 ]]; then date +%s >/run/patronus/ha-reload; fi
    write_member a 150 10.77.0.3 10.77.0.2   # the pairing: a unicast peer appears
    "$PAT" ha-identity notify-script --vrid $VRID --vip 10.77.0.1/24 --vip fd77::1/64 >"$work/notify-a"; chmod 755 "$work/notify-a"
    kill -HUP "$(cat "$work/ka-a.pid")"
    sleep 5
    pkill -f 'cat /run/patronus-ha/gate/[w]ant' 2>/dev/null || true
    wait_for 5 has_addr a 'inet 10.77.0.1/24' || fail "a lost the shared address in the reload"
    sort -u "$work/want.log" | tr '\n' ' ' >"$work/case-want"
    cp /run/patronus/ha-v2-notify.log "$work/case-log"
    cp "$work/state-a" "$work/case-state"
    stop_all
}
echo "=== control: reload without the mark"
reload_case 0
grep -q 0 "$work/case-want" || { cat "$work/case-log"; fail "control: the gate's want never went to 0 in the reload, so the fix proves nothing"; }
ok "control: the reload made the notify script treat BACKUP as a role change (want saw: $(cat "$work/case-want"))"
echo "=== fix: reload with the mark"
reload_case 1
[[ $(cat "$work/case-want") == "1 " ]] || { cat "$work/case-log"; fail "with the mark the gate's want took the values: $(cat "$work/case-want")"; }
grep -q reload-kept-master "$work/case-log" || { cat "$work/case-log"; fail "the BACKUP run did not recognise the reload"; }
[[ $(cut -d' ' -f1 "$work/case-state") == MASTER ]] || fail "the state file says $(cat "$work/case-state")"
ok "with the mark the reload left want at 1, the state MASTER and the WAN MAC and client alone"
echo "PASS lane-g-ha-reload"
