#!/bin/bash
# Lane G, HA v2: the ROUTER-FLAG REGRESSION TEST (design-v2.md R1, E1 point 1).
#
# keepalived 2.2.8 announces the shared link-local fe80::1 with neighbour advertisements whose Router flag is CLEAR. A kernel that
# learned its default route from a router advertisement (accept_ra=1) deletes that route on such an advertisement: 25 of 25 lab runs,
# 12 s of IPv6 gone, TCP broken. The shipped answer is an egress filter on the base NIC that drops those advertisements
# (`patronus ha-identity prepare`) and our own advertisement with the flag SET (`ha-identity announce`, called by the notify script).
#
# This lane runs a REAL keepalived pair, REAL radvd and a REAL kernel-RA client in namespaces and does a planned hand-off twice:
#   control  - the shipped config WITHOUT the filter and WITHOUT our advertisement: the client MUST lose its default route.
#              If it does not, the lane fails ("control did not fire"): without a visible bug the lane proves nothing.
#   shipped  - the shipped setup: the client must see ZERO route changes and keep the default route via fe80::1.
# So the lane fails when the filter is removed from the product and passes with it.
#
# Run from the repository root or from /t (netlab): needs /t/patronus (or $PATRONUS), keepalived, radvd, tc, iproute2.
set -euo pipefail
if [[ ${1:-} != inside ]]; then
    exec unshare --mount --net --pid --fork --mount-proc bash "$0" inside
fi
mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/patronus
work=$(mktemp -d)
trap 'for p in $(cat "$work"/*.pid 2>/dev/null); do kill "$p" 2>/dev/null || true; done; rm -rf "$work"' EXIT

PAT=${PATRONUS:-}
if [[ -z $PAT ]]; then
    for c in /t/patronus ./target/debug/patronus-cli ./patronus; do [[ -x $c ]] && PAT=$c && break; done
fi
[[ -x $PAT ]] || { echo "FAIL: no patronus binary (set PATRONUS)"; exit 1; }
mkdir -p /usr/local/bin
ln -sf "$(readlink -f "$PAT")" /usr/local/bin/patronus   # the notify script calls `patronus`
for t in keepalived radvd tc ip nft; do command -v $t >/dev/null || { echo "FAIL: $t missing"; exit 1; }; done

VRID=51
BASE=lan0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
wait_for() { # SECONDS CMD...
    local n=$(($1 * 10)); shift
    for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 0.1; done
    return 1
}
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# ---- topology: one bridge, members a and b (own address on lan0), client c ----
ip link add name lanbr type bridge
ip link set lanbr up
for m in a b c; do
    ip netns add $m
    ip link add p-$m type veth peer name $BASE netns $m
    ip link set p-$m master lanbr up
    ip -n $m link set lo up
done
ip -n a addr add 10.77.0.2/24 dev $BASE
ip -n b addr add 10.77.0.3/24 dev $BASE
for m in a b c; do ip -n $m link set $BASE up; done
# the client: a plain kernel stack with the kernel's own router-advertisement client
N c sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.$BASE.accept_ra=1 net.ipv6.conf.$BASE.accept_ra_defrtr=1 net.ipv6.conf.$BASE.accept_dad=0
# the members forward (they are routers) and must not learn routes from the VIP's advertisements
for m in a b; do N $m sysctl -qw net.ipv6.conf.default.accept_dad=0; done

write_member() { # MEMBER PRIORITY PEER-ADDR OWN-ADDR
    local m=$1 prio=$2 peer=$3 own=$4
    "$PAT" ha-identity notify-script --vrid $VRID >"$work/notify-$m"
    chmod 755 "$work/notify-$m"
    "$PAT" ha-identity render --base $BASE --vrid $VRID --priority "$prio" --advert-ms 100 \
        --vip 10.77.0.1/24 --vip fd77::1/64 --unicast-src "$own" --unicast-peer "$peer" --router-id "m-$m" --no-preempt \
        --notify-script "$work/notify-$m" >"$work/ka-$m.conf"
    cat >"$work/radvd-$m.conf" <<CONF
interface hav6_$VRID {
    AdvSendAdvert on;
    MinRtrAdvInterval 3;
    MaxRtrAdvInterval 4;
    AdvDefaultLifetime 1800;
    AdvRASrcAddress { fe80::1; };
    prefix fd77::/64 { AdvOnLink on; AdvAutonomous on; };
};
CONF
}
write_member a 200 10.77.0.3 10.77.0.2
write_member b 100 10.77.0.2 10.77.0.3

# keepalived 2.3.4 (the CI image) enters FAULT for good when it starts while the only link-local is still tentative
ll_ready() { local o; o=$(N "$1" ip -6 addr show dev $BASE scope link 2>/dev/null) || return 1; [[ -n $o && $o != *tentative* ]]; }
start_member() { # MEMBER
    local m=$1
    wait_for 10 ll_ready "$m" || fail "$m: no usable link-local on $BASE (DAD did not finish)"
    N $m keepalived -n -l -P -f "$work/ka-$m.conf" -p "$work/ka-$m.pid" -r "$work/ka-$m.vrrp" -b "$work/ka-$m.bfd" -c "$work/ka-$m.chk" >"$work/ka-$m.log" 2>&1 &
    echo $! >"$work/ka-$m.shell.pid"
}
start_radvd() { # warm: started with the standby, bound to the virtual interface
    local m=$1
    wait_for 10 N $m test -e /sys/class/net/hav6_$VRID || fail "$m: hav6_$VRID not created"
    N $m radvd -n -u root -C "$work/radvd-$m.conf" -p "$work/radvd-$m.pid" >"$work/radvd-$m.log" 2>&1 &
}
has_ll() { local o; o=$(N "$1" ip -6 addr show dev hav6_$VRID 2>/dev/null) || return 1; grep -q 'inet6 fe80::1/' <<<"$o"; }
client_default_via_ll() { local o; o=$(N c ip -6 route show default 2>/dev/null) || return 1; grep -q 'via fe80::1 ' <<<"$o"; }
has_filter() { local o; o=$(N "$1" tc filter show dev $BASE egress 2>/dev/null) || return 1; grep -q u32 <<<"$o"; }

run_case() { # NAME with-filter(1|0)
    local name=$1 shipped=$2
    echo "=== case $name"
    for m in a b; do
        N $m "$PAT" ha-identity prepare --base $BASE --vrid $VRID
        if [[ $shipped == 0 ]]; then
            # the control: what keepalived does alone. No egress filter, and no advertisement of ours.
            N $m tc qdisc del dev $BASE clsact
            sed -i '/ha-identity announce/d' "$work/notify-$m"
            ! has_filter $m || fail "control still has the filter"
        else
            has_filter $m || fail "shipped setup has no egress filter on $m"
        fi
    done
    start_member a
    wait_for 10 has_ll a || { cat "$work/ka-a.log"; fail "a did not become MASTER"; }
    start_member b
    start_radvd a
    start_radvd b
    wait_for 15 client_default_via_ll || { N c ip -6 route; fail "client learned no default route via fe80::1 from the RA"; }
    ok "$name: client holds default via fe80::1 (RA from the shared address, a is MASTER)"
    # the standby is silent: no address on its virtual interfaces
    has_ll b && fail "standby b carries fe80::1"
    sleep 4 # a full RA period: the client has the route for good
    N c ip -6 monitor route >"$work/mon-$name" 2>&1 &
    local mon=$!
    sleep 0.5
    # planned hand-off: keepalived on a stops, sends priority 0, b takes over
    kill -TERM "$(cat "$work/ka-a.pid")"   # by pid: a pid namespace is shared by all the netns, pkill -x would stop b too
    wait_for 10 has_ll b || { cat "$work/ka-b.log"; fail "b did not take over"; }
    sleep 9 # long enough for a second advertisement burst and for the next RA
    kill $mon 2>/dev/null || true
    DELETED=$(grep -c '^Deleted default via fe80::1' "$work/mon-$name" || true)
    cp "$work/mon-$name" "/tmp/ha-routerflag-$name.mon" 2>/dev/null || true
    # stop everything of this case
    for f in ka-a ka-b radvd-a radvd-b; do
        [[ -s $work/$f.pid ]] && kill -TERM "$(cat "$work/$f.pid")" 2>/dev/null || true
        rm -f "$work/$f.pid"
    done
    sleep 1.5
    for m in a b; do
        N $m ip link del hav4_$VRID 2>/dev/null || true
        N $m ip link del hav6_$VRID 2>/dev/null || true
        N $m tc qdisc del dev $BASE clsact 2>/dev/null || true
    done
    N c ip -6 route flush default 2>/dev/null || true
    sleep 1
}

run_case control 0
CONTROL_DELETED=$DELETED
[[ $CONTROL_DELETED -ge 1 ]] || fail "control did not fire: keepalived alone did NOT delete the client's default route; the lane cannot prove the filter (see /tmp/ha-routerflag-control.mon)"
ok "control: keepalived alone deleted the client's kernel-RA default route $CONTROL_DELETED time(s): the bug is real and visible"

# the notify scripts of the control were edited: write them again
write_member a 200 10.77.0.3 10.77.0.2
write_member b 100 10.77.0.2 10.77.0.3
run_case shipped 1
[[ $DELETED -eq 0 ]] || fail "shipped setup: the client's default route was deleted $DELETED time(s) (see /tmp/ha-routerflag-shipped.mon)"
ok "shipped: 0 default-route deletions at the hand-off with the filter and the router-flag advertisement"
echo "PASS lane-g-ha-routerflag: control $CONTROL_DELETED deletion(s), shipped 0"
