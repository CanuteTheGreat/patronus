#!/bin/bash
# Lane G, HA v2: an HA member never sends an ICMPv6 redirect on the shared LAN (design-v2.md D4 / brief item 7, the redirects seen
# at the house on Dec 26). The cause is the kernel's own rule: a router that forwards a packet out of the interface it came in on
# to an on-link next hop tells the sender "use that router instead". On a pair that names a member's own link-local address, which
# is never the shared identity, whichever member sends it. The shipped answer is the `out` chain of the guard table
# (`patronus ha-identity prepare`): it drops type 137 on the base NIC and both virtual-MAC interfaces.
#
#   control - the member forwards, WITHOUT the guard: the host MUST see a redirect. If it does not, the lane fails
#             ("control did not fire"): without a visible redirect the lane proves nothing.
#   shipped - after `patronus ha-identity prepare`: the same traffic, ZERO redirects, and the packets still arrive
#             (the drop is only the redirect, not the forwarding).
#
# Needs /t/patronus (or $PATRONUS), tcpdump, tc, iproute2, nft.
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
for t in tcpdump tc ip nft; do command -v $t >/dev/null || { echo "FAIL: $t missing"; exit 1; }; done
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# one bridge: member r (forwards), host h, the better router g that owns the far prefix
ip link add name lanbr type bridge
ip link set lanbr up
for m in r h g; do
    ip netns add $m
    ip link add p-$m type veth peer name lan0 netns $m
    ip link set p-$m master lanbr up
    ip -n $m link set lo up
    ip -n $m link set lan0 up
    N $m sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.lan0.accept_ra=0
done
ip -n r addr add fd77::2/64 dev lan0 nodad
ip -n h addr add fd77::10/64 dev lan0 nodad
ip -n g addr add fd77::3/64 dev lan0 nodad
ip -n g addr add fe80::3/64 dev lan0 nodad     # a router redirect names a link-local next hop
ip -n g addr add fd99::1/128 dev lo
N r sysctl -qw net.ipv6.conf.all.forwarding=1
N g sysctl -qw net.ipv6.conf.all.forwarding=1
ip -n h route add fd99::/64 via fd77::2 dev lan0       # the host uses r for the far prefix ...
ip -n r route add fd99::/64 via fe80::3 dev lan0       # ... and r knows g is the next hop, on the same link: redirect case
sleep 1

redirects() { # seconds: count redirects the host hears while it pings the far address
    local out=$work/cap.$RANDOM
    N h tcpdump -i lan0 -n -l 'icmp6 and ip6[40] == 137' >"$out" 2>/dev/null &
    local p=$!
    sleep 1
    N h ping -6 -c 4 -i 0.3 -W 1 fd99::1 >"$work/ping.out" 2>&1 || true
    sleep 1
    kill $p 2>/dev/null || true
    wait $p 2>/dev/null || true
    grep -c "redirect" "$out" || true
}

echo "=== control: the member forwards and has no guard"
n=$(redirects)
[[ $n -ge 1 ]] || fail "control did not fire: the host heard no redirect from a forwarding router (the lane proves nothing)"
ok "control: $n redirect(s) heard without the guard"

echo "=== shipped: patronus ha-identity prepare in the member"
# the redirect is remembered by the host: a fresh host route cache
N h ip -6 route flush cache 2>/dev/null || true
N h ip -6 route del fd99::/64 && ip -n h route add fd99::/64 via fd77::2 dev lan0
N r "$PAT" ha-identity prepare --base lan0 --vrid 51 || fail "ha-identity prepare failed"
chain=$(N r nft list chain inet patronus_ha_guard out)
case "$chain" in *nd-redirect*) ;; *) fail "the guard has no redirect rule" ;; esac
n=$(redirects)
[[ $n -eq 0 ]] || fail "$n redirect(s) heard WITH the guard"
grep -q " 0% packet loss" "$work/ping.out" || { cat "$work/ping.out"; fail "forwarding broke: the far address did not answer"; }
cnt=$(N r nft list chain inet patronus_ha_guard out | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | head -1)
[[ ${cnt:-0} -ge 1 ]] || fail "the guard's counter says it dropped nothing (the kernel never tried to send one?)"
ok "shipped: 0 redirects heard, the far address answers, the guard dropped $cnt kernel redirect(s)"
echo "PASS lane-g-ha-no-redirect"
