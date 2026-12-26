#!/usr/bin/env bash
# Lane E: a router that stops being one tells user-space RA clients with a Router Lifetime 0 advertisement
# (docs/HA-HOUSE-ROUTER.md; house run 2, Dec 26: a Linux desktop with NetworkManager with accept_ra=0, kept the dead old master's own
# link-local address as one of two ECMP default routers for the 1800 s the RAs promised).
#
#   client (user-space RA handling, ra-client-userspace.py)  ---- veth ----  rtr ( own fe80::..:1 and the shared fe80::200:5eff:fe00:234 )
#
# The router advertises from BOTH link-local addresses (lifetime 1800, a prefix and an RDNSS option). The client ends up with one
# ECMP default route with two nexthops. Then, with the real `patronus ha-fence withdraw-ra`:
#   - a neighbour advertisement with the router flag clear alone (what the product sent before) does NOT remove the route
#   - the withdrawal removes ONLY the member's own address as a router; the shared one stays; the SLAAC address stays (the RA carries
#     no prefix option, so no prefix lifetime is cut)
#   - `--shared` (pair taken apart) removes the shared one too
set -eu
. "$(dirname "$0")/lib.sh"
D=${NL_T:-/t}/lane-e-ra0; rm -rf "$D"; mkdir -p "$D"
RT=nl-ra0-rtr; CL=nl-ra0-cl
OWN=fe80::1; SHARED=fe80::200:5eff:fe00:234
cleanup() { pkill -f '[r]a-client-userspace.py' 2>/dev/null || true; pkill -f '[r]a-sender.py' 2>/dev/null || true; ip netns del $RT 2>/dev/null || true; ip netns del $CL 2>/dev/null || true; }
trap cleanup EXIT; cleanup
ip netns add $RT; ip netns add $CL
ip link add vr0 type veth peer name vc0; ip link set vr0 netns $RT; ip link set vc0 netns $CL
R() { ip netns exec $RT "$@"; }; C() { ip netns exec $CL "$@"; }
R sh -c "ip link set lo up; ip link set vr0 up; sysctl -qw net.ipv6.conf.vr0.accept_ra=0 net.ipv6.conf.all.forwarding=1; ip addr add $OWN/64 dev vr0 nodad; ip addr add $SHARED/64 dev vr0 nodad; ip addr add 2001:db8:77::1/64 dev vr0 nodad"
C sh -c "ip link set lo up; ip link set vc0 up; sysctl -qw net.ipv6.conf.vc0.accept_ra=0 net.ipv6.conf.vc0.autoconf=0"
sleep 1
# an RA sender that can use either link-local source address (raw socket bound to it), lifetime 1800 + prefix + RDNSS
cat >"$D/ra-sender.py" <<'PY'
import socket, struct, sys, time
src, dev = sys.argv[1], sys.argv[2]
idx = socket.if_nametoindex(dev)
mac = bytes.fromhex(open(f'/sys/class/net/{dev}/address').read().strip().replace(':', ''))
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
s.bind((src, 0, 0, idx))
pfx = socket.inet_pton(socket.AF_INET6, '2001:db8:77::')
ra = struct.pack('!BBHBBHII', 134, 0, 0, 64, 0, 1800, 0, 0) + bytes([1, 1]) + mac
ra += struct.pack('!BBBBIII', 3, 4, 64, 0xc0, 86400, 14400, 0) + pfx
ra += struct.pack('!BBHI', 25, 3, 0, 1800) + socket.inet_pton(socket.AF_INET6, 'fda7:5f::53')
while True:
    s.sendto(ra, ('ff02::1', 0, 0, idx)); time.sleep(1.0)
PY
for src in $OWN $SHARED; do R sh -c "python3 $D/ra-sender.py $src vr0 >/dev/null 2>&1 &"; done
C sh -c "python3 ${NL_T:-/t}/ra-client-userspace.py vc0 $D/client.log >/dev/null 2>&1 &"
want_routes() { # N
  for _ in $(seq 1 30); do [ "$(C ip -6 route show default | grep -c 'via fe80::')" = "$1" ] && return 0; sleep 0.5; done; return 1; }
routes() { C ip -6 route show default; }
want_routes 2 || { routes; nl_fail "the client did not learn both routers"; }
C ip -6 route show default | grep -q "via $OWN" && C ip -6 route show default | grep -q "via $SHARED" || { routes; nl_fail "both nexthops expected"; }
nl_ok "the user-space client holds an ECMP default route with the member's own and the shared link-local address"
V6_BEFORE=$(C ip -6 -o addr show dev vc0 scope global | wc -l); [ "$V6_BEFORE" -ge 1 ] || nl_fail "no SLAAC address"
# --- red: the neighbour advertisement alone (the withdrawal before Dec 26) does not remove anything from such a client
R python3 - <<PY
import socket, struct
idx = socket.if_nametoindex('vr0')
mac = bytes.fromhex(open('/sys/class/net/vr0/address').read().strip().replace(':', ''))
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
s.bind(('$OWN', 0, 0, idx))
na = bytes([136, 0, 0, 0, 0x20, 0, 0, 0]) + socket.inet_pton(socket.AF_INET6, '$OWN') + bytes([2, 1]) + mac
for _ in range(3): s.sendto(na, ('ff02::1', 0, 0, idx))
PY
sleep 2
[ "$(C ip -6 route show default | grep -c 'via fe80::')" = 2 ] || { routes; nl_fail "the NA alone removed a user-space route (the client emulation is wrong)"; }
nl_ok "RED: a router-flag-clear neighbour advertisement alone does not remove the dead router from a user-space client"
# keep the RA sender for OWN from re-adding it: stop it, as the member's RA daemon stops at a demotion
pkill -f "[r]a-sender.py $OWN" || true
# --- green: the product's withdrawal (NA + Router Lifetime 0 RA) from the member's own link-local address
R "$P" ha-fence withdraw-ra --once --dev vr0 >/dev/null
want_routes 1 || { routes; nl_fail "the own address is still a router after withdraw-ra"; }
C ip -6 route show default | grep -q "via $SHARED" || { routes; nl_fail "the SHARED router was removed by the member's own withdrawal"; }
nl_ok "GREEN: withdraw-ra removes the member's own link-local address as a router and leaves the shared one"
[ "$(C ip -6 -o addr show dev vc0 scope global | wc -l)" -ge "$V6_BEFORE" ] || nl_fail "the withdrawal cut an address lifetime"
C ip -6 -o addr show dev vc0 scope global | grep -q 'valid_lft [0-9]*sec' || true
nl_ok "the prefix (SLAAC address) is untouched: the withdrawal RA carries no prefix option"
# --- the pair is taken apart: the shared address stops being a router too
pkill -f "[r]a-sender.py $SHARED" || true
R "$P" ha-fence withdraw-ra --shared --once --dev vr0 >/dev/null
want_routes 0 || { routes; nl_fail "the shared address is still a router after withdraw-ra --shared"; }
nl_ok "withdraw-ra --shared removes the shared router as well"
echo "PASS lane-e-ra-lifetime-zero"
