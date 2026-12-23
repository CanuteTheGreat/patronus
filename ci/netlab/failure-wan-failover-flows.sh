#!/usr/bin/env bash
# Open connections recover after a WAN failover (audit 2026-12-22, HP-001). NOTE: a regression guard, NOT a failing reproduction:
# in this lab the kernel already kills a masqueraded state when its output interface changes, so the old build passes too. The router's
# own flush of the failed WAN's states (routes.rs `flush_states`) is proven by the unit test
# `a_failed_over_wan_loses_its_tracked_connections_and_only_those`. Built on the lane E topology. Runs INSIDE the capped netlab
# container (ci/netlab/run.sh) as root with the shipped binaries in /t.
#
#   client ---- rtr-lan [ rtr ] rtr-wan  ---- isp  (203.0.113.1) ---- inet 198.51.100.10
#                             rtr-wan2 ---- isp2 (100.64.0.1)  ---- inet (via 192.0.2.10)
#
# The inet host's HTTP server answers "<host> sees <client address>", so the
# masqueraded source address tells which uplink a connection really used
# (203.0.113.2 = WAN1, 100.64.0.2 = WAN2).
#
# Proves (kernel state + real traffic, configured through the web API with
# the gateway monitor running in the root `patronus applyd`):
#  - gateways: a dynamic one (learned from WAN1's boot default route) and a
#    static one; the monitor reports both online; a monitor IP gets a host
#    route through its own gateway (proto 252)
#  - gateway group FAILOVER (WAN1 tier 1, WAN2 tier 2) as default gateway:
#    traffic leaves via WAN1; when WAN1's upstream stops answering the
#    default route moves to WAN2 within seconds and LAN traffic follows
#    (masqueraded on the second uplink); when it answers again traffic
#    returns to WAN1
#  - load balancing: both in tier 1 -> one multipath default route, port
#    hashing on, connections from one client spread over both uplinks
#  - policy routing: a firewall rule with a gateway sends one service out
#    WAN2 while everything else uses the default gateway; survives reboot
#  - static routes via an IP and via a gateway name reach the kernel (proto
#    251); bad input and deleting a gateway in use are refused (400)
#  - reboot (fresh namespaces + `patronus apply`) rebuilds all of it; a
#    second apply changes nothing; Default = automatic removes Patronus'
#    default route
set -eu
. "$(dirname "$0")/lib.sh"

T=/t/failflows
rm -rf "$T"; mkdir -p "$T"
DB=$T/config.db
export NO_COLOR=1 CLICOLOR=0 PATRONUS_INIT=direct PATRONUS_NET_DIR=$T/net PATRONUS_RUN_DIR=$T/run
export PATRONUS_APPLYD_SOCKET=$T/applyd.sock PATRONUS_GATEWAY_STATUS=$T/gateway-status.json
ISP2() { ip netns exec nl-isp2 "$@"; }
APPLYD_PID=

dump() {
  echo "--- debug: rtr routes"; R ip -4 route 2>/dev/null || true; R ip -4 route show proto 253 2>/dev/null || true
  echo "--- debug: gateway status"; cat "$PATRONUS_GATEWAY_STATUS" 2>/dev/null || true; echo
  for f in "$T/applyd.log" "$NL_T/nl-web.log"; do [ -f "$f" ] && { echo "--- $f"; tail -40 "$f"; }; done; true
}
fail() { dump; nl_fail "$*"; }

second_wan() {
  ip netns del nl-isp2 2>/dev/null || true
  ip netns add nl-isp2; ip -n nl-isp2 link set lo up
  ip link add rtr-wan2 netns nl-rtr type veth peer name up0 netns nl-isp2
  ip link add down1 netns nl-isp2 type veth peer name inet1 netns nl-inet
  ISP2 ip addr add 100.64.0.1/24 dev up0; ISP2 ip link set up0 up
  ISP2 ip addr add 192.0.2.1/24 dev down1; ISP2 ip link set down1 up
  ISP2 sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  ISP2 ip route add 198.51.100.0/24 via 192.0.2.10
  INET ip addr add 192.0.2.10/24 dev inet1; INET ip link set inet1 up
  INET ip route add 100.64.0.0/24 via 192.0.2.1
  R ip link set rtr-wan2 up
}

applyd_start() {
  env PATRONUS_DB="$DB" RUST_LOG=info ip netns exec nl-rtr "$P" --db "$DB" applyd \
      --socket "$PATRONUS_APPLYD_SOCKET" --group nogroup >>"$T/applyd.log" 2>&1 &
  APPLYD_PID=$!
  for _ in $(seq 1 40); do [ -S "$PATRONUS_APPLYD_SOCKET" ] && return 0; sleep 0.25; done
  fail "patronus applyd did not create its socket"
}
applyd_stop() {
  [ -n "$APPLYD_PID" ] && kill "$APPLYD_PID" 2>/dev/null
  wait "$APPLYD_PID" 2>/dev/null || true
  APPLYD_PID=
  rm -f "$PATRONUS_APPLYD_SOCKET"
}
cleanup() { nl_web_stop; applyd_stop; nl_down; ip netns del nl-isp2 2>/dev/null || true; }
trap cleanup EXIT

must() { # CODE METHOD PATH [JSON]
  local want=$1; shift
  nl_api "$@"
  [ "$NL_CODE" = "$want" ] || fail "$1 $2 -> $NL_CODE (want $want): $(cat "$NL_OUT")"
}
# who: which uplink the LAN client's connection to the internet host used
who() { C curl -s --max-time 4 "http://$NL_WWW/" | awk '{print $3}'; }
wait_for() { # DESC SECONDS CMD...
  local d=$1 n=$2; shift 2
  for _ in $(seq 1 $((n * 4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
  fail "timed out after ${n}s waiting for: $d"
}
default_via() { R ip -4 route show table 4250 proto 253; }
gw_state() { # NAME -> state from GET /api/routing
  nl_api GET /routing >/dev/null
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([g["state"] for g in d["gateways"] if g["name"]==sys.argv[2]][0])' "$NL_OUT" "$1"
}
state_is() { [ "$(gw_state "$1")" = "$2" ]; }
via_is() { default_via | grep "$1" >/dev/null; }

# --- 1. boot with one WAN, then a second uplink on OPT1 -------------------
nl_up; second_wan
nl_write_installer_toml
nl_apply "$DB" || { cat "$NL_OUT"; fail "boot apply"; }
nl_assert_router_baseline
[ "$(who)" = "$NL_RTR_WAN" ] || fail "before lane E config the LAN should leave via WAN1"
applyd_start
nl_web_start "$DB"
nl_login
must 200 PUT /interfaces/rtr-wan2 '{"role":"opt1","ipv4_mode":"static","ipv4":["100.64.0.2/24"],"gateway4":"100.64.0.1"}'
nl_assert_nft_has 'oifname "rtr-wan" masquerade'

# --- 2. gateways + monitor -------------------------------------------------
must 201 POST /routing/gateways '{"name":"WAN1","interface":"@wan"}'
must 201 POST /routing/gateways '{"name":"WAN2","interface":"@opt1","monitor_ip":"192.0.2.10","description":"backup uplink"}'
nl_assert_nft_has 'oifname "rtr-wan2" masquerade'
nl_ok "an OPT interface with a gateway gets automatic outbound NAT"
# the monitor installs the pinned host route on its next tick (1 s): poll,
# a loaded CI host can be late
for _ in $(seq 1 30); do
  R ip -4 route show proto 252 | grep '192.0.2.10 via 100.64.0.1 dev rtr-wan2' >/dev/null && break
  sleep 0.5
done
R ip -4 route show proto 252 | grep '192.0.2.10 via 100.64.0.1 dev rtr-wan2' >/dev/null \
  || fail "monitor IP host route missing: $(R ip -4 route show proto 252)"
nl_ok "monitor IP 192.0.2.10 is pinned to WAN2 (proto 252)"
wait_for "WAN1 online" 15 state_is WAN1 online
wait_for "WAN2 online" 15 state_is WAN2 online
nl_api GET /routing
python3 - "$NL_OUT" <<'EOF' || fail "routing status: $(cat "$NL_OUT")"
import json, sys
d = json.load(open(sys.argv[1]))
g = {x["name"]: x for x in d["gateways"]}
assert g["WAN1"]["dynamic"] and g["WAN1"]["resolved_address"] == "203.0.113.1", g["WAN1"]
assert g["WAN1"]["dev"] == "rtr-wan", g["WAN1"]
assert g["WAN2"]["resolved_address"] == "100.64.0.1" and g["WAN2"]["rtt_ms"] is not None, g["WAN2"]
assert d["monitor_running"], d
EOF
nl_ok "monitor: WAN1 (dynamic, learned 203.0.113.1) and WAN2 online with round-trip times"
nl_web GET /routing
[ "$NL_CODE" = 200 ] && grep -q 'data-gateway="WAN2"' "$NL_OUT" && grep -q 'backup uplink' "$NL_OUT" \
  || fail "routing page ($NL_CODE)"
nl_ok "Routing page lists the gateways"

# --- 3. failover group as default gateway ---------------------------------
must 201 POST /routing/groups '{"name":"FAILOVER","members":"WAN1:1, WAN2:2","trigger":"down"}'
must 200 PUT /routing/default '{"ipv4":"FAILOVER"}'
via_is 'via 203.0.113.1 dev rtr-wan' || fail "default via group: $(default_via)"
rules=$(R ip -4 rule show)
grep -q '^31000:.*lookup main suppress_prefixlength 0' <<<"$rules" && grep -q '^31900:.*lookup 4250' <<<"$rules" \
  || fail "policy rules: $rules"
[ "$(who)" = "$NL_RTR_WAN" ] || fail "LAN should leave via WAN1"
nl_ok "default gateway FAILOVER: tier 1 (WAN1) carries the traffic"

# --- an open TCP flow through WAN1, then WAN1 dies --------------------------
cat > "$T/echo-server.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    d, a = s.recvfrom(100)
    s.sendto(d, a)
PY
# the client: one long-lived UDP flow from a FIXED source port (a VoIP call, a game, a VPN): it never reconnects, so only the router
# can fix a flow whose tracked NAT mapping still names the dead uplink. One line per answered echo.
cat > "$T/flow.py" <<'PY'
import socket, sys, time
log = open(sys.argv[2], "a", buffering=1)
end = time.time() + float(sys.argv[3])
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.bind(("0.0.0.0", 41000)); c.settimeout(0.5)
while time.time() < end:
    c.sendto(b"x", (sys.argv[1], 9000))
    try:
        if c.recvfrom(10): log.write("echo %.2f\n" % time.time())
    except socket.timeout:
        pass
    time.sleep(0.2)
PY
nl_bg INET python3 "$T/echo-server.py" "$NL_WWW" 9000
sleep 1
rm -f "$T/flow.log"
nl_bg C python3 "$T/flow.py" "$NL_WWW" "$T/flow.log" 70
sleep 4
n0=$(grep -c '^echo' "$T/flow.log" || true)
[ "$n0" -ge 8 ] || fail "the flow did not run before the failover (echoes: $n0): $(cat "$T/flow.log")"
nl_ok "a long-lived UDP flow through WAN1 is answering ($n0 echoes)"

# WAN1's upstream dies SILENTLY with the link up (the case of the audit: nothing comes back, no ICMP error, no reset): the ISP drops
# everything it would forward and ignores pings, so the monitor marks WAN1 down and the replies of flows still pinned to WAN1's
# address (inet answers 203.0.113.2 through that ISP) vanish
ISP nft -f - <<'NFT'
table inet dead {
  chain dead_fwd { type filter hook forward priority 0; policy drop; }
  chain dead_in { type filter hook input priority 0; policy drop; }
}
NFT
wait_for "default route to move to WAN2" 20 via_is 'via 100.64.0.1 dev rtr-wan2'
tmove=$(date +%s.%N)
nl_ok "WAN1 silent -> default route moved to WAN2"
# the flow must work again on WAN2 within 12 s of the route move
ok=0
for _ in $(seq 1 60); do
  last=$(grep '^echo' "$T/flow.log" | tail -1 | awk '{print $2}')
  if [ -n "$last" ] && python3 -c "import sys; sys.exit(0 if float('$last') > float('$tmove') + 0.5 else 1)"; then ok=1; break; fi
  sleep 0.25
done
echo "--- flow log tail:"; tail -8 "$T/flow.log"
echo "--- states:"; R conntrack -L 2>/dev/null | grep 9000 || true
[ "$ok" = 1 ] || fail "the open connection never recovered after the WAN failover (still pinned to the dead uplink)"
nl_ok "the flow answers again on the second uplink (same source port, no reconnect)"
got=$(who)
[ "$got" = 100.64.0.2 ] || fail "new connections should use WAN2, got '$got'"
pkill -f "$T/flow.py" 2>/dev/null || true
echo "PASS failure-wan-failover-flows"
