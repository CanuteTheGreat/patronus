#!/usr/bin/env bash
# Lane F: inbound access through a relay when the active WAN is behind carrier-grade NAT
# (docs/INBOUND-RELAY.md). Runs INSIDE the capped netlab container (ci/netlab/run.sh).
#
#   client --- rtr-lan [ rtr ] rtr-wan  --- isp  (203.0.113.1) --- inet 198.51.100.x
#                            rtr-wan2 --- cgn  (100.64.0.1, MASQUERADES to 192.0.2.1: no inbound)
#                            relay0 = WireGuard the router DIALS OUT to the relay
#   relay  = 198.51.100.40 on inet, the generated wg-quick config (patronus relay host-config)
#   rw     = road-warrior laptop on the internet (198.18.5.2), WireGuard client of the router's hub wg0
#
# Proves, with the real binaries, the gateway monitor and dynamic DNS running in `patronus applyd`:
#  - the relay host config the router generates (API) brings up the relay with plain wg-quick + nft
#  - the router's outgoing relay tunnel works from WAN1 and, after a failover to the CGNAT WAN,
#    re-handshakes from the carrier's address (the relay sees the new endpoint)
#  - on WAN1 a road warrior reaches the hub directly; behind CGNAT the router's WAN2 address can
#    not be reached from the internet, but the road warrior reaches the hub and a LAN host
#    THROUGH THE RELAY (public UDP 51820 forwarded through the tunnel)
#  - dynamic DNS follows the active WAN: WAN1's address while it is up, the relay's address while
#    no WAN has a public IPv4 (never the private 100.64.0.2), back to WAN1 after failback; relay
#    mode "always" publishes the relay; with no relay a private address is not published
#  - GET /api/vpn/relay reports tunnel up, behind_nat and what DDNS publishes; bad settings are 400
set -eu
. "$(dirname "$0")/lib.sh"

T=/t/lanef-relay
rm -rf "$T"; mkdir -p "$T"
DB=$T/config.db
export NO_COLOR=1 CLICOLOR=0 PATRONUS_INIT=direct PATRONUS_NET_DIR=$T/net PATRONUS_RUN_DIR=$T/run
export PATRONUS_APPLYD_SOCKET=$T/applyd.sock PATRONUS_GATEWAY_STATUS=$T/gateway-status.json
CGN() { ip netns exec nl-cgn "$@"; }
RW() { ip netns exec nl-rw "$@"; }
RELAY_IP=198.51.100.40
APPLYD_PID=
STATUS=/var/lib/patronus/ddns-status.json

dump() {
  echo "--- debug: rtr routes"; R ip -4 route 2>/dev/null || true; R ip -4 route show table 4250 2>/dev/null || true
  echo "--- debug: gateway status"; cat "$PATRONUS_GATEWAY_STATUS" 2>/dev/null || true; echo
  echo "--- debug: ddns status"; cat "$STATUS" 2>/dev/null || true; echo
  echo "--- debug: wg"; R wg show 2>/dev/null || true; INET wg show 2>/dev/null || true; RW wg show 2>/dev/null || true
  echo "--- debug: relay nft"; INET nft list table inet patronus_relay 2>/dev/null || true
  for f in "$T/applyd.log" "$NL_T/nl-web.log"; do [ -f "$f" ] && { echo "--- $f"; tail -40 "$f"; }; done; true
}
fail() { dump; nl_fail "$*"; }

topology() {
  for n in nl-cgn nl-rw; do ip netns del $n 2>/dev/null || true; ip netns add $n; ip -n $n link set lo up; done
  # backup WAN behind a carrier NAT: the internet only ever sees 192.0.2.1, nothing gets in
  ip link add rtr-wan2 netns nl-rtr type veth peer name up0 netns nl-cgn
  ip link add down1 netns nl-cgn type veth peer name inet1 netns nl-inet
  CGN ip addr add 100.64.0.1/24 dev up0; CGN ip link set up0 up
  CGN ip addr add 192.0.2.1/24 dev down1; CGN ip link set down1 up
  CGN sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  CGN ip route add default via 192.0.2.10
  CGN nft -f - <<'EOF'
table ip cgn {
  chain post { type nat hook postrouting priority srcnat; oifname "down1" ip saddr 100.64.0.0/24 masquerade; }
  chain forward { type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname "up0" accept
  }
}
EOF
  INET ip addr add 192.0.2.10/24 dev inet1; INET ip link set inet1 up
  # the relay's public address lives on the internet host (it runs the generated wg-quick config)
  INET ip addr add $RELAY_IP/24 dev inet0
  INET sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  # the road warrior somewhere on the internet
  ip link add rw0 netns nl-rw type veth peer name inet2 netns nl-inet
  INET ip addr add 198.18.5.1/24 dev inet2; INET ip link set inet2 up
  RW ip addr add 198.18.5.2/24 dev rw0; RW ip link set rw0 up
  RW ip route add default via 198.18.5.1
  ISP ip route add 198.18.5.0/24 via 198.51.100.10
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
cleanup() {
  nl_web_stop; applyd_stop
  INET wg-quick down "$T/patronus-relay.conf" >/dev/null 2>&1 || true
  RW ip link del wgc 2>/dev/null || true
  nl_down; ip netns del nl-cgn 2>/dev/null || true; ip netns del nl-rw 2>/dev/null || true
  rm -f "$STATUS"
}
trap cleanup EXIT

must() { # CODE METHOD PATH [JSON]
  local want=$1; shift
  nl_api "$@"
  [ "$NL_CODE" = "$want" ] || fail "$1 $2 -> $NL_CODE (want $want): $(cat "$NL_OUT")"
}
wait_for() { # DESC SECONDS CMD...
  local d=$1 n=$2; shift 2
  for _ in $(seq 1 $((n * 4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
  fail "timed out after ${n}s waiting for: $d"
}
via_is() { R ip -4 route show table 4250 proto 253 | grep "$1" >/dev/null; }
ddns_ip() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["custom:home.example.test"]["ip"])' "$STATUS" 2>/dev/null; }
ddns_is() { [ "$(ddns_ip)" = "$1" ]; }
rw_reaches() { RW ping -c1 -W2 "$1" >/dev/null 2>&1; }
relay_ep() { INET wg show patronus-relay endpoints | awk '{print $2}'; }
relay_sees() { local e; e=$(relay_ep); grep -q "^$1:" <<<"$e"; }

# --- 1. boot, two WANs (WAN2 behind CGNAT), failover group ---------------------
nl_up; topology
nl_write_installer_toml
rm -f "$STATUS"
nl_apply "$DB" || { cat "$NL_OUT"; fail "boot apply"; }
applyd_start
nl_web_start "$DB"
nl_login
must 200 PUT /interfaces/rtr-wan2 '{"role":"opt1","ipv4_mode":"static","ipv4":["100.64.0.2/24"],"gateway4":"100.64.0.1"}'
must 201 POST /routing/gateways '{"name":"WAN1","interface":"@wan"}'
must 201 POST /routing/gateways '{"name":"WAN2","interface":"@opt1","monitor_ip":"192.0.2.10"}'
must 201 POST /routing/groups '{"name":"FAILOVER","members":"WAN1:1, WAN2:2","trigger":"down"}'
must 200 PUT /routing/default '{"ipv4":"FAILOVER"}'
via_is 'via 203.0.113.1 dev rtr-wan' || fail "default should be WAN1"
nl_ok "two WANs: WAN1 public, WAN2 behind a carrier NAT, failover group is the default"

# --- 2. hub (road warriors) + the relay tunnel the router dials out ------------
must 201 POST /vpn/wireguard/tunnels '{"name":"wg0","addresses":"10.99.0.1/24","endpoint":"home.example.test","client_allowed_ips":"10.99.0.0/24, 192.168.50.0/24"}'
must 201 POST /vpn/wireguard/peers '{"name":"laptop","interface":"wg0"}'
PEER_ID=$(nl_json "$NL_OUT" 'd["id"]')
must 201 POST /firewall/rules '{"name":"wg-to-lan","chain":"forward","action":"accept","interface":"wg0","protocol":"any","source":"10.99.0.0/24","destination":"192.168.50.0/24","port":"","description":"wg-to-lan","enabled":true}'
mkdir -p /etc/wireguard
( umask 077; wg genkey > /etc/wireguard/patronus-relay.key )
RELAY_PUB=$(wg pubkey < /etc/wireguard/patronus-relay.key)
must 201 POST /vpn/wireguard/tunnels '{"name":"relay0","listen_port":51821,"addresses":"10.69.70.2/30","description":"outgoing tunnel to the relay"}'
must 201 POST /vpn/wireguard/peers "{\"name\":\"relay\",\"interface\":\"relay0\",\"public_key\":\"$RELAY_PUB\",\"allowed_ips\":\"10.69.70.1/32\",\"endpoint\":\"$RELAY_IP:61000\",\"persistent_keepalive\":5}"

echo "=== relay settings: validation"
must 400 PUT /vpn/relay '{"interface":"relay0","public_address":"100.64.9.9","mode":"fallback","forwards":"udp/51820","host_wan_interface":"","host_tunnel_interface":""}'
must 400 PUT /vpn/relay '{"interface":"relay0","public_address":"198.51.100.40","mode":"fallback","forwards":"icmp/1","host_wan_interface":"","host_tunnel_interface":""}'
must 400 PUT /vpn/relay '{"interface":"relay0; reboot","public_address":"198.51.100.40","mode":"fallback","forwards":"udp/51820","host_wan_interface":"","host_tunnel_interface":""}'
nl_ok "relay settings: a private/CGNAT public address, a bad forward and a bad interface name are refused (400)"
must 200 PUT /vpn/relay "{\"interface\":\"relay0\",\"public_address\":\"$RELAY_IP\",\"mode\":\"fallback\",\"forwards\":\"udp/51820\",\"host_wan_interface\":\"\",\"host_tunnel_interface\":\"patronus-relay\"}"

echo "=== relay host config from the router -> wg-quick on the relay"
nl_web GET /api/vpn/relay/host-config
[ "$NL_CODE" = 200 ] || fail "host-config: $NL_CODE $(cat "$NL_OUT")"
cp "$NL_OUT" "$T/patronus-relay.conf"
grep -q 'PrivateKey' "$T/patronus-relay.conf" && fail "host config must not carry a private key"
grep -q 'ListenPort = 61000' "$T/patronus-relay.conf" || fail "host config listen port: $(cat "$T/patronus-relay.conf")"
INET wg-quick up "$T/patronus-relay.conf" >"$T/wg-quick.log" 2>&1 || { cat "$T/wg-quick.log"; fail "wg-quick up of the generated relay config"; }
INET nft list table inet patronus_relay | grep "dnat ip to 10.69.70.2" >/dev/null || fail "relay DNAT rule missing"
nl_ok "the generated relay config comes up with plain wg-quick + nft (no private key in it)"
wait_for "relay tunnel handshake from WAN1" 20 relay_sees 203.0.113.2
INET ping -c1 -W2 10.69.70.2 >/dev/null || fail "relay cannot ping the router through the tunnel"
nl_ok "router dialed out to the relay from WAN1 (relay sees 203.0.113.2), tunnel carries traffic"

echo "=== dynamic DNS follows the active WAN"
sqlite3 "$DB" "INSERT INTO ddns_clients (enabled,provider,hostname,interface,server,updated_at,family)
  VALUES (1,'custom','home.example.test','@wan','http://198.51.100.20:8080/update?host=%h&ip=%i',strftime('%s','now'),'ipv4')"
# the custom client names @wan; WAN2 carries role opt1, so the client must name both roles
sqlite3 "$DB" "UPDATE ddns_clients SET interface='@wan' WHERE hostname='home.example.test'"
must 200 POST /ddns/update
wait_for "DDNS publishes WAN1's address" 30 ddns_is 203.0.113.2
nl_ok "DDNS publishes WAN1's public address 203.0.113.2 while WAN1 is up"

echo "=== road warrior, direct while WAN1 is up"
nl_web GET "/api/vpn/wireguard/config/$PEER_ID"
[ "$NL_CODE" = 200 ] || fail "client config: $NL_CODE"
CONF=$(cat "$NL_OUT")
CKEY=$(sed -n 's/^PrivateKey = //p' <<<"$CONF")
HUB_PUB=$(R wg show wg0 public-key)
rw_up() { # ENDPOINT: (re)connect the laptop's tunnel (a new socket, like a client that re-resolved the name)
  RW ip link del wgc 2>/dev/null || true
  RW ip link add wgc type wireguard
  RW wg set wgc private-key <(echo "$CKEY") peer "$HUB_PUB" endpoint "$1" allowed-ips 10.99.0.0/24,192.168.50.0/24 persistent-keepalive 5
  RW ip addr add 10.99.0.2/32 dev wgc; RW ip link set wgc mtu 1340 up
  RW ip route add 10.99.0.0/24 dev wgc; RW ip route add 192.168.50.0/24 dev wgc
}
rw_up 203.0.113.2:51820
wait_for "road warrior -> hub directly" 15 rw_reaches 10.99.0.1
nl_ok "road warrior reaches the hub directly at the WAN1 address"

echo "=== WAN1 dies: failover to the CGNAT WAN"
RW ip link del wgc   # the laptop is off while the house fails over
ISP ip addr flush dev up0
wait_for "default route to move to WAN2" 25 via_is 'via 100.64.0.1 dev rtr-wan2'
wait_for "relay tunnel re-handshakes from the carrier NAT address" 40 relay_sees 192.0.2.1
nl_ok "after failover the router's tunnel re-handshakes from the carrier NAT address (relay sees 192.0.2.1)"
wait_for "DDNS publishes the relay" 45 ddns_is $RELAY_IP
[ "$(ddns_ip)" != 100.64.0.2 ] || fail "DDNS published the private CGNAT address"
nl_ok "DDNS publishes the relay $RELAY_IP while no WAN has a public IPv4 (not the private 100.64.0.2)"
nl_api GET /vpn/relay
python3 - "$NL_OUT" <<'EOF' || fail "relay status: $(cat "$NL_OUT")"
import json, sys
d = json.load(open(sys.argv[1]))
assert d["behind_nat"] is True, d
assert d["ddns_publishes_ipv4"] == {"address": "198.51.100.40", "source": "relay"}, d
assert d["tunnel"]["up"] is True and d["tunnel"]["relay_endpoint"].startswith("198.51.100.40:"), d
EOF
nl_ok "GET /api/vpn/relay: behind NAT, tunnel up, DDNS publishes the relay"
# the carrier address lets nothing in that the router did not start (the router's ssh stand-in on 22)
if RW timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.1/22' 2>/dev/null; then fail "a new connection to the carrier NAT address got in"; fi
nl_ok "a new connection from the internet to the backup WAN's carrier NAT address does not get in"
# the client (re)connects to home.example.test, now the relay
rw_up $RELAY_IP:51820
wait_for "road warrior -> hub through the relay" 25 rw_reaches 10.99.0.1
RW ping -c1 -W2 $NL_CLIENT >/dev/null || fail "road warrior cannot reach the LAN host through the relay"
nl_ok "behind CGNAT the road warrior reaches the hub and a LAN host through the relay"
ep=$(R wg show wg0 endpoints | awk '{print $2}')
case "$ep" in 10.69.70.1:*) ;; *) fail "hub should see the road warrior via the relay tunnel, sees $ep";; esac
nl_ok "the hub sees the road warrior behind the relay tunnel address ($ep)"
RW sh -c "dd if=/dev/zero bs=1k count=1 2>/dev/null | ping -c3 -W2 -s 1300 10.99.0.1" >/dev/null || fail "1300-byte pings through relay fail (MTU)"
nl_ok "large packets (1300 B) pass the nested tunnel"

echo "=== failback"
ISP ip addr add 203.0.113.1/24 dev up0
wait_for "default route back to WAN1" 40 via_is 'via 203.0.113.1 dev rtr-wan'
wait_for "DDNS publishes WAN1 again" 45 ddns_is 203.0.113.2
nl_ok "after failback DDNS publishes WAN1 again"
rw_reaches 10.99.0.1 || fail "road warrior via the relay should keep working after failback"
nl_ok "the road warrior keeps working through the relay after failback (no client change needed)"

echo "=== mode always, and no relay"
must 200 PUT /vpn/relay "{\"interface\":\"relay0\",\"public_address\":\"$RELAY_IP\",\"mode\":\"always\",\"forwards\":\"udp/51820\",\"host_wan_interface\":\"\",\"host_tunnel_interface\":\"patronus-relay\"}"
must 200 POST /ddns/update
wait_for "DDNS publishes the relay in mode always" 30 ddns_is $RELAY_IP
nl_ok "relay mode always: DDNS publishes the relay even with WAN1 up"
must 200 PUT /vpn/relay '{"interface":"","public_address":"","mode":"fallback","forwards":"","host_wan_interface":"","host_tunnel_interface":""}'
ISP ip addr flush dev up0
wait_for "default route to move to WAN2 again" 25 via_is 'via 100.64.0.1 dev rtr-wan2'
must 200 POST /ddns/update
sleep 3
[ "$(ddns_ip)" != 100.64.0.2 ] || fail "without a relay the private CGNAT address must not be published"
grep -q 'only the private address 100.64.0.2' "$T/applyd.log" "$NL_T/nl-web.log" 2>/dev/null \
  || nl_api GET /ddns
nl_ok "without a relay, a WAN with only a private address is not published (DDNS keeps $(ddns_ip))"
echo "PASS lane-f-relay-cgnat"
