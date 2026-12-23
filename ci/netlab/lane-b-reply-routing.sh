#!/usr/bin/env bash
# Lane B/E netlab test: reply routing ("reply-to") for the second internet line.
# Runs INSIDE the capped netlab container (ci/netlab/run.sh) as root with the shipped binaries in /t.
#
#   client ---- rtr-lan [ rtr ] rtr-wan  ---- isp  (203.0.113.1 / fd01::1)  ---- inet 198.51.100.10
#                             rtr-wan2 ---- isp2 (100.64.0.1  / fd02::1)  ---- inet 192.0.2.10 / fd03::10
#
# The default route is WAN1 (rtr-wan). `isp` has no route to 192.0.2.0/24 and `isp2` none to
# 198.51.100.0/24, so a connection that comes IN on WAN2 from 192.0.2.10 only completes when the reply
# leaves by WAN2 too; with the reply on WAN1 the packet dies at isp.
#
# Proves, with tcpdump on the router's two uplinks and real connections from the internet host:
#  - BEFORE (reply routing switched off per interface, the documented off switch): a service on the
#    router and a port forward (DNAT to the LAN client) reached via WAN2 never answer, and the SYN/ACK
#    leaves by rtr-wan (WAN1)  -> the failing case of the gap report, same lane
#  - AFTER (default, on): both answer, the SYN/ACK leaves by rtr-wan2; the same service via WAN1 is
#    unchanged (reply on rtr-wan); IPv6 the same
#  - kernel state: the conntrack mark, the nft chains reply_in/reply_out, `ip rule fwmark 0x..000000/
#    0xff000000` + one table per uplink in both families, the rules vanish when switched off
#  - a gateway that changes address (the kernel default route of the device is replaced) moves the table at the next monitor tick
#    moves the table at the next monitor tick without any config change
#  - policy routing keeps its marks (a rule with a gateway still steers its traffic: no mark clash)
set -eu
. "$(dirname "$0")/lib.sh"

T=/t/laneb-reply
rm -rf "$T"; mkdir -p "$T"
DB=$T/config.db
export NO_COLOR=1 CLICOLOR=0 PATRONUS_INIT=direct PATRONUS_NET_DIR=$T/net PATRONUS_RUN_DIR=$T/run
export PATRONUS_APPLYD_SOCKET=$T/applyd.sock PATRONUS_GATEWAY_STATUS=$T/gateway-status.json
ISP2() { ip netns exec nl-isp2 "$@"; }
APPLYD_PID=
SRC2=192.0.2.10        # the internet host's address on the WAN2 side
SRC1=198.51.100.10     # ... on the WAN1 side

dump() {
  echo "--- debug: rtr rules/routes"; R ip -4 rule show; R ip -4 route show table all 2>/dev/null | grep -v '^local\|^broadcast' || true
  R ip -6 rule show || true
  echo "--- debug: conntrack / route get / listeners / ISP1 side"; R conntrack -L 2>&1 | head -8; R ip route get 192.0.2.10 2>&1; R ss -ltn 2>&1 | head -6
  INET ip route show 2>&1 | head -8; R ip neigh 2>&1; R ip -s link show rtr-wan 2>&1 | head -8; R nft list ruleset 2>&1 | grep -n "drop\|output\|reject"
  echo "--- debug: v6"; R ip -6 neigh 2>&1; R ip -6 route show table all 2>&1 | grep -v "^local\|^multicast" | head -14; R ip -6 addr show dev rtr-wan2 2>&1 | head -6; R conntrack -L -f ipv6 2>&1 | head -4
  echo "--- debug: v6 inet/isp2"; INET ip -6 addr 2>&1 | grep -v valid_lft; INET ip -6 route 2>&1 | head -8; INET ip -6 neigh 2>&1; ISP2 ip -6 route 2>&1 | head -8; ISP2 ip -6 neigh 2>&1; ISP2 sysctl net.ipv6.conf.all.forwarding 2>&1
  echo "--- debug: rp_filter"; R sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.conf.rtr-wan2.rp_filter net.ipv4.conf.rtr-wan.rp_filter 2>&1 || true
  echo "--- debug: nft"; R nft list chain inet patronus input 2>&1 | head -30 || true; R nft list chain inet patronus reply_in 2>&1 || true; R nft list chain inet patronus reply_out 2>&1 || true
  for f in "$T/applyd.log" "$NL_T/nl-web.log"; do [ -f "$f" ] && { echo "--- $f"; tail -30 "$f"; }; done; true
}
fail() { dump; [ -z "${NL_HOLD:-}" ] || sleep "$NL_HOLD"; nl_fail "$*"; }

second_wan() {
  ip netns del nl-isp2 2>/dev/null || true
  ip netns add nl-isp2; ip -n nl-isp2 link set lo up
  ip link add rtr-wan2 netns nl-rtr type veth peer name up0 netns nl-isp2
  ip link add down1 netns nl-isp2 type veth peer name inet1 netns nl-inet
  ISP2 ip addr add 100.64.0.1/24 dev up0; ISP2 ip link set up0 up
  ISP2 ip addr add 192.0.2.1/24 dev down1; ISP2 ip link set down1 up
  ISP2 sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
  ISP2 ip route add 198.51.100.0/24 via 192.0.2.10
  INET ip addr add 192.0.2.10/24 dev inet1; INET ip link set inet1 up
  INET ip route add 100.64.0.0/24 via 192.0.2.1
  R ip link set rtr-wan2 up
  # IPv6: WAN1 fd01::/64, WAN2 fd02::/64, internet host fd03::10 behind isp2 and fd04::10 behind isp
  ISP ip -6 addr add fd01::1/64 dev up0 nodad
  ISP sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
  ISP ip -6 addr add fd04::1/64 dev down0 nodad
  INET ip -6 addr add fd04::10/64 dev inet0 nodad
  ISP2 ip -6 addr add fd02::1/64 dev up0 nodad
  ISP2 ip -6 addr add fd03::1/64 dev down1 nodad
  INET ip -6 addr add fd03::10/64 dev inet1 nodad
  INET ip -6 route add fd01::/64 via fd04::1
  INET ip -6 route add fd02::/64 via fd03::1
  R ip -6 addr add fd01::2/64 dev rtr-wan nodad
  R ip -6 route add default via fd01::1 dev rtr-wan metric 100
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
wait_for() { # DESC SECONDS CMD...
  local d=$1 n=$2; shift 2
  for _ in $(seq 1 $((n * 4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
  fail "timed out after ${n}s waiting for: $d"
}

# probe SRC DST PORT: connect from the internet host (bound to SRC) to the router's DST:PORT while tcpdump
# watches both uplinks for packets FROM that port (the SYN/ACK). Sets GOT (curl body or "") and
# SEEN_WAN1 / SEEN_WAN2 = number of replies that left rtr-wan / rtr-wan2.
# (tcpdump prints to stdout, redirected here: a host AppArmor profile of tcpdump refuses -w/-r paths in the lab)
CAP=$T
GOT=; SEEN_WAN1=0; SEEN_WAN2=0
probe() {
  local src=$1 dst=$2 port=$3 fam=${4:-4} url lp=$((41000 + RANDOM % 20000))
  rm -f "$CAP"/cap1 "$CAP"/cap2 "$CAP"/cap3
  # count only this probe's connection (fixed client port): half-open flows of earlier probes keep
  # retransmitting their SYN/ACKs for a minute
  ip netns exec nl-rtr conntrack -F >/dev/null 2>&1 || true
  sleep 1
  ip netns exec nl-rtr timeout 8 tcpdump -nl -ni rtr-wan "tcp src port $port and tcp dst port $lp" >"$CAP/cap1" 2>"$CAP/err1" &
  local p1=$!
  ip netns exec nl-rtr timeout 8 tcpdump -nl -ni rtr-wan2 "tcp src port $port and tcp dst port $lp" >"$CAP/cap2" 2>"$CAP/err2" &
  local p2=$!
  ip netns exec nl-rtr timeout 8 tcpdump -nl -ni rtr-wan2 "tcp dst port $port" >"$CAP/cap3" 2>/dev/null &
  local p3=$!
  sleep 2
  case $fam in 4) url="http://$dst:$port/" ;; 6) url="http://[$dst]:$port/" ;; esac
  GOT=$(INET curl -s --interface "$src" --local-port "$lp" --max-time 4 "$url" 2>/dev/null || true)
  sleep 0.5
  kill "$p1" "$p2" "$p3" 2>/dev/null || true; wait "$p1" "$p2" "$p3" 2>/dev/null || true
  SEEN_IN=$(grep -c " > " "$CAP/cap3" || true)
  SEEN_WAN1=$(grep -c " > " "$CAP/cap1" || true)
  SEEN_WAN2=$(grep -c " > " "$CAP/cap2" || true)
  [ "$SEEN_WAN1" -ne 0 ] || sed 's/^/      tcpdump rtr-wan: /' "$CAP/err1" | head -4
  [ "$SEEN_WAN1" -eq 0 ] || sed 's/^/      rtr-wan: /' "$CAP/cap1" | head -4
  [ "$SEEN_WAN2" -eq 0 ] || sed 's/^/      rtr-wan2: /' "$CAP/cap2" | head -8
  echo "    probe $src -> $dst:$port: answer='${GOT}' packets in on rtr-wan2=$SEEN_IN, replies left by rtr-wan=$SEEN_WAN1 rtr-wan2=$SEEN_WAN2"
  # nothing seen at all (capture not ready, first neighbour solicitation): once more
  if [ -z "$GOT" ] && [ "$SEEN_WAN1" = 0 ] && [ "$SEEN_WAN2" = 0 ] && [ -z "${PROBE_RETRY:-}" ]; then
    echo "    (nothing captured, retrying once)"; PROBE_RETRY=1 probe "$@"
  fi
}

# the AFTER probes expect an answer: one retry covers a first IPv6 neighbour solicitation
probe_ok() { probe "$@"; [ -n "$GOT" ] || { echo "    (no answer, retrying once)"; probe "$@"; }; }

# --- 1. boot, second uplink on OPT1 --------------------------------------
nl_up; second_wan
nl_write_installer_toml
nl_apply "$DB" || { cat "$NL_OUT"; fail "boot apply"; }
nl_assert_router_baseline
applyd_start
nl_web_start "$DB"
nl_login

iface_body() { # REPLY_TO(true|false)
  printf '{"role":"opt1","ipv4_mode":"static","ipv4":["100.64.0.2/24"],"gateway4":"100.64.0.1","ipv6_mode":"static","ipv6":["fd02::2/64"],"gateway6":"fd02::1","reply_to":%s}' "$1"
}
# WAN1 is configured by the lab (unmanaged): switch its own reply routing off through the same API
wan1_body() { printf '{"role":"wan","ipv4_mode":"unmanaged","reply_to":%s}' "$1"; }

# services: one on the router itself (7777), one in the LAN behind a port forward (7778 -> client:7777)
nl_bg R python3 "$NL_T/nl-http.py" 0.0.0.0 7777
cat > "$T/http6.py" <<'EOF'
import http.server, socket, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"v6 sees {self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_INET6; allow_reuse_address = True; daemon_threads = True
    def server_bind(self):
        # v6 only: the IPv4 service owns 0.0.0.0:7777, a dual-stack socket would race it for the port
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "r", self.server_address[1]
S(("::", int(sys.argv[1])), H).serve_forever()
EOF
nl_bg R python3 "$T/http6.py" 7777
nl_bg C python3 "$NL_T/nl-http.py" 192.168.50.10 7777

# --- 2. BEFORE: reply routing switched off -> the failing case -----------
must 200 PUT /interfaces/rtr-wan2 "$(iface_body false)"
must 200 PUT /interfaces/rtr-wan "$(wan1_body false)"
nl_api GET /interfaces
python3 - "$NL_OUT" <<'EOF' || fail "reply_routing in /api/interfaces while off: $(cat "$NL_OUT")"
import json, sys
d = json.load(open(sys.argv[1]))
assert d["reply_routing"] == [], d["reply_routing"]
EOF
must 201 POST /firewall/rules '{"name":"svc-7777","chain":"input","action":"accept","interface":"@wan,@opt1","protocol":"tcp","port":"7777","description":"svc-7777"}'
must 201 POST /firewall/rules '{"name":"pf-7777","chain":"forward","action":"accept","interface":"@wan,@opt1","protocol":"tcp","destination":"192.168.50.10","port":"7777","description":"pf-7777"}'
must 201 POST /firewall/nat '{"name":"pf-8080","rule_type":"DNAT","interface":"@opt1","protocol":"tcp","external_port":"8080","target":"192.168.50.10:7777","description":"pf-8080"}'
R ip -4 route show default | sed 's/^/    main default: /'
[ "$(R ip -4 route show default | head -1 | grep -c rtr-wan\ )" = 1 ] || fail "the default route should be WAN1: $(R ip -4 route show default)"
! R nft list chain inet patronus reply_in >/dev/null 2>&1 || fail "reply_in chain exists while reply routing is off"
nl_ok "reply routing off: no reply chains, default route is WAN1"

echo "=== BEFORE the fix (reply routing off):"
probe $SRC2 100.64.0.2 7777
BEFORE_LOCAL="answer='$GOT' via-wan1=$SEEN_WAN1 via-wan2=$SEEN_WAN2"
[ -z "$GOT" ] && [ "$SEEN_WAN1" -ge 1 ] && [ "$SEEN_WAN1" -gt "$SEEN_WAN2" ] \
  || fail "reproduction: expected NO answer and the reply on rtr-wan, got $BEFORE_LOCAL"
nl_ok "REPRODUCED local service via WAN2: no answer, the reply left by WAN1 ($BEFORE_LOCAL)"
probe $SRC2 100.64.0.2 8080
BEFORE_DNAT="answer='$GOT' via-wan1=$SEEN_WAN1 via-wan2=$SEEN_WAN2"
[ -z "$GOT" ] || fail "reproduction: the port forward via WAN2 answered while reply routing is off"
nl_ok "REPRODUCED port forward via WAN2: no answer ($BEFORE_DNAT)"
printf 'local: %s\ndnat: %s\n' "$BEFORE_LOCAL" "$BEFORE_DNAT" > "$T/before.txt"

# --- 3. AFTER: on (the default) ------------------------------------------
must 200 PUT /interfaces/rtr-wan2 "$(iface_body true)"
must 200 PUT /interfaces/rtr-wan "$(wan1_body true)"
nl_api GET /interfaces
python3 - "$NL_OUT" <<'EOF' || fail "reply_routing in /api/interfaces: $(cat "$NL_OUT")"
import json, sys
d = json.load(open(sys.argv[1]))
r = {x["dev"]: x for x in d["reply_routing"]}
assert set(r) == {"rtr-wan", "rtr-wan2"}, r
assert r["rtr-wan"]["mark"] != r["rtr-wan2"]["mark"] and r["rtr-wan"]["mark"] % (1 << 24) == 0, r
EOF
nl_ok "GET /api/interfaces lists the uplinks with reply routing and their marks"
nl_assert_nft_has 'chain reply_in' 'chain reply_out' 'iifname "rtr-wan2" ct state new ct mark set' 'comment "reply-to rtr-wan2"' 'comment "reply-to restore rtr-wan2"'
rules=$(R ip -4 rule show); rules6=$(R ip -6 rule show)
grep -E 'fwmark 0x[0-9a-f]+000000/0xff000000 lookup [0-9]+' <<<"$rules" >/dev/null || fail "no reply fwmark rule (v4): $rules"
grep -E 'fwmark 0x[0-9a-f]+000000/0xff000000 lookup [0-9]+' <<<"$rules6" >/dev/null || fail "no reply fwmark rule (v6): $rules6"
nl_ok "ip rule fwmark .../0xff000000 in both families"
tbl2=$(grep -oE 'lookup [0-9]+' <<<"$(R ip -4 rule show | grep fwmark)" | awk '{print $2}' | sort -n | tail -1)
R ip -4 route show table "$tbl2" | grep 'default via 100.64.0.1 dev rtr-wan2' >/dev/null || fail "table $tbl2: $(R ip -4 route show table "$tbl2")"
R ip -6 route show table "$tbl2" | grep 'default via fd02::1 dev rtr-wan2' >/dev/null || fail "v6 table $tbl2: $(R ip -6 route show table "$tbl2")"
nl_ok "WAN2's own table $tbl2 holds its default route in both families"

echo "=== AFTER the fix (reply routing on, default route still WAN1):"
[ "$(R ip -4 route show default | head -1 | grep -c 'dev rtr-wan ')" = 1 ] || fail "default route moved: $(R ip -4 route show default)"
probe_ok $SRC2 100.64.0.2 7777
AFTER_LOCAL="answer='$GOT' via-wan1=$SEEN_WAN1 via-wan2=$SEEN_WAN2"
[ -n "$GOT" ] && [ "$SEEN_WAN2" -ge 1 ] && [ "$SEEN_WAN1" = 0 ] || fail "local service via WAN2: $AFTER_LOCAL"
nl_ok "service on the router reached via WAN2: the reply left by rtr-wan2 ($AFTER_LOCAL)"
grep -q "$SRC2" <<<"$GOT" || fail "the service saw a wrong peer: $GOT"
probe_ok $SRC2 100.64.0.2 8080
AFTER_DNAT="answer='$GOT' via-wan1=$SEEN_WAN1 via-wan2=$SEEN_WAN2"
# the forwarded reply (un-DNATed: source port 8080 again) must leave by WAN2
[ -n "$GOT" ] && [ "$SEEN_WAN2" -ge 1 ] && [ "$SEEN_WAN1" = 0 ] || fail "port forward via WAN2: $AFTER_DNAT"
nl_ok "port forward (DNAT to the LAN client) reached via WAN2 ($AFTER_DNAT)"
ct=$(R conntrack -L -p tcp 2>/dev/null | grep 'dport=8080' | head -1 || true)
echo "    conntrack: $ct"
grep -E 'mark=[0-9]+' <<<"$ct" >/dev/null && ! grep -q 'mark=0 ' <<<"$ct" || fail "the connection carries no reply-to conntrack mark: $ct"
nl_ok "the connection carries the WAN2 conntrack mark"
probe_ok $SRC1 203.0.113.2 7777
[ -n "$GOT" ] && [ "$SEEN_WAN1" -ge 1 ] && [ "$SEEN_WAN2" = 0 ] || fail "WAN1 service changed: answer='$GOT' via-wan1=$SEEN_WAN1 via-wan2=$SEEN_WAN2"
nl_ok "WAN1 unchanged: service via WAN1 answers, the reply leaves by rtr-wan"
# traffic from the LAN keeps using the default route (WAN1) and is masqueraded there
[ "$(C curl -s --max-time 4 "http://$NL_WWW/" | awk '{print $3}')" = "$NL_RTR_WAN" ] || fail "LAN traffic no longer leaves via WAN1"
nl_ok "LAN-originated traffic still leaves via WAN1 (default route)"

# --- 4. IPv6 ---------------------------------------------------------------
wait_for "fd02::2 usable" 15 sh -c "! ip netns exec nl-rtr ip -6 addr show dev rtr-wan2 | grep tentative >/dev/null"
probe_ok fd03::10 fd02::2 7777 6
[ -n "$GOT" ] && [ "$SEEN_WAN2" -ge 1 ] && [ "$SEEN_WAN1" = 0 ] || fail "IPv6 service via WAN2: answer='$GOT' wan1=$SEEN_WAN1 wan2=$SEEN_WAN2"
nl_ok "IPv6: service via WAN2 answered, the reply left by rtr-wan2"
probe_ok fd04::10 fd01::2 7777 6
[ -n "$GOT" ] && [ "$SEEN_WAN1" -ge 1 ] && [ "$SEEN_WAN2" = 0 ] || fail "IPv6 via WAN1: answer='$GOT' wan1=$SEEN_WAN1 wan2=$SEEN_WAN2"
nl_ok "IPv6: WAN1 unchanged"

# --- 5. a gateway that changes (DHCP/PPPoE stand-in) is followed -----------
# WAN2 without a configured gateway: the kernel's default route on the device is the "learned" one (what a
# DHCP lease, a PPPoE peer or an RA installs). Its next hop changes; no config change.
must 200 PUT /interfaces/rtr-wan2 '{"role":"opt1","ipv4_mode":"static","ipv4":["100.64.0.2/24"],"ipv6_mode":"static","ipv6":["fd02::2/64"],"reply_to":true}'
# a dynamic gateway row (no address) is how a DHCP/PPPoE WAN shows up in the store
must 201 POST /routing/gateways '{"name":"WAN2GW","interface":"@opt1","monitor_enabled":false}'
ISP2 ip addr add 100.64.0.9/24 dev up0
R ip -4 route replace default via 100.64.0.1 dev rtr-wan2 metric 201
R ip -6 route replace default via fd02::1 dev rtr-wan2 metric 201
tbl_has() { R ip "-$1" route show table "$tbl2" | grep "$2" >/dev/null; }
wait_for "learned v4 gateway in the WAN2 table" 15 tbl_has 4 'default via 100.64.0.1 dev rtr-wan2'
wait_for "learned v6 gateway in the WAN2 table" 15 tbl_has 6 'default via fd02::1 dev rtr-wan2'
nl_ok "the reply table learns the device's own default route (v4 and v6)"
R ip -4 route replace default via 100.64.0.9 dev rtr-wan2 metric 201
wait_for "table follows the new gateway" 20 tbl_has 4 'default via 100.64.0.9 dev rtr-wan2'
nl_ok "gateway of WAN2 changed to 100.64.0.9: its reply table followed within the monitor tick"
probe_ok $SRC2 100.64.0.2 7777
[ -n "$GOT" ] && [ "$SEEN_WAN2" -ge 1 ] && [ "$SEEN_WAN1" = 0 ] || fail "after the gateway change: answer='$GOT' wan1=$SEEN_WAN1 wan2=$SEEN_WAN2"
nl_ok "after the gateway change the service via WAN2 still answers by WAN2"

# --- 6. policy routing keeps its marks --------------------------------------
must 201 POST /firewall/rules '{"name":"pbr-8080","chain":"forward","action":"accept","interface":"@lan","protocol":"tcp","port":"8080","gateway":"WAN2GW","description":"pbr-8080"}'
nl_assert_nft_has 'chain pbr' 'meta mark set 0x00010001'
R ip -4 rule show | grep -E 'fwmark 0x10001 lookup 65537' >/dev/null || fail "policy fwmark rule is gone: $(R ip -4 rule show)"
R ip -4 rule show | grep -E 'fwmark 0x[0-9a-f]+000000/0xff000000' >/dev/null || fail "reply rule is gone: $(R ip -4 rule show)"
nl_ok "policy-routing mark 0x10001 and the reply-to marks live side by side"

# --- 7. switching one uplink off removes its rule, the other stays -----------
must 200 PUT /interfaces/rtr-wan2 '{"role":"opt1","ipv4_mode":"static","ipv4":["100.64.0.2/24"],"ipv6_mode":"static","ipv6":["fd02::2/64"],"reply_to":false}'
! R nft list chain inet patronus reply_in >/dev/null 2>&1 || fail "reply routing needs two uplinks; with one left the chains must go"
R ip -4 rule show | grep 'fwmark 0x[0-9a-f]*000000/0xff000000' >/dev/null && fail "reply rules left: $(R ip -4 rule show)"
nl_ok "reply routing off on one uplink: with a single uplink left nothing is rendered (rules and chains removed)"

echo "BEFORE: $(tr '\n' ';' < "$T/before.txt")"
echo "AFTER:  local: $AFTER_LOCAL; dnat: $AFTER_DNAT"
echo "lane-b-reply-routing: all assertions passed"
