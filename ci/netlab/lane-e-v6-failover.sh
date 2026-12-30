#!/usr/bin/env bash
# Lane E: IPv6 through a WAN failover (docs/IPV6-FAILOVER.md, claim C1900).
#
#   client ---- rtr-lan [ rtr ] rtr-wan  ---- isp1 ---- inet (2001:db8:f::10)
#   (SLAAC)        fda7:5f::/64   rtr-wan2 ---- isp2 ----'
#
# Each ISP is a real DHCPv6 server (ISC dhcpd: IA_NA + a /56 for prefix delegation, answering from a
# global address) plus radvd, and filters the source address like a real provider does (BCP 38: a packet
# whose source is not the customer's own prefix is dropped). The router (real dhcpcd, patronus applyd with
# its v6follow task, radvd or dnsmasq for the advertisements) is delegated a /64 for the LAN by BOTH ISPs.
#
# Proves, with real traffic and the advertisements read off the wire:
#  - the LAN carries three prefixes: the ULA and one delegated /64 per uplink; the router advertises the
#    active uplink's prefix preferred and the other one deprecated (preferred lifetime 0)
#  - a LAN client reaches the IPv6 internet from the active uplink's prefix
#  - cutting the primary line: the preferred prefix moves to the backup's /64 within seconds, the lost
#    prefix stays announced as deprecated (placeholder, never preferred), the client keeps IPv6
#    internet from the backup's prefix and no packet with a wrong source reaches the backup's ISP
#    once the advertisement is out
#  - restoring the line: the primary's prefix is preferred again and the client returns to it
#  - an uplink whose provider delegates nothing (SLAAC /64 only) carries the client through NAT66 of
#    the LAN's private prefix while the primary is cut
#  - all of it with both router-advertisement daemons (radvd, then dnsmasq)
set -eu
. "$(dirname "$0")/lib.sh"

T=/t/lanee6
rm -rf "$T"; mkdir -p "$T"
DB=$T/config.db
export NO_COLOR=1 CLICOLOR=0 PATRONUS_NET_DIR=$T/net PATRONUS_RUN_DIR=$T/run
export PATRONUS_APPLYD_SOCKET=$T/applyd.sock PATRONUS_GATEWAY_STATUS=$T/gateway-status.json
ISP2() { ip netns exec nl-isp2 "$@"; }
export -f ISP2
APPLYD_PID=
SERVER=2001:db8:f::10
LAN_ULA=fda7:5f::1/64

export DEBIAN_FRONTEND=noninteractive
command -v dhcpcd >/dev/null || apt-get install -y -qq dhcpcd5 >/dev/null 2>&1 || apt-get install -y -qq dhcpcd >/dev/null 2>&1 || apt-get install -y -qq dhcpcd-base >/dev/null
command -v radvd >/dev/null || apt-get install -y -qq radvd >/dev/null
command -v dhcpd >/dev/null || apt-get install -y -qq isc-dhcp-server >/dev/null
for t in dhcpcd radvd dhcpd dnsmasq python3; do command -v $t >/dev/null || nl_fail "$t is not installed"; done

dump() {
  echo "--- debug: rtr addresses"; R ip -6 -o addr 2>/dev/null | grep -v ' lo ' || true
  echo "--- debug: rtr v6 routes"; R ip -6 route 2>/dev/null || true
  echo "--- debug: client addresses"; C ip -6 -o addr 2>/dev/null || true
  echo "--- debug: v6follow"; cat "$NL_OUT" 2>/dev/null || true; echo
  R sh -c 'cat /etc/radvd.conf /etc/dnsmasq.conf 2>/dev/null; pgrep -a dnsmasq; pgrep -a radvd' || true
  for f in "$T/applyd.log" "$NL_T/nl-web.log" "$T"/dhcpcd-*.log; do [ -f "$f" ] && { echo "--- $f"; tail -25 "$f"; }; done
  ISP nft list ruleset 2>/dev/null | head -30 || true
  true
}
fail() { dump; nl_fail "$*"; }

applyd_start() {
  env PATRONUS_DB="$DB" RUST_LOG=info ip netns exec nl-rtr "$P" --db "$DB" applyd \
      --socket "$PATRONUS_APPLYD_SOCKET" --group nogroup >>"$T/applyd.log" 2>&1 &
  APPLYD_PID=$!
  for _ in $(seq 1 40); do [ -S "$PATRONUS_APPLYD_SOCKET" ] && return 0; sleep 0.25; done
  fail "patronus applyd did not create its socket"
}
cleanup() {
  [ -n "${NL_KEEP:-}" ] && return 0   # debugging: leave the lab standing
  nl_web_stop
  [ -n "$APPLYD_PID" ] && kill "$APPLYD_PID" 2>/dev/null || true
  nl_dhcp_cleanup
  pkill -x radvd 2>/dev/null || true
  rm -f /etc/init.d/radvd /etc/init.d/dnsmasq /etc/radvd.conf /etc/dnsmasq.conf /run/radvd-netlab.pid /run/dnsmasq-netlab.pid
  nl_down; ip netns del nl-isp2 2>/dev/null || true
}
trap cleanup EXIT

must() { # CODE METHOD PATH [JSON]
  local want=$1; shift
  nl_api "$@"
  [ "$NL_CODE" = "$want" ] || fail "$1 $2 -> $NL_CODE (want $want): $(cat "$NL_OUT")"
}
wait_for() { # DESC SECONDS CMD...  (a deadline, not a count: some checks listen for seconds)
  local d=$1 n=$2 end; shift 2
  end=$((SECONDS + n))
  while [ "$SECONDS" -lt "$end" ]; do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
  fail "timed out after ${n}s waiting for: $d"
}
now() { date +%s.%N; }

# --- tools -----------------------------------------------------------------
cat >"$NL_T/v6-http.py" <<'EOF'
# GET -> "src=<client address>" over IPv6
import http.server, socketserver, socket, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"src={self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_INET6; allow_reuse_address = True; daemon_threads = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]
S(("::", int(sys.argv[1])), H).serve_forever()
EOF
# What a host on the LAN sees on the wire: one router solicitation, then every advertisement for N seconds,
# printed as `<prefix> valid=<s> pref=<s>` (the last advertisement per prefix).
cat >"$NL_T/ra-dump.py" <<'EOF'
import socket, struct, sys, time, ipaddress
secs = float(sys.argv[1]) if len(sys.argv) > 1 else 4
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
words = [0xffffffff] * 8
words[134 >> 5] &= ~(1 << (134 & 31))
s.setsockopt(socket.IPPROTO_ICMPV6, 1, struct.pack("8I", *words))
idx = socket.if_nametoindex("lan0")
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.sendto(struct.pack("!BBHI", 133, 0, 0, 0), ("ff02::2", 0, 0, idx))
seen = {}
end = time.time() + secs
while time.time() < end:
    s.settimeout(max(0.1, end - time.time()))
    try:
        d, a = s.recvfrom(2048)
    except socket.timeout:
        break
    opts = d[16:]
    while len(opts) >= 8:
        t, l = opts[0], opts[1] * 8
        if l == 0: break
        if t == 3 and l >= 32:
            plen, flags, valid, pref = struct.unpack("!BBII", opts[2:12])
            seen[f"{ipaddress.IPv6Address(opts[16:32])}/{plen}"] = (valid, pref)
        opts = opts[l:]
for p, (v, pr) in sorted(seen.items()):
    print(f"{p} valid={v} pref={pr}")
EOF
cat >"$NL_T/radvd-shim" <<'SH'
#!/bin/sh
PIDF=/run/radvd-netlab.pid
alive() { [ -f $PIDF ] && kill -0 "$(cat $PIDF)" 2>/dev/null; }
run() { ip netns exec nl-rtr /usr/sbin/radvd -m stderr -C /etc/radvd.conf -p $PIDF; }
case "$1" in
  start) alive || run ;;
  stop) alive && kill "$(cat $PIDF)"; rm -f $PIDF ;;
  restart|reload)
    # wait for the old daemon to be really gone: a fixed 0.3 s sleep raced a slow runner (the new radvd then
    # refused to start next to the dying one and the restart reported failure with no output)
    if alive; then p=$(cat $PIDF); kill "$p"; n=0; while kill -0 "$p" 2>/dev/null && [ $n -lt 50 ]; do sleep 0.1; n=$((n+1)); done; fi
    rm -f $PIDF; run ;;
  status) alive ;;
esac
SH
install -m755 "$NL_T/radvd-shim" /etc/init.d/radvd
nl_dnsmasq_shim

# --- topology: two ISPs with a v6 internet behind both --------------------
build_isps() {
  ip netns del nl-isp2 2>/dev/null || true
  ip netns add nl-isp2; ip -n nl-isp2 link set lo up
  ip link add rtr-wan2 netns nl-rtr type veth peer name up0 netns nl-isp2
  ip link add down1 netns nl-isp2 type veth peer name inet1 netns nl-inet
  ISP2 ip addr add 100.64.0.1/24 dev up0; ISP2 ip link set up0 up
  R ip link set rtr-wan2 up
  # v6 internet: the server answers on a loopback address that both ISPs route to
  INET ip -6 addr add $SERVER/128 dev lo nodad
  ISP ip -6 addr add 2001:db8:a::1/64 dev down0 nodad
  INET ip -6 addr add 2001:db8:a::10/64 dev inet0 nodad
  ISP2 ip -6 addr add 2001:db8:b::1/64 dev down1 nodad; ISP2 ip link set down1 up
  INET ip -6 addr add 2001:db8:b::10/64 dev inet1 nodad; INET ip link set inet1 up
  ISP ip -6 route add $SERVER/128 via 2001:db8:a::10
  ISP2 ip -6 route add $SERVER/128 via 2001:db8:b::10
  INET ip -6 route add 2001:db8:1000::/40 via 2001:db8:a::1
  INET ip -6 route add 2001:db8:ffff:1::/64 via 2001:db8:a::1
  INET ip -6 route add 2001:db8:2000::/40 via 2001:db8:b::1
  INET ip -6 route add 2001:db8:ffff:2::/64 via 2001:db8:b::1
  for ns in ISP ISP2; do $ns sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'; done
  INET sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
  ISP ip -6 addr add 2001:db8:ffff:1::1/64 dev up0 nodad
  ISP2 ip -6 addr add 2001:db8:ffff:2::1/64 dev up0 nodad
  isp_daemons nl-isp up0 2001:db8:ffff:1 2001:db8:1000 2001:db8:10ff 1
  isp_daemons nl-isp2 up0 2001:db8:ffff:2 2001:db8:2000 2001:db8:20ff 2
  nl_bg INET python3 "$NL_T/v6-http.py" 8088
  for _ in $(seq 1 50); do INET sh -c "exec 3<>/dev/tcp/$SERVER/8088" 2>/dev/null && break; sleep 0.1; done
}
# isp_daemons NS DEV NET POOL POOLEND N: router advertisements with the managed flag, DHCPv6 (IA_NA + a /56), replies from
# a global address, and the provider's source-address filter (BCP 38) with a counter
isp_daemons() {
  local ns=$1 dev=$2 net=$3 pd=$4 pdend=$5 n=$6
  cat >"$NL_T/isp$n-radvd.conf" <<CONF
interface $dev { AdvSendAdvert on; AdvManagedFlag on; AdvOtherConfigFlag on; MinRtrAdvInterval 3; MaxRtrAdvInterval 6; AdvDefaultLifetime 1800;
  prefix $net::/64 { AdvOnLink on; AdvAutonomous off; }; };
CONF
  cat >"$NL_T/isp$n-dhcpd6.conf" <<CONF
default-lease-time 600;
max-lease-time 1200;
ddns-update-style none;
authoritative;
subnet6 $net::/64 {
    range6 $net::100 $net::200;
    prefix6 $pd:: $pdend:: /56;
}
CONF
  : >"$NL_T/isp$n-dhcpd6.leases"
  ip netns exec $ns radvd -n -C "$NL_T/isp$n-radvd.conf" -p "$NL_T/isp$n-radvd.pid" >/dev/null 2>&1 & NL_PIDS+=($!)
  ip netns exec $ns dhcpd -6 -d -pf "$NL_T/isp$n-dhcpd.pid" -cf "$NL_T/isp$n-dhcpd6.conf" -lf "$NL_T/isp$n-dhcpd6.leases" $dev >/dev/null 2>&1 & NL_PIDS+=($!)
  cat >"$NL_T/isp$n.nft" <<NFT
table ip6 isp_src {
    chain post { type nat hook postrouting priority 100; ip6 saddr fe80::/10 udp sport 547 udp dport 546 snat to $net::1; }
}
table ip6 isp_bcp38 {
    set bad { type ipv6_addr; flags dynamic; size 64; }
    chain bcp { type filter hook forward priority 0; policy accept;
        iifname "$dev" ip6 saddr != { $pd::/40, $net::/64 } add @bad { ip6 saddr } counter drop comment "bcp38"; }
}
NFT
  ip netns exec $ns nft -f "$NL_T/isp$n.nft" || nl_fail "ISP $n: filter and source rewrite"
}
# the primary's provider comes back: a link that went down loses its IPv6 address and the route to the customer's
# delegated block; a real provider's DHCPv6 server installs that route when it delegates, the lab does it here
isp1_up() {
  ISP ip link set up0 up
  ISP ip -6 addr replace 2001:db8:ffff:1::1/64 dev up0 nodad
  ISP ip -6 route replace 2001:db8:1000::/40 via "$RLL" dev up0
}
bcp38_drops() { # NS -> packets the provider's source filter dropped
  ip netns exec "$1" nft list table ip6 isp_bcp38 | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p' | head -1
}
# the sources the provider's filter dropped (diagnosis: a failure names the offending address)
bcp38_sources() { ip netns exec "$1" nft list set ip6 isp_bcp38 bad 2>&1 | tr -s ' \t\n' ' '; }
# wait until the provider's filter has been quiet for $2 s (default 10): the tail of connections started before the move (a closed socket
# retransmits its FIN/SYN from the old address with growing gaps) must be over before the counter is the reference for NEW connections;
# returns when quiet, or after 90 s (then the comparison below still decides, and names the sources)
bcp38_quiet() { local ns=$1 q=${2:-10} last cur still=0 i=0
  last=$(bcp38_drops "$ns"); last=${last:-0}
  while [ "$still" -lt "$q" ] && [ "$i" -lt 90 ]; do
    sleep 1; i=$((i+1)); cur=$(bcp38_drops "$ns"); cur=${cur:-0}
    if [ "$cur" = "$last" ]; then still=$((still+1)); else still=0; last=$cur; fi
  done
}

# --- helpers on the LAN ----------------------------------------------------
v6_src() { C curl -6 -s -m 3 "http://[$SERVER]:8088/" | sed -n 's/^src=//p'; }
client_uses() { local s; s=$(v6_src) || return 1; case "$s" in "$1"*) return 0 ;; *) return 1 ;; esac; }
lan_addr_line() { R ip -6 -o addr show dev "$NL_LAN_IF" scope global; }
# the advertisement does not announce PREFIX-TEXT as a preferred prefix (deprecated, or left out: dnsmasq does not
# announce a prefix it only ever saw deprecated)
ra_not_preferred() {
  local out; out=$(C python3 "$NL_T/ra-dump.py" 5) || return 1
  ! grep -E "^$1[0-9a-f:]*/64 valid=[0-9]+ pref=[1-9][0-9]*$" <<<"$out" >/dev/null && grep -E "^[0-9a-f:]+/64" <<<"$out" >/dev/null
}
ra_has() { # PREFIX-TEXT PATTERN
  local out; out=$(C python3 "$NL_T/ra-dump.py" 5) || return 1
  grep -E "^$1.*$2" <<<"$out" >/dev/null
}

# --- 1. boot, topology, the three prefixes ---------------------------------
nl_forget_dhcp_leases
nl_dnsmasq_shim
nl_write_installer_toml
nl_boot "$DB"
build_isps
RLL=$(R ip -6 -o addr show dev rtr-wan scope link | awk '{print $4}' | cut -d/ -f1 | head -1)
R2LL=$(R ip -6 -o addr show dev rtr-wan2 scope link | awk '{print $4}' | cut -d/ -f1 | head -1)
[ -n "$RLL" ] && [ -n "$R2LL" ] || fail "the router's uplinks have no link-local address"
# each provider routes the delegated block to the router that holds it
ISP ip -6 route add 2001:db8:1000::/40 via "$RLL" dev up0
ISP2 ip -6 route add 2001:db8:2000::/40 via "$R2LL" dev up0

applyd_start
nl_web_start "$DB"; nl_login
must 200 PUT /interfaces/$NL_LAN_IF '{"role":"lan","ipv4_mode":"static","ipv4":["192.168.50.1/24"],"ipv6_mode":"static","ipv6":["'$LAN_ULA'"],"force":true}'
must 200 PUT /interfaces/$NL_WAN_IF '{"role":"wan","ipv4_mode":"static","ipv4":["203.0.113.2/24"],"gateway4":"203.0.113.1","ipv6_mode":"dhcp6","pd_downstream":["'$NL_LAN_IF'"],"force":true}'
must 200 PUT /interfaces/rtr-wan2 '{"role":"opt1","ipv4_mode":"static","ipv4":["100.64.0.2/24"],"gateway4":"100.64.0.1","ipv6_mode":"dhcp6","pd_downstream":["'$NL_LAN_IF'"],"force":true}'
nl_ok "both uplinks ask their provider for a delegated prefix for $NL_LAN_IF"
must 200 PUT /dhcp/settings '{"backend":"dnsmasq","ra_backend":"radvd"}'
must 201 POST /dhcp/ra '{"interface":"@lan","mode":"slaac","min_interval":3,"max_interval":6}'

P1=2001:db8:10ff
P2=2001:db8:20ff
has_prefixes() { lan_addr_line | grep "inet6 $P1:" >/dev/null && lan_addr_line | grep "inet6 $P2:" >/dev/null; }
wait_for "a delegated /64 from each uplink on the LAN" 120 has_prefixes
nl_ok "the LAN carries a delegated /64 from each uplink and the ULA: $(lan_addr_line | awk '{print $4}' | tr '\n' ' ')"
[ "$(sqlite3 "$DB" "SELECT count(*) FROM interfaces WHERE pd_downstream LIKE '%$NL_LAN_IF%'")" = 2 ] || fail "both delegations are in the store"

# --- 2. the active uplink's prefix is the preferred one --------------------
scenario() { # BACKEND: failover, withdrawn prefix, failback
  local be=$1
  wait_for "[${be}] the primary's prefix preferred, the backup's deprecated on the LAN" 30 sh -c \
    "ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep 'inet6 $P1:' | grep -v deprecated && ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep 'inet6 $P2:' | grep deprecated"
  nl_ok "[${be}] the router keeps the primary's /64 preferred and the backup's /64 deprecated"
  wait_for "[${be}] the advertisement no longer announces the backup prefix as preferred" 30 ra_not_preferred "$P2"
  local ra; ra=$(C python3 "$NL_T/ra-dump.py" 6)
  grep -E "^$P1[0-9a-f:]*/64 valid=[0-9]+ pref=[1-9][0-9]*$" <<<"$ra" >/dev/null || { echo "$ra"; fail "[${be}] primary prefix not advertised preferred: $ra"; }
  if grep -E "^$P2[0-9a-f:]*/64 valid=[0-9]+ pref=[1-9][0-9]*$" <<<"$ra" >/dev/null; then fail "[${be}] backup prefix advertised preferred: $ra"; fi
  nl_ok "[${be}] advertisement: primary preferred, backup not preferred ($(tr '\n' ' ' <<<"$ra"))"
  wait_for "[${be}] the client sources from the primary's prefix" 30 client_uses "$P1"
  nl_ok "[${be}] the LAN client reaches the IPv6 internet from the primary's prefix ($(v6_src))"

  # the primary line is cut (carrier lost on the provider side)
  local d1; d1=$(bcp38_drops nl-isp2); d1=${d1:-0}
  local t0; t0=$(now)
  ISP ip link set up0 down
  wait_for "[${be}] the primary's prefix is deprecated and the backup's preferred on the LAN" 30 sh -c \
    "ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep 'inet6 $P2:' | grep -v deprecated"
  local t1; t1=$(now)
  wait_for "[${be}] the client sources from the backup's prefix and reaches the internet" 30 client_uses "$P2"
  local t2; t2=$(now)
  nl_ok "[${be}] failover: preferred prefix moved on the router in $(python3 -c "print(f'{$t1-$t0:.1f}')") s, client on the backup's prefix with working IPv6 after $(python3 -c "print(f'{$t2-$t0:.1f}')") s"
  python3 -c "import sys; sys.exit(0 if $t2-$t0 < 20 else 1)" || fail "[${be}] failover took longer than 20 s"
  wait_for "[${be}] the lost prefix is kept announced as a deprecated placeholder" 15 sh -c \
    "ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep 'inet6 $P1:[0-9a-f:]*feed' | grep deprecated"
  nl_ok "[${be}] the primary's lost prefix stays on the LAN as a deprecated placeholder (kernel: preferred_lft 0)"
  wait_for "[${be}] the advertisement no longer announces the lost prefix as preferred" 30 ra_not_preferred "$P1"
  ra=$(C python3 "$NL_T/ra-dump.py" 6)
  grep -E "^$P2[0-9a-f:]*/64 valid=[0-9]+ pref=[1-9][0-9]*$" <<<"$ra" >/dev/null || fail "[${be}] backup prefix not advertised preferred after the failover: $ra"
  nl_ok "[${be}] advertisement after the cut: $(tr '\n' ' ' <<<"$ra")"
  nl_api GET /svc/v6follow >/dev/null
  grep -q '"withdrawn"' "$NL_OUT" || fail "[${be}] the page does not list the lost prefix as withdrawn: $(cat "$NL_OUT")"
  # the client's own address of the lost prefix is deprecated now, so it stays unused
  # the kernel flags the address "deprecated" from its own timer, so a one-shot read right after the RA can see preferred_lft 0sec without the
  # flag yet (run 6076 dnsmasq): accept either, and give the flag a few seconds
  client_p1_deprecated() { local a; a=$(C ip -6 -o addr show dev lan0 scope global | grep "inet6 $P1:") || return 1; grep -Eq 'deprecated|preferred_lft 0sec' <<<"$a"; }
  wait_for "[${be}] the client's address of the lost prefix is deprecated (stays unused)" 10 client_p1_deprecated
  # settled: more connections never carry the wrong source into the backup's provider filter
  bcp38_quiet nl-isp2 10
  d1=$(bcp38_drops nl-isp2); d1=${d1:-0}
  # a connection that gets no answer at all (one 3 s curl timeout on a loaded shared runner, run 8862 dnsmasq) is retried up to 3 times;
  # a connection that DOES arrive from any source other than the backup's prefix fails at once, and the provider's source-filter drop
  # counter below still has to stay flat, so a real wrong-source regression is not masked
  for _ in 1 2 3 4 5 6; do
    s=""
    for try in 1 2 3; do s=$(v6_src) && [ -n "$s" ] && break; s=""; sleep 1; done
    [ -n "$s" ] || fail "[${be}] connection through the backup failed (no answer after 3 tries)"
    case "$s" in "$P2"*) ;; *) fail "[${be}] connection through the backup came from $s, not the backup's prefix" ;; esac
  done
  [ "$(bcp38_drops nl-isp2)" = "$d1" ] || fail "[${be}] the backup's provider dropped packets with a foreign source after the prefix had moved (counter $d1 -> $(bcp38_drops nl-isp2); sources: $(bcp38_sources nl-isp2))"
  nl_ok "[${be}] six more connections: all from the backup's prefix, none dropped by the provider's source filter"

  # the line is back
  t0=$(now)
  isp1_up
  wait_for "[${be}] the primary's prefix is preferred again on the LAN" 120 sh -c \
    "ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep 'inet6 $P1:' | grep -v deprecated | grep -v feed && ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep 'inet6 $P2:' | grep deprecated"
  wait_for "[${be}] the client sources from the primary's prefix again" 60 client_uses "$P1"
  nl_ok "[${be}] failback: primary's prefix preferred again, client back on it after $(python3 -c "print(f'{$(now)-$t0:.1f}')") s"
  wait_for "[${be}] the placeholder is gone" 20 sh -c \
    "! ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep feed"
  nl_ok "[${be}] the placeholder was removed when the real delegation returned"
}
scenario radvd

# --- 3. the same with dnsmasq as the router-advertisement daemon -----------
must 200 PUT /dhcp/settings '{"backend":"dnsmasq","ra_backend":"dnsmasq"}'
wait_for "radvd stopped, dnsmasq advertising" 30 sh -c 'pgrep -x dnsmasq >/dev/null'
nl_ok "RA backend switched to dnsmasq"
scenario dnsmasq

# --- 4. an uplink that delegates nothing: NAT66 of the LAN's private prefix --
# the backup's provider now only advertises a SLAAC /64 (no DHCPv6), as a CGNAT/consumer router does
sed -i 's/AdvManagedFlag on; AdvOtherConfigFlag on;/AdvManagedFlag off; AdvOtherConfigFlag off;/; s/AdvAutonomous off/AdvAutonomous on/' "$NL_T/isp2-radvd.conf"
kill -HUP "$(cat "$NL_T/isp2-radvd.pid")" 2>/dev/null || pkill -HUP -f 'isp2-radvd.conf' || true
pkill -f 'isp2-dhcpd6.conf' || true
must 200 PUT /interfaces/rtr-wan2 '{"role":"opt1","ipv4_mode":"static","ipv4":["100.64.0.2/24"],"gateway4":"100.64.0.1","ipv6_mode":"slaac","pd_downstream":[],"force":true}'
must 200 PUT /svc/v6follow '{"nat_wans":"@opt1"}'
wslaac() { R ip -6 -o addr show dev rtr-wan2 scope global | grep 'inet6 2001:db8:ffff:2:' >/dev/null; }
wait_for "the backup uplink configured its SLAAC /64" 40 wslaac
nl_ok "the backup uplink got a SLAAC /64 from its provider and delegates no prefix"
wait_for "the masquerade rule exists" 20 sh -c "ip netns exec nl-rtr nft list table ip6 patronus_v6nat | grep 'oifname \"rtr-wan2\" ip6 saddr fda7:5f::/64 masquerade'"
nl_ok "NAT66: the LAN's private fda7:5f::/64 is masqueraded out of rtr-wan2 (the router's own nft table patronus_v6nat)"
# the delegation of the backup is gone: its prefix left the LAN, only the primary's /64 and the ULA remain
ISP ip link set up0 down
wait_for "the client reaches the IPv6 internet through the backup with its private prefix, masqueraded" 40 client_uses 2001:db8:ffff:2:
nl_ok "primary cut: the client's private prefix is masqueraded behind the backup's address ($(v6_src))"
wait_for "no preferred delegated prefix is left on the LAN" 20 sh -c \
  "! ip netns exec nl-rtr ip -6 -o addr show dev $NL_LAN_IF scope global | grep -E 'inet6 2001:db8:[12]0' | grep -v deprecated"
isp1_up
wait_for "the primary's prefix is back and the client uses it again" 120 client_uses "$P1"
nl_ok "primary restored: the client is back on the primary's prefix ($(v6_src))"

# --- 5. switched off, nothing is touched -----------------------------------
must 200 PUT /svc/v6follow '{"enabled":false,"nat_wans":""}'
wait_for "the NAT66 table is removed when following is off" 20 sh -c "! ip netns exec nl-rtr nft list table ip6 patronus_v6nat"
nl_ok "following off: the NAT66 table is gone"
echo "PASS lane-e-v6-failover"
