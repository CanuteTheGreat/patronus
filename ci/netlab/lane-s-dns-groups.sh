#!/usr/bin/env bash
# Lane S: per-group DNS filtering (docs/DNS-FILTERING.md "Per-group filtering", claim C1385). Real Unbound with RPZ zones
# scoped by tags, real DHCP (dnsmasq as the server, udhcpc as the client), real IPv6 neighbours, real DNS queries from
# client namespaces on the LAN bridge. Proves:
#   - three policies at once: None (no list at all), Standard (the global selection, default for every device) and a
#     custom strict one (its own lists + one shared with Standard): each client sees exactly its own blocking;
#   - the None client is never blocked by a global list (catalog lists, hand-made block list, allow list untouched);
#   - an unknown client (not enrolled) gets the default policy, and changing the default moves it;
#   - a list used by two policies is ONE zone (loaded once), measured: Unbound's memory does not double;
#   - a client on a dynamic DHCP lease (no reserved address) is mapped; moving its group moves its policy and the
#     resolver re-reads its config WITHOUT a restart (same pid);
#   - an IPv6-only client is mapped from the neighbour table;
#   - a policy's own allow rule beats its lists; "test this device" says what resolves and which list decided;
#   - blocked answers are counted per policy;
#   - router tier (dnsmasq forwarder): the UI says it filters for everyone, and it does.
set -Eeuo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-s-dnsg.db
UP=198.51.100.54      # upstream DNS: every name under lab.example -> www
LS=198.51.100.55      # list server
L=$NL_T/dnsg-lists
export PATRONUS_DNSFILTER_TICK_SECS=1 PATRONUS_DNSFILTER_DUE_SECS=3 PATRONUS_DNSMAP_TICK_SECS=1 PATRONUS_DNSMAP_MIN_SECS=1
unbound_pid() { pgrep -x unbound | head -1; }
unbound_alive() { ps -eo stat=,comm= | awk '$2=="unbound" && $1 !~ /^Z/ {f=1} END{exit !f}'; }
rm -f "$DB" "$NL_T/nl-jar"
pkill -x unbound 2>/dev/null || true; rm -f /run/unbound.pid
rm -rf /var/lib/patronus/dnsbl /var/log/unbound "$L" /var/lib/misc/dnsmasq.leases
mkdir -p "$L" /var/lib/misc
lane_cleanup() { pkill -x unbound 2>/dev/null; pkill -x dnsmasq 2>/dev/null; pkill -f '[l]ab-dhcpd' 2>/dev/null; pkill -f '[d]nsf-http.py' 2>/dev/null
  rm -f /run/unbound.pid /run/openrc/started/unbound /run/openrc/started/dnsmasq /run/dnsmasq-netlab.pid /etc/init.d/dnsmasq /etc/dnsmasq.conf \
        /usr/local/bin/lab-dhcpd /var/lib/misc/dnsmasq.leases /var/log/patronus-dnsmasq.log
  rm -rf /var/lib/patronus/dnsbl; sleep 0.5; }
trap 'rc=$?; set +e; lane_cleanup; exit $rc' EXIT

# --- the lists -----------------------------------------------------------------------------------------------------------
printf '0.0.0.0 std-only.lab.example\n0.0.0.0 allowed-std.lab.example\n' > "$L/std.hosts"
printf 'strict-only.lab.example\npermit.lab.example\n' > "$L/strict.txt"
python3 - "$L/shared.txt" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    f.write("shared.lab.example\n")
    for i in range(120000):
        f.write("s%d.shared-big.lab.example\n" % i)
PY
cat > "$NL_T/dnsg-http.py" <<'PY'
import functools, http.server, socketserver, sys
addr, port, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class S(http.server.ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = addr, port
S((addr, port), functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)).serve_forever()
PY
cat > "$NL_T/dnsg-ask.py" <<'PY'
import socket, struct, sys
name, qtype, server = sys.argv[1], sys.argv[2], sys.argv[3]
T = {"A": 1, "AAAA": 28}[qtype]
q = struct.pack("!HHHHHH", 0x4321, 0x0100, 1, 0, 0, 0)
for l in name.split("."): q += bytes([len(l)]) + l.encode()
q += b"\x00" + struct.pack("!HH", T, 1)
s = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6)
s.sendto(q, (server, 53)); d, _ = s.recvfrom(4096)
rcode = d[3] & 15; an = struct.unpack("!H", d[6:8])[0]
i = 12
while d[i]: i += d[i] + 1
i += 5
out = []
for _ in range(an):
    if d[i] & 0xC0 == 0xC0: i += 2
    else:
        while d[i]: i += d[i] + 1
        i += 1
    t, _c, _ttl, ln = struct.unpack("!HHIH", d[i:i+10]); i += 10
    if t == 1: out.append(socket.inet_ntoa(d[i:i+4]))
    elif t == 28: out.append(socket.inet_ntop(socket.AF_INET6, d[i:i+16]))
    i += ln
print("rcode=%d answers=%s" % (rcode, ",".join(sorted(out)) or "none"))
PY

# --- helpers -------------------------------------------------------------------------------------------------------------
X() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
ask() { X "$1" python3 "$NL_T/dnsg-ask.py" "$2" "${3:-A}" "${4:-192.168.50.1}" 2>&1 || true; }
is_nx() { case "$(ask "$1" "$2" "${3:-A}" "${4:-192.168.50.1}")" in *rcode=3*) return 0 ;; esac; return 1; }
is_ok() { case "$(ask "$1" "$2" "${3:-A}" "${4:-192.168.50.1}")" in *rcode=0*answers=198.51.100.10*) return 0 ;; esac; return 1; }
blocked() { nl_wait "${4:-20}" is_nx "$1" "$2" "${3:-A}" "${5:-192.168.50.1}" || nl_fail "$1: $2 should be blocked, got: $(ask "$1" "$2" "${3:-A}" "${5:-192.168.50.1}")"; nl_ok "$1: $2 -> NXDOMAIN (blocked)"; }
resolves() { nl_wait "${4:-20}" is_ok "$1" "$2" "${3:-A}" "${5:-192.168.50.1}" || nl_fail "$1: $2 should resolve, got: $(ask "$1" "$2" "${3:-A}" "${5:-192.168.50.1}")"; nl_ok "$1: $2 resolves"; }
jq_() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$NL_OUT" "$1"; }
jq_t() { [ "$(jq_ "$1")" = True ]; }
ovr() { nl_api GET /dns-policy/overview; [ "$NL_CODE" = 200 ] || nl_fail "GET /dns-policy/overview: $NL_CODE $(cat "$NL_OUT")"; }
pid_of() { sqlite3 "$DB" "SELECT id FROM seg_dns_policies WHERE name='$1'"; }
dev_id() { sqlite3 "$DB" "SELECT id FROM seg_devices WHERE name='$1'"; }
grp_id() { sqlite3 "$DB" "SELECT id FROM seg_groups WHERE name='$1'"; }
rss() { awk '/VmRSS/ {print $2}' /proc/"$(unbound_pid)"/status; }
assign() { nl_api_ok "assign $1 $2" POST /segmentation/dns/assign "{\"kind\":\"$1\",\"id\":$2,\"policy_id\":$3}"; }
start_inet() {
  INET ip addr add $UP/24 dev inet0 2>/dev/null || true
  INET ip addr add $LS/24 dev inet0 2>/dev/null || true
  nl_bg INET dnsmasq --no-daemon --no-resolv --no-hosts --user=root --bind-interfaces \
    --listen-address=$UP --pid-file=/tmp/nl-dnsmasq-up.pid --address=/lab.example/$NL_WWW
  nl_bg INET sh -c "exec python3 $NL_T/dnsg-http.py $LS 8000 $L > $NL_T/dnsg-lists.log 2>&1"
  for _ in $(seq 1 40); do INET bash -c "exec 3<>/dev/tcp/$LS/8000" 2>/dev/null && return 0; sleep 0.25; done
  nl_fail "list server did not start"
}

# --- topology: LAN = bridge br0; clients none / std / dyn (DHCP) / v6 ----------------------------------------------------
MAC_NONE=02:aa:00:00:00:41; MAC_STD=02:aa:00:00:00:42; MAC_DYN=02:aa:00:00:00:43; MAC_V6=02:aa:00:00:00:44
echo "=== boot: LAN bridge with four enrolled clients, one more that nobody enrolled"
nl_up
R ip addr flush dev "$NL_LAN_IF"
R ip link add br0 type bridge; R ip link set br0 up; R ip link set "$NL_LAN_IF" master br0
R ip addr add 192.168.50.1/24 dev br0
R ip addr add fd00:50::1/64 dev br0 nodad
for spec in "nl-none 41 $MAC_NONE" "nl-std 42 $MAC_STD" "nl-dyn 43 $MAC_DYN" "nl-v6 44 $MAC_V6"; do
  set -- $spec
  ip netns add "$1"; ip -n "$1" link set lo up
  ip link add "p$2" netns nl-rtr type veth peer name eth0 netns "$1"
  R ip link set "p$2" master br0; R ip link set "p$2" up
  X "$1" ip link set eth0 address "$3"; X "$1" ip link set eth0 up
done
for ns in nl-none nl-std; do
  n=${ns#nl-}; ip=$([ "$n" = none ] && echo 41 || echo 42)
  X $ns ip addr add 192.168.50.$ip/24 dev eth0; X $ns ip route add default via 192.168.50.1
done
X nl-v6 ip addr add fd00:50::44/64 dev eth0 nodad
C ip link set lan0 address 02:aa:00:00:00:10
printf '[network]\nwan_interfaces = ["%s"]\nlan_interfaces = ["br0"]\n' "$NL_WAN_IF" > "$NL_TOML"
nl_apply "$DB" --phase sysctl || { cat "$NL_OUT"; nl_fail "patronus apply (seed) failed"; }
sqlite3 "$DB" "INSERT OR IGNORE INTO interface_addresses (interface_name, address, prefix_len, family) VALUES ('br0','192.168.50.1',24,'ipv4');
               INSERT OR IGNORE INTO interface_addresses (interface_name, address, prefix_len, family) VALUES ('br0','fd00:50::1',64,'ipv6');
               UPDATE interfaces SET ipv4_mode='static', ipv6_mode='static' WHERE name='br0';
               INSERT OR REPLACE INTO lan_settings (key, value, updated_at) VALUES ('dns.mode','disabled',0)"
nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "boot apply failed"; }
start_inet
# enrolled devices (the segmentation API would also write DHCP reservations: this lane is about DNS)
sqlite3 "$DB" "INSERT INTO seg_groups (name, description, intra, internet, quarantine, builtin) VALUES ('g-strict','','1','allow',0,0),('g-none','','1','allow',0,0);
 INSERT INTO seg_devices (name, mac, group_id, kind, segment, ip4, state, created_at) VALUES
  ('d-none','$MAC_NONE',(SELECT id FROM seg_groups WHERE name='home'),'wired','@lan','192.168.50.41','active',0),
  ('d-std','$MAC_STD',(SELECT id FROM seg_groups WHERE name='home'),'wired','@lan','192.168.50.42','active',0),
  ('d-dyn','$MAC_DYN',(SELECT id FROM seg_groups WHERE name='g-strict'),'wired','@lan',NULL,'active',0),
  ('d-v6','$MAC_V6',(SELECT id FROM seg_groups WHERE name='g-strict'),'wired','@lan',NULL,'active',0),
  ('d-pin','02:aa:00:00:00:45',(SELECT id FROM seg_groups WHERE name='g-strict'),'wired','@lan','192.168.50.45','active',0)"
nl_web_start "$DB"; nl_login

echo "=== catalog lists, a hand-made block, an allow entry; resolver mode"
nl_api_ok "dns settings" PUT /dns/settings "{\"mode\":\"resolver\",\"dnssec\":false,\"upstreams\":\"$UP\",\"log_queries\":false}"
nl_api_ok "std list" POST /dns-filter/lists "{\"name\":\"lab-std\",\"url\":\"http://$LS:8000/std.hosts\",\"format\":\"hosts\"}"
nl_api_ok "shared list (global too)" POST /dns-filter/lists "{\"name\":\"lab-shared\",\"url\":\"http://$LS:8000/shared.txt\",\"format\":\"domains\",\"subdomains\":true}"
nl_api_ok "hand-made block" POST /dns/blocklist '{"domain":"manual.lab.example"}'
nl_api_ok "allow entry" POST /dns-filter/allow '{"kind":"domain","pattern":"allowed-std.lab.example"}'
nl_wait 40 unbound_alive || { tail -20 "$NL_T/nl-web.log"; nl_fail "unbound did not start"; }
# a list only the strict policy uses: subscribed switched off (policy use only), then picked by name
nl_api_ok "strict-only list" POST /dns-filter/lists "{\"name\":\"lab-strict\",\"url\":\"http://$LS:8000/strict.txt\",\"format\":\"domains\",\"subdomains\":true,\"enabled\":false}"
resolves nl-std fine.lab.example
blocked nl-std std-only.lab.example
blocked nl-std shared.lab.example
blocked nl-std manual.lab.example
resolves nl-std allowed-std.lab.example
resolves nl-std strict-only.lab.example
nl_ok "before any policy: everyone is filtered by the global selection (standard)"
RSS_A=$(rss)

echo "=== built-in policies, a custom strict policy, assignment"
ovr
for n in none standard strict; do jq_t "any(p['name']=='$n' and p['builtin'] for p in d['policies'])" || nl_fail "no built-in policy $n: $(cat "$NL_OUT")"; done
jq_t "[p for p in d['policies'] if p['name']=='standard'][0]['is_default']" || nl_fail "standard is not the default"
jq_t "d['per_group'] and 'loaded once' in d['scope_note']" || nl_fail "scope note: $(jq_ "d['scope_note']")"
jq_t "[p for p in d['policies'] if p['name']=='none'][0]['effective_lists']==[] and [p for p in d['policies'] if p['name']=='none'][0]['lists_mode']=='none'" || nl_fail "none must filter with nothing"
jq_t "set([p for p in d['policies'] if p['name']=='strict'][0]['lists'])=={'hagezi-pro-plus','hagezi-tif-mini','phishing-army'}" || nl_fail "strict lists"
nl_ok "none, standard (default) and strict ship; strict names Hagezi Pro++, TIF and Phishing Army"
nl_api POST /segmentation/dns/policies '{"name":"labstrict","lists_mode":"custom","lists":["no-such-list"]}'; [ "$NL_CODE" = 400 ] || nl_fail "unknown list accepted: $NL_CODE"
nl_api POST /segmentation/dns/policies '{"name":"labstrict","lists_mode":"sometimes"}'; [ "$NL_CODE" = 400 ] || nl_fail "bad mode accepted: $NL_CODE"
nl_api_ok "labstrict" POST /segmentation/dns/policies '{"name":"labstrict","lists_mode":"custom","lists":["lab-strict","lab-shared"],"description":"strict lab policy"}'
LABSTRICT=$(pid_of labstrict); NONE=$(pid_of none); STANDARD=$(pid_of standard)
nl_api_ok "permit rule" POST /segmentation/dns/policies/"$LABSTRICT"/rules '{"action":"allow","domain":"permit.lab.example"}'
nl_api DELETE /segmentation/dns/policies/"$NONE"; [ "$NL_CODE" = 400 ] || nl_fail "a built-in policy was deleted ($NL_CODE)"
assign device "$(dev_id d-none)" "$NONE"
assign group "$(grp_id g-strict)" "$LABSTRICT"
assign device "$(dev_id d-pin)" "$LABSTRICT"   # a reserved client pinned to it: the policy (and its zones) stay in use whoever moves
assign group "$(grp_id g-none)" "$NONE"

echo "=== each client sees exactly its own blocking (IPv4: reserved clients)"
# none: nothing blocked, however many global lists name the name
for n in std-only shared manual strict-only allowed-std permit fine; do resolves nl-none $n.lab.example; done
# standard: the global selection; a list only strict uses does not apply
blocked nl-std std-only.lab.example; blocked nl-std shared.lab.example; blocked nl-std manual.lab.example
resolves nl-std strict-only.lab.example; resolves nl-std allowed-std.lab.example; resolves nl-std permit.lab.example
# an unknown client (nobody enrolled it) gets the default policy = standard
blocked nl-client std-only.lab.example
nl_ok "none: all names resolve; standard: global selection only"
# from here on a policy change must not restart the resolver
PID0=$(unbound_pid)

echo "=== a shared list is one zone, memory does not double"
CONF=/etc/unbound/unbound.conf
unbound-checkconf "$CONF" >/dev/null || { cat "$CONF"; nl_fail "unbound-checkconf rejects the tagged config"; }
grep -F 'define-tag:' "$CONF" >/dev/null || nl_fail "no define-tag"
[ "$(grep -c 'name: "patronus-list-' "$CONF")" = 3 ] || { grep -n 'rpz:\|name:\|tags:' "$CONF"; nl_fail "expected one zone per list (lab-std, lab-shared, lab-strict = 3)"; }
SH=$(python3 - "$CONF" <<'PY'
import re, sys
n = 0
for blk in open(sys.argv[1]).read().split("\nrpz:\n")[1:]:
    if "patronus-list-" in blk and re.search(r'tags: "p\d+ p\d+"', blk):
        n += 1
print(n)
PY
)
[ "$SH" -ge 1 ] || { grep -n 'rpz:\|name:\|tags:' "$CONF"; nl_fail "the shared list's zone does not carry two policy tags"; }
RSS_B=$(rss)
echo "measured: Unbound RSS $((RSS_A/1024)) MB with standard only -> $((RSS_B/1024)) MB with standard + none + a strict policy sharing the 120000-name list"
[ "$((RSS_B-RSS_A))" -lt 40000 ] || nl_fail "memory grew by $(( (RSS_B-RSS_A)/1024 )) MB: the shared list is loaded more than once"
nl_ok "the 120000-name list used by two policies is one zone with two tags; memory grew by $(( (RSS_B-RSS_A)/1024 )) MB"

echo "=== dynamic DHCP lease: the client has no reserved address"
cp "$(command -v dnsmasq)" /usr/local/bin/lab-dhcpd     # another name: the DNS applier stops dnsmasq by name
R mkdir -p /var/lib/misc
nl_bg R /usr/local/bin/lab-dhcpd --no-daemon --port=0 --interface=br0 --bind-interfaces --except-interface=lo \
  --dhcp-range=192.168.50.100,192.168.50.120,12h --dhcp-option=3,192.168.50.1 --dhcp-option=6,192.168.50.1 \
  --dhcp-leasefile=/var/lib/misc/dnsmasq.leases --pid-file=/tmp/lab-dhcpd.pid --user=root
sleep 1
cat > "$NL_T/dnsg-udhcpc.sh" <<'EOF'
#!/bin/sh
case "$1" in bound|renew)
  ip addr flush dev "$interface"; ip addr add "$ip/${mask:-24}" dev "$interface"
  ip route replace default via "${router%% *}" dev "$interface"; echo "$ip" > /t/dnsg-dyn-ip ;;
esac
exit 0
EOF
chmod +x "$NL_T/dnsg-udhcpc.sh"
UDHCPC=udhcpc; command -v udhcpc >/dev/null || UDHCPC="busybox udhcpc"
X nl-dyn $UDHCPC -i eth0 -n -q -t 5 -T 2 -s "$NL_T/dnsg-udhcpc.sh" >"$NL_OUT.dhcp" 2>&1 || { cat "$NL_OUT.dhcp"; nl_fail "the client got no DHCP lease"; }
DYN_IP=$(cat /t/dnsg-dyn-ip); case "$DYN_IP" in 192.168.50.1[0-2][0-9]) ;; *) nl_fail "unexpected lease $DYN_IP";; esac
nl_ok "d-dyn leased $DYN_IP from a real DHCP server (no reserved address)"
# the mapper learns it from the lease file: the strict policy (group g-strict) applies without anyone touching DNS
blocked nl-dyn strict-only.lab.example A 40
blocked nl-dyn shared.lab.example
resolves nl-dyn std-only.lab.example
resolves nl-dyn permit.lab.example        # the policy's own allow rule beats its list
nl_ok "dynamic lease mapped: strict lists block, standard's list does not apply, the policy's allow rule wins"
# the address arrives by lease file or by neighbour table, whichever the mapper reads first; either maps the device
ovr; jq_t "any(a['ip']=='$DYN_IP' and a['source'] in ('lease','neighbour') for x in d['devices'] if x['name']=='d-dyn' for a in x['addresses'])" || { cat "$NL_OUT"; nl_fail "the overview does not show the leased address"; }
PIDN=$(unbound_pid); [ "$PID0" = "$PIDN" ] || nl_fail "unbound was restarted (pid $PID0 -> $PIDN) while mapping a lease"

echo "=== the group changes: the dynamic client moves policy, unbound is not restarted"
nl_api_ok "move d-dyn to g-none" PUT /segmentation/devices/"$(dev_id d-dyn)" '{"group":"g-none"}'
resolves nl-dyn strict-only.lab.example A 40
resolves nl-dyn std-only.lab.example
resolves nl-dyn shared.lab.example
nl_api_ok "move d-dyn to home (standard, the default)" PUT /segmentation/devices/"$(dev_id d-dyn)" '{"group":"home"}'
blocked nl-dyn std-only.lab.example A 40
resolves nl-dyn strict-only.lab.example
nl_api_ok "back to g-strict" PUT /segmentation/devices/"$(dev_id d-dyn)" '{"group":"g-strict"}'
blocked nl-dyn strict-only.lab.example A 40
resolves nl-dyn std-only.lab.example
nl_api_ok "the group's policy changes" POST /segmentation/dns/assign "{\"kind\":\"group\",\"id\":$(grp_id g-strict),\"policy_id\":$NONE}"
resolves nl-dyn strict-only.lab.example A 40
nl_api_ok "the group's policy changes back" POST /segmentation/dns/assign "{\"kind\":\"group\",\"id\":$(grp_id g-strict),\"policy_id\":$LABSTRICT}"
blocked nl-dyn strict-only.lab.example A 40
PIDN=$(unbound_pid); [ "$PID0" = "$PIDN" ] || nl_fail "unbound was restarted (pid $PID0 -> $PIDN) by a group change"
nl_ok "group moves and policy changes followed within seconds; unbound pid $PIDN never changed (no restart)"

echo "=== a new lease address (the client renews on another address)"
X nl-dyn ip addr flush dev eth0
rm -f /var/lib/misc/dnsmasq.leases; pkill -f '[l]ab-dhcpd' || true; sleep 0.5
nl_bg R /usr/local/bin/lab-dhcpd --no-daemon --port=0 --interface=br0 --bind-interfaces --except-interface=lo \
  --dhcp-range=192.168.50.110,192.168.50.120,12h --dhcp-option=3,192.168.50.1 --dhcp-option=6,192.168.50.1 \
  --dhcp-leasefile=/var/lib/misc/dnsmasq.leases --pid-file=/tmp/lab-dhcpd.pid --user=root
sleep 1
X nl-dyn $UDHCPC -i eth0 -n -q -t 5 -T 2 -s "$NL_T/dnsg-udhcpc.sh" >"$NL_OUT.dhcp" 2>&1 || { cat "$NL_OUT.dhcp"; nl_fail "no second lease"; }
NEW_IP=$(cat /t/dnsg-dyn-ip); [ "$NEW_IP" != "$DYN_IP" ] || nl_fail "the lease did not change address"
blocked nl-dyn strict-only.lab.example A 40
nl_ok "lease moved $DYN_IP -> $NEW_IP: the mapping followed the device"

echo "=== IPv6 client: mapped from the neighbour table"
X nl-v6 ping -6 -c1 -W2 fd00:50::1 >/dev/null || true
blocked nl-v6 strict-only.lab.example A 40 fd00:50::1
resolves nl-v6 std-only.lab.example A 20 fd00:50::1
ovr; jq_t "any(a['ip']=='fd00:50::44' and a['source']=='neighbour' for x in d['devices'] if x['name']=='d-v6' for a in x['addresses'])" || { cat "$NL_OUT"; nl_fail "the IPv6 address is not mapped"; }
nl_ok "d-v6 (IPv6 only) answered with its group's strict policy over IPv6"
nl_api_ok "device policy beats the group" POST /segmentation/dns/assign "{\"kind\":\"device\",\"id\":$(dev_id d-v6),\"policy_id\":$STANDARD}"
blocked nl-v6 std-only.lab.example A 40 fd00:50::1
resolves nl-v6 strict-only.lab.example A 20 fd00:50::1
nl_ok "a device's own policy overrides its group's (IPv6 client moved to standard)"

echo "=== the default policy: unknown clients follow it"
blocked nl-client std-only.lab.example
nl_api_ok "default = none" POST /dns-policy/default "{\"policy_id\":$NONE}"
resolves nl-client std-only.lab.example A 40
resolves nl-client manual.lab.example
nl_api_ok "default = standard" POST /dns-policy/default "{\"policy_id\":$STANDARD}"
blocked nl-client std-only.lab.example A 40
nl_api POST /dns-policy/default '{"policy_id":99999}'; [ "$NL_CODE" != 200 ] || nl_fail "an unknown default policy was accepted"
nl_ok "unknown clients get the default policy, and changing the default moves them"

echo "=== test this device: what it resolves to and why"
nl_api GET "/dns-policy/test?device=$(dev_id d-std)&name=std-only.lab.example"; [ "$NL_CODE" = 200 ] || nl_fail "test: $NL_CODE $(cat "$NL_OUT")"
jq_t "d['verdict']=='blocked' and 'lab-std' in d['why'] and d['policy']['name']=='standard' and d['live']['rcode']=='NXDOMAIN'" || { cat "$NL_OUT"; nl_fail "test lookup for the standard device"; }
nl_api GET "/dns-policy/test?device=$(dev_id d-none)&name=std-only.lab.example"
jq_t "d['verdict']=='unfiltered' and d['live']['rcode']=='NOERROR' and '198.51.100.10' in ' '.join(d['live']['answers'])" || { cat "$NL_OUT"; nl_fail "test lookup for the none device"; }
nl_api GET "/dns-policy/test?device=$(dev_id d-dyn)&name=strict-only.lab.example"
jq_t "d['verdict']=='blocked' and 'lab-strict' in d['why'] and d['live']['rcode']=='NXDOMAIN'" || { cat "$NL_OUT"; nl_fail "test lookup for the strict device"; }
nl_api GET "/dns-policy/test?device=$(dev_id d-dyn)&name=permit.lab.example"
jq_t "d['verdict']=='allowed' and 'allow rule' in d['why'] and d['live']['rcode']=='NOERROR'" || { cat "$NL_OUT"; nl_fail "test lookup of the allow rule"; }
nl_api GET "/dns-policy/test?ip=192.168.50.77&name=std-only.lab.example"
jq_t "d['policy']['name']=='standard' and 'default' in d['how']" || { cat "$NL_OUT"; nl_fail "test lookup of an unknown address"; }
nl_api GET "/dns-policy/test?name=x.lab.example"; [ "$NL_CODE" = 400 ] || nl_fail "a test without a target: $NL_CODE"
nl_ok "test this device: verdict, the list or rule that decided, and the resolver's real answer"

echo "=== blocked answers are counted per policy"
# (a query in the instant between "the mapping changed" and "unbound re-read it" is counted for the new policy:
# so judge steady state: a fresh batch of queries moves exactly the counters of the policies that answered them)
cnt() { sqlite3 "$DB" "select coalesce(sum(blocked),0) from dnsf_policy_hits where policy='$1'"; }
sleep 3
B_STD=$(cnt standard); B_LAB=$(cnt labstrict); B_NONE=$(cnt none)
for i in 1 2 3; do ask nl-std std-only.lab.example >/dev/null; ask nl-dyn strict-only.lab.example >/dev/null; ask nl-none std-only.lab.example >/dev/null; done
pc() { [ "$(( $(cnt standard) - B_STD ))" -ge 3 ] && [ "$(( $(cnt labstrict) - B_LAB ))" -ge 3 ]; }
nl_wait 40 pc || { ovr; cat "$NL_OUT"; tail -5 /var/log/unbound/unbound.log; nl_fail "per-policy blocked counts did not appear"; }
sleep 3
[ "$(cnt none)" = "$B_NONE" ] || nl_fail "the none policy was credited with blocked answers (was $B_NONE, now $(cnt none))"
[ "$(( $(cnt standard) - B_STD ))" = 3 ] && [ "$(( $(cnt labstrict) - B_LAB ))" = 3 ] || nl_fail "counts moved by $(( $(cnt standard) - B_STD )) / $(( $(cnt labstrict) - B_LAB )), expected exactly 3 / 3"
ovr; jq_t "[p for p in d['policies'] if p['name']=='standard'][0]['blocked_today']>=3 and [p for p in d['policies'] if p['name']=='labstrict'][0]['blocked_today']>=3" || nl_fail "the overview does not show the counts"
nl_ok "blocked today: standard $(cnt standard), labstrict $(cnt labstrict); a fresh batch moved exactly its own policies (3 / 3) and none stayed at $B_NONE"

echo "=== router tier (dnsmasq forwarder): one set of lists for everyone, and the UI says so"
nl_web_stop
pkill -x unbound 2>/dev/null || true; rm -f /run/openrc/started/unbound /run/unbound.pid
pkill -f '[l]ab-dhcpd' 2>/dev/null || true
nl_dnsmasq_shim
nl_web_start "$DB"; nl_login
nl_api_ok "forwarder" PUT /dns/settings "{\"mode\":\"forwarder\",\"upstreams\":\"$UP\",\"rebind_protection\":false}"
ovr
jq_t "(not d['per_group']) and 'EVERY device' in d['scope_note'] and d['mode']=='forwarder'" || { cat "$NL_OUT"; nl_fail "the overview does not say the router tier filters for everyone"; }
blocked nl-std std-only.lab.example A 40
blocked nl-none std-only.lab.example A 40
nl_ok "forwarder: the overview says the router tier filters for EVERY device, and the None client is indeed filtered there"
nl_web_stop
