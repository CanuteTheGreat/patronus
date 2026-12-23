#!/usr/bin/env bash
# A fresh install's resolver and a new network's own DHCP/DNS must work without a hand-written rule or a manual apply
# (audit 2026-12-22, HP-038 / HP-034).
#  A. the resolver of a fresh install: the LAN port's address is in the store but not on the port yet when DNS is applied
#     (first boot pass before the network is up). Unbound must still listen on it (before: loopback only until POST /api/dns/apply).
#  B. a new network (veth "rtr-v20", role opt2, static 10.20.0.1/24, a DHCP pool on it): a client there gets a lease from the router
#     and the router's resolver answers it. The input chain drops by default, so DHCP (udp 67) and DNS (53) need rules the router
#     writes by itself for every network it serves.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
export DEBIAN_FRONTEND=noninteractive
command -v udhcpc >/dev/null || apt-get install -y -qq udhcpc >/dev/null 2>&1 || true
UDHCPC=udhcpc; command -v udhcpc >/dev/null || UDHCPC="busybox udhcpc"
DB=/t/new-vlan.db
rm -f "$DB" "$DB-journal" "$NL_T/nl-jar"
pkill -x dnsmasq 2>/dev/null || true; pkill -x unbound 2>/dev/null || true; rm -f /run/unbound.pid
nl_dnsmasq_shim
nl_write_installer_toml
cleanup() { nl_web_stop; [ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq stop >/dev/null 2>&1; rm -f /etc/dnsmasq.conf; pkill -x udhcpc 2>/dev/null || true; ip netns del nl-v20 2>/dev/null || true; nl_down 2>/dev/null || true; }
trap cleanup EXIT
nl_boot "$DB"

echo "=== A. fresh install: the LAN address is not on the port when the resolver is configured"
R ip addr flush dev $NL_LAN_IF
rm -f /etc/unbound/unbound.conf
R "$P" --db "$DB" apply --bootstrap "$NL_TOML" --phase services >"$NL_OUT" 2>&1 || { cat "$NL_OUT"; nl_fail "services phase failed"; }
grep -q "interface: $NL_RTR_LAN" /etc/unbound/unbound.conf || { grep interface: /etc/unbound/unbound.conf; nl_fail "the resolver does not listen on the LAN address $NL_RTR_LAN (loopback only)"; }
nl_ok "unbound.conf lists the LAN address from the store: $(grep -c 'interface:' /etc/unbound/unbound.conf) listen lines"
nl_boot "$DB"
nl_expect_dns www.example.test $NL_WWW

echo "=== B. a new network with its own DHCP pool"
ip netns del nl-v20 2>/dev/null || true
ip netns add nl-v20; ip -n nl-v20 link set lo up
ip link add rtr-v20 netns nl-rtr type veth peer name cv20 netns nl-v20
R ip link set rtr-v20 up; ip netns exec nl-v20 ip link set cv20 up
nl_web_start "$DB"; nl_login
nl_api PUT /interfaces/rtr-v20 '{"role":"opt2","ipv4_mode":"static","ipv4":["10.20.0.1/24"]}'
[ "$NL_CODE" = 200 ] || nl_fail "configure rtr-v20: $NL_CODE $(cat "$NL_OUT")"
nl_api POST /dhcp/pools '{"interface":"rtr-v20","range_start":"10.20.0.50","range_end":"10.20.0.60"}'
[ "$NL_CODE" = 201 ] || [ "$NL_CODE" = 200 ] || nl_fail "add pool: $NL_CODE $(cat "$NL_OUT")"
sleep 2
cat > "$NL_T/nl-udhcpc-v20.sh" <<'SH'
#!/bin/sh
case "$1" in bound|renew) { echo "ip=$ip"; echo "router=$router"; echo "dns=$dns"; } > /t/nl-v20.lease; ip addr replace "$ip/$mask" dev "$interface" ;; esac
exit 0
SH
chmod +x "$NL_T/nl-udhcpc-v20.sh"; rm -f /t/nl-v20.lease
ip netns exec nl-v20 $UDHCPC -i cv20 -f -q -n -t 6 -T 3 -s "$NL_T/nl-udhcpc-v20.sh" >"$NL_T/udhcpc-v20.out" 2>&1 \
  || { cat "$NL_T/udhcpc-v20.out"; R nft list chain inet patronus input; nl_fail "a client on the new network got no DHCP lease"; }
. /t/nl-v20.lease
case "$ip" in 10.20.0.*) ;; *) nl_fail "lease $ip is not from the new pool" ;; esac
nl_ok "client on the new network leased $ip (router $router, dns $dns)"
cat > "$NL_T/nl-dnsq.py" <<'PY'
import socket, struct, sys
q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
for p in sys.argv[2].split("."):
    q += bytes([len(p)]) + p.encode()
q += b"\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(q, (sys.argv[1], 53))
d = s.recvfrom(512)[0]
rcode = d[3] & 15; an = struct.unpack(">H", d[6:8])[0]
if rcode != 0 or an < 1: print("rcode", rcode, "answers", an); sys.exit(1)
print(".".join(str(b) for b in d[-4:]))
PY
got=$(ip netns exec nl-v20 python3 "$NL_T/nl-dnsq.py" 10.20.0.1 localhost 2>&1) || { echo "query said: $got"; R ss -lunp | grep ':53 ' || true; R nft list chain inet patronus input; grep -n "interface:\|access-control" /etc/unbound/unbound.conf; nl_fail "the router's resolver did not answer the new network"; }
[ "$got" = 127.0.0.1 ] || nl_fail "DNS answer $got, want 127.0.0.1"
nl_ok "the router's resolver answers the new network: localhost -> $got"
# only DHCP and DNS are open on it, not the router's management ports
if ip netns exec nl-v20 python3 "$NL_T/nl-conn.py" 10.20.0.1 22 >/dev/null 2>&1; then nl_fail "SSH on the router is open to the new network"; fi
nl_ok "SSH to the router from the new network stays closed"
echo "PASS failure-new-vlan-services"
