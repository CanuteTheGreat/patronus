#!/usr/bin/env bash
# Lane N: the LAN DHCP server of a freshly installed box, as a user meets it ("dhcp-lan:").
#
# Report: console menu "LAN enp2s0 up 169.254.40.168/16", Web UI https://169.254.40.168:443/, LAN clients get nothing.
# The plain installer leaves the LAN port to the SYSTEM dhcpcd manager (its dhcpcd.conf has a static block at best) and the store
# has the LAN role but no addressing and no DHCP pool. When the manager has no static block for the port it runs DHCP there and
# falls back to IPv4LL (169.254/16); Patronus never took the port over, so no subnet existed for the DHCP server to serve.
#
# Here: the system dhcpcd manager runs with a config WITHOUT a block for the LAN port (the failure state), the box boots with
# nothing but the installer's patronus.toml roles (no wizard, no [firstboot], no pool), and then:
#   1. before Patronus: the LAN really holds a 169.254 address (the report, reproduced)
#   2. boot passes (`patronus apply`): LAN gets a static address, the 169.254 address is gone, a pool exists, dnsmasq serves it,
#      dhcpcd.conf carries `noipv4ll` + `denyinterfaces <lan>` in its GLOBAL part
#   3. a real DHCP client (udhcpc) on the LAN does the whole DORA, captured with tcpdump on the LAN port: Offer + Ack from the
#      router's LAN address, port 67 -> 68, options mask / router / DNS / lease time / server id, then a renewal (T1)
#   4. reboot: the manager starts first and must leave the LAN alone, the box still serves the LAN
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-n-dhcp-lan.db
LAN_NET=192.168.1
rm -f "$DB" "$NL_T/nl-jar"
export DEBIAN_FRONTEND=noninteractive
command -v dhcpcd >/dev/null || apt-get install -y -qq dhcpcd-base >/dev/null 2>&1 || apt-get install -y -qq dhcpcd5 >/dev/null 2>&1 || apt-get install -y -qq dhcpcd >/dev/null
command -v udhcpc >/dev/null || apt-get install -y -qq udhcpc >/dev/null 2>&1 || true
UDHCPC=udhcpc; command -v udhcpc >/dev/null || UDHCPC="busybox udhcpc"
for t in dhcpcd tcpdump dnsmasq; do command -v $t >/dev/null || nl_fail "$t is not installed"; done
pkill -x dnsmasq 2>/dev/null || true
pkill -x dhcpcd 2>/dev/null || true
rm -f /var/lib/misc/dnsmasq.leases
rm -f "$NL_T/dnsmasq.conf.saved" "$NL_T/dhcpcd.conf.saved"
[ -e /etc/dnsmasq.conf ] && cp -a /etc/dnsmasq.conf "$NL_T/dnsmasq.conf.saved"
[ -e /etc/dhcpcd.conf ] && cp -a /etc/dhcpcd.conf "$NL_T/dhcpcd.conf.saved"
cleanup() {
  nl_dhcp_cleanup
  pkill -x udhcpc 2>/dev/null || true
  pkill -x tcpdump 2>/dev/null || true
  [ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq stop >/dev/null 2>&1 || true
  rm -f /etc/init.d/dnsmasq /var/lib/misc/dnsmasq.leases
  if [ -e "$NL_T/dnsmasq.conf.saved" ]; then cp -a "$NL_T/dnsmasq.conf.saved" /etc/dnsmasq.conf; else rm -f /etc/dnsmasq.conf; fi
  if [ -e "$NL_T/dhcpcd.conf.saved" ]; then cp -a "$NL_T/dhcpcd.conf.saved" /etc/dhcpcd.conf; else rm -f /etc/dhcpcd.conf; fi
}
trap cleanup EXIT
nl_dnsmasq_shim
nl_write_installer_toml        # roles only: wan_interfaces / lan_interfaces, like the installer's plain path
nl_forget_dhcp_leases

# The installed image's dhcpcd.conf (installer defaults) with a static WAN block and NO block for the LAN port.
cat > /etc/dhcpcd.conf <<EOF
# written by live-installer
hostname
persistent
option rapid_commit
require dhcp_server_identifier
slaac private
timeout 5

interface $NL_WAN_IF
static ip_address=$NL_RTR_WAN/24
static routers=203.0.113.1
EOF

lan_has_ll() { [[ "$(R ip -4 -o addr show dev $NL_LAN_IF)" == *"inet 169.254."* ]]; }
lan_addrs() { R ip -4 -o addr show dev $NL_LAN_IF | awk '{print $4}' | tr '\n' ' '; }
box_up() { # a fresh kernel, the system dhcpcd manager first (it provides `net`), the LAN port has no address yet
  nl_up
  R ip addr flush dev $NL_LAN_IF
  C ip addr flush dev lan0
  C ip route flush dev lan0 2>/dev/null || true
  nl_forget_dhcp_leases
  R dhcpcd -f /etc/dhcpcd.conf -b >"$NL_T/dhcpcd-mgr.log" 2>&1 || { cat "$NL_T/dhcpcd-mgr.log"; nl_fail "system dhcpcd manager did not start"; }
}

echo "=== 1. the report: the manager runs on the LAN port and falls back to 169.254"
box_up
for _ in $(seq 1 40); do lan_has_ll && break; sleep 0.5; done
lan_has_ll || { R ip -4 addr; cat "$NL_T/dhcpcd-mgr.log"; nl_fail "setup: dhcpcd did not put an IPv4LL address on the LAN port"; }
nl_ok "before Patronus: LAN $NL_LAN_IF holds $(lan_addrs) (IPv4LL, as in the report)"

echo "=== 2. boot passes with the installer's patronus.toml only"
nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "boot: patronus apply failed"; }
cat "$NL_OUT"
check_lan() {
  lan_has_ll && { R ip -4 addr; nl_fail "$1: the LAN port still has a 169.254 address ($(lan_addrs))"; }
  [[ "$(R ip -4 -o addr show dev $NL_LAN_IF)" == *"inet $LAN_NET.1/24"* ]] || { R ip -4 addr; nl_fail "$1: LAN port lacks $LAN_NET.1/24 ($(lan_addrs))"; }
  nl_ok "$1: LAN $NL_LAN_IF is $(lan_addrs), no IPv4LL"
}
check_lan "after the boot passes"
grep -q '^noipv4ll$' /etc/dhcpcd.conf || { cat /etc/dhcpcd.conf; nl_fail "dhcpcd.conf has no global noipv4ll"; }
first_if=$(grep -n '^interface ' /etc/dhcpcd.conf | head -1 | cut -d: -f1)
for k in noipv4ll "denyinterfaces .*$NL_LAN_IF"; do
  at=$(grep -nE "^$k" /etc/dhcpcd.conf | head -1 | cut -d: -f1)
  { [ -n "$at" ] && [ "$at" -lt "$first_if" ]; } || { cat /etc/dhcpcd.conf; nl_fail "dhcpcd.conf: '$k' is not in the global part (before the first interface block)"; }
done
nl_ok "dhcpcd.conf: noipv4ll and denyinterfaces $NL_LAN_IF sit in the global part"
sleep 8   # the manager must not take the port back
check_lan "8 s later (the manager let go)"
grep -q "dhcp-range=.*$LAN_NET\.100,$LAN_NET\.199" /etc/dnsmasq.conf || { cat /etc/dnsmasq.conf; nl_fail "no default DHCP pool in dnsmasq.conf"; }
nl_ok "a default DHCP pool exists ($LAN_NET.100-$LAN_NET.199)"
pgrep -x dnsmasq >/dev/null || nl_fail "dnsmasq (the DHCP server) is not running"

echo "=== 3. a real client: DORA on the wire, options, renewal"
cat > "$NL_T/nl-udhcpc-env.sh" <<'EOF'
#!/bin/sh
# udhcpc script: record what the client was given, apply it
case "$1" in
  bound|renew)
    { echo "event=$1"; echo "ip=$ip"; echo "mask=$mask"; echo "subnet=$subnet"; echo "router=$router"; echo "dns=$dns"
      echo "domain=$domain"; echo "lease=$lease"; echo "serverid=$serverid"; echo "broadcast=$broadcast"; } > /t/nl-lease.$1
    if [ "$1" = bound ]; then
      ip addr flush dev "$interface"
      ip addr add "$ip/$mask" dev "$interface" ${broadcast:+broadcast $broadcast}
      [ -n "$router" ] && ip route add default via ${router%% *} dev "$interface"
    fi ;;
esac
exit 0
EOF
chmod +x "$NL_T/nl-udhcpc-env.sh"
rm -f /t/nl-lease.bound /t/nl-lease.renew "$NL_T/dora.pcap"
# --immediate-mode: libpcap's TPACKET_V3 ring hands packets over in blocks on a ~1 s timeout and tcpdump drops the
# last block on SIGTERM, so the ACK (sent ~1 s before the kill) was sometimes missing (run 11655: Request in the
# capture, no ACK, although udhcpc had bound). Same fix as lane-c-interfaces.sh (run 970).
R tcpdump -i $NL_LAN_IF -n -U --immediate-mode -w "$NL_T/dora.pcap" 'udp port 67 or udp port 68' >"$NL_T/dora.err" 2>&1 &
TCPD=$!
for _ in $(seq 1 20); do grep -q 'listening on' "$NL_T/dora.err" 2>/dev/null && break; sleep 0.25; done
sleep 1
ip netns exec nl-client $UDHCPC -i lan0 -f -q -n -t 6 -T 3 -s "$NL_T/nl-udhcpc-env.sh" >"$NL_T/udhcpc.out" 2>&1 \
  || { cat "$NL_T/udhcpc.out"; R nft list ruleset | head -60; nl_fail "the LAN client got no DHCP lease"; }
nl_ok "client lease: $(tr '\n' ' ' </t/nl-lease.bound)"
. /t/nl-lease.bound
case "$ip" in $LAN_NET.1[0-9][0-9]) ;; *) nl_fail "lease $ip is outside the pool";; esac
[ "$router" = "$LAN_NET.1" ] || nl_fail "router option is '$router', want the LAN address $LAN_NET.1"
[ "$dns" = "$LAN_NET.1" ] || nl_fail "DNS option is '$dns', want $LAN_NET.1"
[ "$serverid" = "$LAN_NET.1" ] || nl_fail "server id is '$serverid', want $LAN_NET.1"
[ "${subnet:-$mask}" = 255.255.255.0 ] || [ "$mask" = 24 ] || nl_fail "subnet mask '$subnet'/'$mask'"
[ -n "$lease" ] && [ "$lease" -ge 60 ] || nl_fail "lease time '$lease'"
[ -z "$broadcast" ] || [ "$broadcast" = "$LAN_NET.255" ] || nl_fail "broadcast option '$broadcast'"
nl_ok "options: address $ip, router $router, DNS $dns, server id $serverid, mask ${subnet:-$mask}, lease ${lease}s"
C ping -c1 -W2 $LAN_NET.1 >/dev/null || nl_fail "client cannot reach the router at $LAN_NET.1"
sleep 2; kill "$TCPD" 2>/dev/null || true; wait "$TCPD" 2>/dev/null || true
tcpdump -vvv -n -r "$NL_T/dora.pcap" >"$NL_T/dora.txt" 2>/dev/null
for m in Discover Offer Request ACK; do grep -qE "DHCP-Message[^:]*: $m" "$NL_T/dora.txt" || { cat "$NL_T/dora.txt"; nl_fail "capture lacks the DHCP $m"; }; done
grep -E "$LAN_NET\.1\.67 > .*\.68: .*BOOTP/DHCP, Reply" "$NL_T/dora.txt" >/dev/null || { cat "$NL_T/dora.txt"; nl_fail "no reply from $LAN_NET.1 port 67 to port 68"; }
grep -qE "Server-ID[^:]*: $LAN_NET\.1" "$NL_T/dora.txt" || nl_fail "capture: server id is not the LAN address"
grep -q "Subnet-Mask[^:]*: 255.255.255.0" "$NL_T/dora.txt" && grep -q "Default-Gateway[^:]*: $LAN_NET.1" "$NL_T/dora.txt" || { cat "$NL_T/dora.txt"; nl_fail "capture: mask / router options missing in the replies"; }
nl_ok "capture on $NL_LAN_IF: Discover, Offer, Request, ACK; replies come from $LAN_NET.1:67 to :68 with mask, router, server id"
grep -E "(Offer|ACK)" -B8 "$NL_T/dora.txt" | grep -E "^[0-9:.]+ IP |Flags|broadcast" | head -6 | sed 's/^/    /' || true

echo "=== renewal (T1): a client with a 120 s lease renews by itself at T1 = 60 s"
grep -n 'dhcp-range=' /etc/dnsmasq.conf | sed 's/^/    /'
sed -i -E "s/^(dhcp-range=.*,)[0-9]+[smh]?\$/\1120s/" /etc/dnsmasq.conf
grep -q "dhcp-range=.*,120s\$" /etc/dnsmasq.conf || { cat /etc/dnsmasq.conf; nl_fail "could not set a 120 s lease in dnsmasq.conf for the renewal check"; }
/etc/init.d/dnsmasq restart
sleep 1
rm -f /t/nl-lease.bound /t/nl-lease.renew
ip netns exec nl-client $UDHCPC -i lan0 -f -t 6 -T 3 -s "$NL_T/nl-udhcpc-env.sh" >"$NL_T/udhcpc2.out" 2>&1 &
UPID=$!
for _ in $(seq 1 100); do [ -s /t/nl-lease.bound ] && break; sleep 0.2; done
[ -s /t/nl-lease.bound ] || { cat "$NL_T/udhcpc2.out"; nl_fail "no lease for the renewal check"; }
. /t/nl-lease.bound; L1=$ip
[ "$lease" -le 120 ] || nl_fail "lease time $lease, want 120"
for _ in $(seq 1 400); do [ -s /t/nl-lease.renew ] && break; sleep 0.25; done
kill "$UPID" 2>/dev/null || true; wait "$UPID" 2>/dev/null || true
[ -s /t/nl-lease.renew ] || { cat "$NL_T/udhcpc2.out"; nl_fail "the client did not renew its lease at T1"; }
. /t/nl-lease.renew
[ "$ip" = "$L1" ] || nl_fail "renewed to $ip, had $L1"
nl_ok "renewal: client kept $ip (lease ${lease}s) after T1"

echo "=== 4. reboot: the system manager starts first and leaves the LAN alone"
box_up
sleep 9
lan_has_ll && { R ip -4 addr; cat /etc/dhcpcd.conf; nl_fail "after reboot the manager put 169.254 on the LAN before Patronus ran"; }
nl_ok "after reboot, manager running, before the boot passes: no IPv4LL on the LAN ($(lan_addrs))"
nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "reboot: patronus apply failed"; }
check_lan "after the reboot's boot passes"
pgrep -x dnsmasq >/dev/null || nl_fail "after reboot dnsmasq is not running"
rm -f /t/nl-lease.bound
ip netns exec nl-client $UDHCPC -i lan0 -f -q -n -t 6 -T 3 -s "$NL_T/nl-udhcpc-env.sh" >"$NL_T/udhcpc3.out" 2>&1 \
  || { cat "$NL_T/udhcpc3.out"; nl_fail "after reboot the LAN client got no lease"; }
. /t/nl-lease.bound
[ "$router" = "$LAN_NET.1" ] || nl_fail "after reboot router option is '$router'"
nl_ok "after reboot: client leased $ip, router $router"
echo "ALL OK"
