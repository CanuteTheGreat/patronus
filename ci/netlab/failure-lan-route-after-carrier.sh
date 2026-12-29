#!/usr/bin/env bash
# The LAN's connected route must survive an interface edit followed by a WAN carrier event (audit 2026-12-22, HP-004).
# The installer's dhcpcd gives the LAN port its address with `static ip_address=` (noprefixroute: the connected route belongs to dhcpcd,
# `proto dhcp`). After Patronus took the port over and told dhcpcd to ignore it, dhcpcd's next config reload (triggered by the WAN
# carrier event) dropped that route while the address stayed: LAN clients could no longer be answered and LAN -> WAN broke.
# Real dhcpcd, real traffic: the LAN client must still reach the "internet" after the carrier flap.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
export DEBIAN_FRONTEND=noninteractive
HAD_DHCPCD=1; command -v dhcpcd >/dev/null || HAD_DHCPCD=0
command -v dhcpcd >/dev/null || apt-get install -y -qq dhcpcd-base >/dev/null 2>&1 || apt-get install -y -qq dhcpcd5 >/dev/null 2>&1 || apt-get install -y -qq dhcpcd >/dev/null
command -v dhcpcd >/dev/null || nl_fail "dhcpcd is not installed"
DB=/t/lan-route.db
rm -f "$DB" "$NL_T/nl-jar"
pkill -x dhcpcd 2>/dev/null || true; pkill -x dnsmasq 2>/dev/null || true
# dhcpcd rewrites /etc/resolv.conf from the WAN lease (the router's resolvers forward to it): put it back, or the scenarios after this one lose DNS
[ -e /etc/dnsmasq.conf ] && cp -a /etc/dnsmasq.conf "$NL_T/dnsmasq.conf.saved"
cp -a /etc/resolv.conf "$NL_T/resolv.conf.saved" 2>/dev/null || true
[ -e /etc/dhcpcd.conf ] && cp -a /etc/dhcpcd.conf "$NL_T/dhcpcd.conf.saved"
cleanup() {
  # the scenarios after this one share the container: a dhcpcd package left installed changes how Patronus handles WAN DHCP and DNS for them
  [ "$HAD_DHCPCD" = 1 ] || { apt-get purge -y -qq dhcpcd-base dhcpcd5 dhcpcd >/dev/null 2>&1 || true; }
  # the router's dnsmasq started through the netlab init shim: its pid file would make the next scenario's `start` a no-op
  [ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq stop >/dev/null 2>&1 || true
  # Patronus' dnsmasq.conf in /etc: the lab's own dnsmasq (nl_up of the next scenario) reads it by default and fails to start
  if [ -e "$NL_T/dnsmasq.conf.saved" ]; then cp -a "$NL_T/dnsmasq.conf.saved" /etc/dnsmasq.conf; else rm -f /etc/dnsmasq.conf; fi
  pkill -x dhcpcd 2>/dev/null || true; pkill -f nl-isp-dhcp 2>/dev/null || true
  nl_forget_dhcp_leases
  [ -e "$NL_T/resolv.conf.saved" ] && cat "$NL_T/resolv.conf.saved" > /etc/resolv.conf
  if [ -e "$NL_T/dhcpcd.conf.saved" ]; then cp -a "$NL_T/dhcpcd.conf.saved" /etc/dhcpcd.conf; else rm -f /etc/dhcpcd.conf; fi
}
trap cleanup EXIT
nl_dnsmasq_shim
nl_write_installer_toml
nl_forget_dhcp_leases

cat > /etc/dhcpcd.conf <<CONF
# written by live-installer
hostname
persistent
noipv4ll
option rapid_commit
require dhcp_server_identifier
slaac private
timeout 5

interface $NL_WAN_IF

interface $NL_LAN_IF
static ip_address=$NL_RTR_LAN/24
CONF

lan_route() { R ip -4 route show 192.168.50.0/24 dev $NL_LAN_IF; }

nl_up
# the ISP leases the WAN address (as on the VM of the audit): the WAN carrier event then makes dhcpcd re-initialise the port
ISP bash -c "exec -a nl-isp-dhcp dnsmasq --conf-file=/dev/null --no-ping --no-daemon --no-resolv --no-hosts --user=root --bind-interfaces --interface=up0 --listen-address=203.0.113.1 --except-interface=lo --port=0 --dhcp-range=203.0.113.2,203.0.113.2,255.255.255.0,2m --dhcp-option=3,203.0.113.1 --pid-file=/tmp/nl-isp-dhcp.pid --dhcp-leasefile=/tmp/nl-isp-dhcp.leases" >"$NL_T/nl-isp-dhcp.log" 2>&1 &
sleep 1
R dhcpcd -f /etc/dhcpcd.conf -b >"$NL_T/dhcpcd-mgr.log" 2>&1 || { cat "$NL_T/dhcpcd-mgr.log"; nl_fail "system dhcpcd did not start"; }
have_route() { [ -n "$(lan_route)" ]; }
nl_wait 20 have_route || { R ip -4 addr; nl_fail "dhcpcd never installed the LAN address"; }
have_wan() { [ -n "$(R ip -4 route show default dev $NL_WAN_IF)" ]; }
nl_wait 30 have_wan || { R ip -4 route; cat "$NL_T/dhcpcd-mgr.log" "$NL_T/nl-isp-dhcp.log"; nl_fail "dhcpcd got no WAN lease"; }
nl_ok "installer layout: dhcpcd holds the LAN address ($(lan_route))"

nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "boot: patronus apply failed"; }
grep -E "dhcpcd|interfaces" "$NL_OUT" | grep -v INFO || true
nl_ok "boot: patronus apply"
# an interface edit: another apply that changes what the system dhcpcd must ignore
nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "second apply failed"; }
# The apply deletes and re-adds the LAN address (see the interfaces line above), so for a moment the connected route and the neighbour
# entry are being rebuilt; one ping sent 0.3 s after the apply (run 65393: "ping 198.51.100.10 from the LAN failed") can hit that moment.
# Wait for the first answer instead of sending one packet; if the route never comes back, nl_expect_online still fails with its own message.
nl_wait 15 C ping -c1 -W1 "$NL_WWW" || true
nl_expect_online

# the WAN carrier event: the upstream cable is pulled and put back
ISP ip link set up0 down
sleep 3
ISP ip link set up0 up
sleep 10
# What the VM of the audit showed (Gentoo dhcpcd, "rtr-wan: config file changed, expiring leases"): dhcpcd takes the route IT added for the LAN
# subnet away (`proto dhcp`), the address stays. The lab's dhcpcd 10.0.6 reloads the same way but kept the route here, so do the removal
# by hand: delete exactly the routes dhcpcd owns. A route the kernel added with the address (proto kernel) is not dhcpcd's and stays.
R ip -4 route del 192.168.50.0/24 dev $NL_LAN_IF proto dhcp 2>/dev/null || true
sleep 1
echo "--- LAN routes after the carrier event and dhcpcd's expiry:"; R ip -4 route; R ip -4 -o addr show dev $NL_LAN_IF
[ -n "$(lan_route)" ] || nl_fail "the LAN connected route vanished after the WAN carrier event"
nl_ok "LAN connected route still there: $(lan_route)"
nl_expect_online
echo "PASS failure-lan-route-after-carrier"
