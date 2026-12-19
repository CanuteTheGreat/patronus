#!/usr/bin/env bash
# Lane N: setup redundancy ("setup-redundancy-pat:"): every step of getting a box onto the network has a second line of defence.
#
# The user's report (akfirewall, 2026-12-18): LAN on 169.254, option 2 did not stick, WAN/LAN cables swapped, DHCP clients got nothing,
# and nothing on the box said so. Here `patronus doctor` (and the verify at the end of every boot pass) must notice each failure,
# say it in plain words with ONE exact fix (no quote characters, no 169.254 address), record a system event, and repair what can be
# repaired by itself. Scenarios:
#   1. swapped cables: the internet cable is in the LAN port (an upstream DHCP server answers there), the WAN port has no link
#   2. LAN without an address: the LAN port is back on a self-assigned address behind the store's back
#   3. the system dhcpcd manager owns the LAN port: the installer's broken dhcpcd.conf layout (denyinterfaces after an interface block,
#      no global noipv4ll) is found and normalised by --repair
#   4. DHCP server dead after the DNS applier re-applied: dnsmasq killed by name; found and revived
#   5. reboot: the box comes back with the same state, a client gets a lease, doctor says PASS for the LAN items
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-n-setup-redundancy.db
LAN_NET=192.168.1
rm -f "$DB" "$NL_T/nl-jar"
export DEBIAN_FRONTEND=noninteractive
command -v dhcpcd >/dev/null || apt-get install -y -qq dhcpcd-base >/dev/null 2>&1 || apt-get install -y -qq dhcpcd5 >/dev/null 2>&1 || apt-get install -y -qq dhcpcd >/dev/null
command -v udhcpc >/dev/null || apt-get install -y -qq udhcpc >/dev/null 2>&1 || true
UDHCPC=udhcpc; command -v udhcpc >/dev/null || UDHCPC="busybox udhcpc"
for t in dhcpcd dnsmasq; do command -v $t >/dev/null || nl_fail "$t is not installed"; done
pkill -x dnsmasq 2>/dev/null || true
pkill -x dhcpcd 2>/dev/null || true
rm -f /var/lib/misc/dnsmasq.leases "$NL_T/dnsmasq.conf.saved" "$NL_T/dhcpcd.conf.saved"
[ -e /etc/dnsmasq.conf ] && cp -a /etc/dnsmasq.conf "$NL_T/dnsmasq.conf.saved"
[ -e /etc/dhcpcd.conf ] && cp -a /etc/dhcpcd.conf "$NL_T/dhcpcd.conf.saved"
cleanup() {
  nl_dhcp_cleanup
  pkill -f 'nl-upstream-dhcp' 2>/dev/null || true
  pkill -x udhcpc 2>/dev/null || true
  [ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq stop >/dev/null 2>&1 || true
  rm -f /etc/init.d/dnsmasq /var/lib/misc/dnsmasq.leases /run/patronus/setup-status.json
  if [ -e "$NL_T/dnsmasq.conf.saved" ]; then cp -a "$NL_T/dnsmasq.conf.saved" /etc/dnsmasq.conf; else rm -f /etc/dnsmasq.conf; fi
  if [ -e "$NL_T/dhcpcd.conf.saved" ]; then cp -a "$NL_T/dhcpcd.conf.saved" /etc/dhcpcd.conf; else rm -f /etc/dhcpcd.conf; fi
}
trap cleanup EXIT
nl_dnsmasq_shim
nl_write_installer_toml
nl_forget_dhcp_leases

# the installer's dhcpcd.conf with a static WAN block; the layout of the LAN part differs per scenario
good_conf() {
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
}
# the broken layout of the report: the LAN's own block, then denyinterfaces after it (ignored by dhcpcd), no global noipv4ll
broken_conf() {
  good_conf
  cat >> /etc/dhcpcd.conf <<EOF

interface $NL_LAN_IF
static ip_address=$LAN_NET.1/24
denyinterfaces $NL_LAN_IF
EOF
}

lan_addrs() { R ip -4 -o addr show dev $NL_LAN_IF | awk '{print $4}' | tr '\n' ' '; }
lan_has_ll() { [[ "$(R ip -4 -o addr show dev $NL_LAN_IF)" == *"inet 169.254."* ]]; }
doctor() { R env PATRONUS_BOOTSTRAP="$NL_TOML" "$P" --db "$DB" doctor "$@" >"$NL_T/doctor.out" 2>"$NL_T/doctor.err" || true; }
want() { # want "text" what : doctor.out must contain text
  grep -qF -- "$1" "$NL_T/doctor.out" || { cat "$NL_T/doctor.out" "$NL_T/doctor.err"; nl_fail "$2: doctor output lacks: $1"; }
}
nochars() { # plain words only: no quote characters, no link-local address in anything a person has to read or type
  if grep -q "[\`'\"]" "$NL_T/doctor.out"; then cat "$NL_T/doctor.out"; nl_fail "$1: doctor output has a quote or backtick character"; fi
  if grep -q '169\.254' "$NL_T/doctor.out"; then cat "$NL_T/doctor.out"; nl_fail "$1: doctor output shows a 169.254 address"; fi
}
wan_nocarrier() { [[ "$(R ip link show $NL_WAN_IF)" == *NO-CARRIER* ]]; }
nl_events() { sqlite3 "$DB" "select detail from system_events where kind='setup_check' and subject='$1'"; }
box_up() { # a fresh kernel (every daemon of the old boot is gone), dhcpcd manager first (it provides net), nothing on the LAN port yet
  pkill -x dnsmasq 2>/dev/null || true; pkill -x unbound 2>/dev/null || true; pkill -x dhcpcd 2>/dev/null || true
  rm -f /run/dnsmasq-netlab.pid /run/unbound.pid
  nl_up
  R ip addr flush dev $NL_LAN_IF
  C ip addr flush dev lan0; C ip route flush dev lan0 2>/dev/null || true
  nl_forget_dhcp_leases
  R dhcpcd -f /etc/dhcpcd.conf -b >"$NL_T/dhcpcd-mgr.log" 2>&1 || { cat "$NL_T/dhcpcd-mgr.log"; nl_fail "system dhcpcd manager did not start"; }
}
late_pass() { R "$P" --db "$DB" apply --bootstrap "$NL_TOML" --phase interfaces --phase routes --phase services >"$NL_OUT" 2>&1; }
get_lease() { # a LAN client asks for an address
  rm -f /t/nl-lease.bound
  cat > "$NL_T/nl-udhcpc-sr.sh" <<'EOF'
#!/bin/sh
case "$1" in bound|renew) { echo "ip=$ip"; echo "router=$router"; } > /t/nl-lease.bound ;; esac
exit 0
EOF
  chmod +x "$NL_T/nl-udhcpc-sr.sh"
  ip netns exec nl-client $UDHCPC -i lan0 -f -q -n -t 6 -T 3 -s "$NL_T/nl-udhcpc-sr.sh" >"$NL_T/udhcpc.out" 2>&1 \
    || { cat "$NL_T/udhcpc.out"; return 1; }
  . /t/nl-lease.bound
}

echo "=== 0. a healthy first boot: the LAN has an address, DHCP serves, doctor knows the ports"
good_conf
box_up
nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "boot: patronus apply failed"; }
late_pass || { cat "$NL_OUT"; nl_fail "late boot pass failed"; }
[ -s /run/patronus/setup-status.json ] || { cat "$NL_OUT"; nl_fail "the boot pass wrote no /run/patronus/setup-status.json (no verify at the end of the boot pass)"; }
doctor
want "Ports" "healthy"; want "$NL_LAN_IF" "healthy"; want "$NL_WAN_IF" "healthy"
want "PASS  WAN and LAN roles match what the ports see" "healthy"
want "PASS  LAN port has an address" "healthy"
want "PASS  DHCP server is listening" "healthy"
want "PASS  Firewall lets DHCP requests in" "healthy"
want "PASS  dhcpcd.conf keeps dhcpcd away from the LAN port" "healthy"
nochars healthy
nl_ok "healthy box: per-port table and PASS for roles, LAN address, DHCP server, firewall, dhcpcd.conf ($(lan_addrs))"
get_lease || nl_fail "healthy box: the LAN client got no lease"
nl_ok "healthy box: a LAN client leased $ip"

echo "=== 1. swapped cables: an upstream DHCP server answers on the LAN port, the WAN port has no link"
ISP ip link set up0 down
# the upstream router's DHCP server now sits behind the LAN port, as when the cables are swapped
C ip addr add 10.77.0.1/24 dev lan0
C bash -c "exec -a nl-upstream-dhcp dnsmasq --conf-file=/dev/null --no-ping --no-daemon --no-resolv --no-hosts --user=root --bind-interfaces --interface=lan0 --listen-address=10.77.0.1 --except-interface=lo --port=0 --dhcp-range=10.77.0.50,10.77.0.60,1h --dhcp-option=3,10.77.0.1 --pid-file=/tmp/nl-upstream-dhcp.pid --dhcp-leasefile=/tmp/nl-upstream-dhcp.leases" >"$NL_T/nl-upstream-dhcp.log" 2>&1 &
sleep 1
for _ in $(seq 1 50); do wan_nocarrier && break; sleep 0.2; done
doctor
want "FAIL  Cables or roles look swapped" "swapped cables"
want "Swap the two network cables so the internet cable is in $NL_WAN_IF and your own network is in $NL_LAN_IF" "swapped cables"
want "10.77.0.1" "swapped cables"
nochars "swapped cables"
# Patronus must NOT swap the roles by itself
[[ "$(sqlite3 "$DB" "select role from interfaces where name='$NL_LAN_IF'")" == lan ]] || nl_fail "the LAN role changed by itself"
[[ "$(sqlite3 "$DB" "select role from interfaces where name='$NL_WAN_IF'")" == wan ]] || nl_fail "the WAN role changed by itself"
nl_ok "swapped cables: doctor says so with the exact fix, the roles stay as they were"
# the same through the boot pass: a console/event trail without anyone running doctor
rm -f /run/patronus/setup-status.json; sqlite3 "$DB" "delete from system_events"
late_pass || true
grep -q "Cables or roles look swapped" "$NL_OUT" || { cat "$NL_OUT"; nl_fail "the boot pass was silent about the swapped cables"; }
[[ "$(nl_events roles)" == *"Cables or roles look swapped"* ]] || nl_fail "the boot pass recorded no event for the swapped cables"
[ -s /run/patronus/setup-status.json ] && grep -q '"roles"' /run/patronus/setup-status.json || nl_fail "boot pass wrote no status for the console"
nl_ok "swapped cables: the boot pass says so on its own and records the event"
# the user fixes it (cables back): doctor is happy again
pkill -f 'nl-upstream-dhcp' 2>/dev/null || true
C ip addr del 10.77.0.1/24 dev lan0
ISP ip link set up0 up
for _ in $(seq 1 50); do wan_nocarrier || break; sleep 0.2; done
doctor
want "PASS  WAN and LAN roles match what the ports see" "cables back"
nl_ok "cables back: PASS again"

echo "=== 2. LAN without an address: the port is on a self-assigned address behind the store's back"
R ip addr flush dev $NL_LAN_IF
R ip addr add 169.254.77.7/16 dev $NL_LAN_IF
doctor
want "FAIL  LAN has no address" "no address"
want "Fix: Run: patronus doctor --repair" "no address"
nochars "no address"
nl_ok "LAN on a self-assigned address: doctor says LAN has no address, names the fix, shows no 169.254"
rm -f /run/patronus/setup-status.json
doctor --repair
lan_has_ll && { R ip -4 addr; cat "$NL_T/doctor.out"; nl_fail "after --repair the LAN still has a self-assigned address"; }
[[ "$(R ip -4 -o addr show dev $NL_LAN_IF)" == *"inet $LAN_NET.1/24"* ]] || { R ip -4 addr; cat "$NL_T/doctor.out"; nl_fail "after --repair the LAN lacks $LAN_NET.1/24"; }
want "PASS  LAN port has an address" "repair"
nl_ok "--repair: the LAN is back on $(lan_addrs)"

echo "=== 3. the system dhcpcd manager owns the LAN port (installer layout: denyinterfaces after the interface block)"
broken_conf
pkill -x dhcpcd 2>/dev/null || true
sleep 1
R dhcpcd -f /etc/dhcpcd.conf -b >"$NL_T/dhcpcd-mgr.log" 2>&1 || true
doctor
want "FAIL  dhcpcd.conf layout is wrong" "dhcpcd layout"
want "no global noipv4ll" "dhcpcd layout"
want "sits after an interface line" "dhcpcd layout"
nochars "dhcpcd layout"
nl_ok "broken dhcpcd.conf: doctor names both mistakes"
doctor --repair
grep -q '^noipv4ll$' /etc/dhcpcd.conf || { cat /etc/dhcpcd.conf; nl_fail "--repair left dhcpcd.conf without a global noipv4ll"; }
first_if=$(grep -n '^interface ' /etc/dhcpcd.conf | head -1 | cut -d: -f1)
for k in noipv4ll "denyinterfaces .*$NL_LAN_IF"; do
  at=$(grep -nE "^$k" /etc/dhcpcd.conf | head -1 | cut -d: -f1)
  { [ -n "$at" ] && [ "$at" -lt "$first_if" ]; } || { cat /etc/dhcpcd.conf; nl_fail "--repair: $k is not in the global part of dhcpcd.conf"; }
done
sleep 6
lan_has_ll && nl_fail "the dhcpcd manager put a self-assigned address back on the LAN"
want "PASS  dhcpcd.conf keeps dhcpcd away from the LAN port" "dhcpcd layout"
nl_ok "--repair: noipv4ll and denyinterfaces $NL_LAN_IF are in the global part, the manager stays off the LAN ($(lan_addrs))"

echo "=== 4. DHCP server dead after the DNS applier re-applied: dnsmasq killed by name"
pgrep -x dnsmasq >/dev/null || nl_fail "setup: dnsmasq should be running"
pkill -x dnsmasq
for _ in $(seq 1 30); do pgrep -x dnsmasq >/dev/null || break; sleep 0.2; done
get_lease && nl_fail "setup: a client still got a lease with dnsmasq dead"
doctor
want "FAIL  DHCP server is not running" "dnsmasq dead"
want "Fix: Run: patronus doctor --repair" "dnsmasq dead"
nl_ok "dnsmasq dead: doctor says the DHCP server is not running"
doctor --repair
pgrep -x dnsmasq >/dev/null || { cat "$NL_T/doctor.out"; nl_fail "--repair did not bring the DHCP server back"; }
want "PASS  DHCP server is listening" "dnsmasq repaired"
get_lease || nl_fail "after --repair a LAN client still gets no lease"
nl_ok "--repair: DHCP server is back, the client leased $ip"
# and by itself: the boot pass (verify) revives it when the config pass alone left it dead
pkill -x dnsmasq; sleep 1
late_pass || true
pgrep -x dnsmasq >/dev/null || nl_fail "the boot pass left the DHCP server dead"
nl_ok "boot pass: a dead DHCP server is running again afterwards"

echo "=== 5. reboot: the manager starts first, the box comes back the same way"
box_up
sleep 8
lan_has_ll && nl_fail "after reboot the manager put a self-assigned address on the LAN before Patronus ran"
nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "reboot: patronus apply failed"; }
late_pass || { cat "$NL_OUT"; nl_fail "reboot: late pass failed"; }
doctor
want "PASS  LAN port has an address" "after reboot"
want "PASS  DHCP server is listening" "after reboot"
want "PASS  WAN and LAN roles match what the ports see" "after reboot"
get_lease || nl_fail "after reboot a LAN client got no lease"
[ "$router" = "$LAN_NET.1" ] || nl_fail "after reboot the router option is $router"
nl_ok "after reboot: LAN $(lan_addrs), DHCP serving, client leased $ip"

echo "=== support bundle"
doctor --bundle
B=$(grep -o '/root/patronus-support-[0-9-]*\.tar\.gz' "$NL_T/doctor.out" | head -1)
[ -n "$B" ] && [ -s "$B" ] || { cat "$NL_T/doctor.out"; nl_fail "doctor --bundle wrote no bundle"; }
L=$(tar -tzf "$B")
for m in /cmd/doctor.txt /cmd/ip-addr.txt /cmd/setup-status.json /files/etc/dhcpcd.conf; do grep -q "$m" <<<"$L" || { echo "$L"; nl_fail "bundle lacks $m"; }; done
[[ "$(stat -c %a "$B")" == 600 ]] || nl_fail "bundle is not mode 600"
rm -f "$B"
nl_ok "support bundle written with the shared layout (mode 600)"
echo "ALL OK"
