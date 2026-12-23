#!/usr/bin/env bash
# Runs INSIDE a container (root, NET_ADMIN/SYS_ADMIN, wireguard-tools nftables iproute2 zbar-tools curl jq python3):
# the "Add a phone" job on a real router, proved by a real WireGuard client that is configured only from the QR code.
#   usage: ui2-vpn-netlab-inner.sh <patronus-web binary>
set -Eeuo pipefail
BIN=${1:?patronus-web binary}
PW="Lab-$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')-Pw1"
B=https://localhost:8443; CJ=/tmp/vpn-cj; T=/tmp/vpn-lab; rm -rf $T; mkdir -p $T
fail() { echo "FAIL: $*"; echo "--- web log tail"; tail -15 $T/web.log 2>/dev/null || true; echo "--- nft"; nft list ruleset 2>&1 | grep -E "VPN|wg0|51820|masq" | head -20 || true; exit 1; }
ok() { echo "PASS: $*"; }
api() { curl -ksf -b $CJ -H 'content-type: application/json' "$@"; }

# ---- topology: router (this netns) - isp - phone ; router - home
HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/ui2-vpn-lab-lib.sh"
vpn_topology

# ---- the router
mkdir -p /tmp/auth; rm -rf /var/lib/patronus
PATRONUS_AUTH_ETC=/tmp/auth PATRONUS_ADMIN_PASSWORD="$PW" PATRONUS_HTTPS_PORT=8443 PATRONUS_HTTP_REDIRECT_PORT=0 PATRONUS_WEB_UI=v2 RUST_LOG=info "$BIN" >$T/web.log 2>&1 &
WEB=$!; trap 'kill $WEB 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do curl -ksf -o /dev/null $B/login && break; sleep 1; done
curl -ksf -c $CJ -H 'content-type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PW\"}" $B/api/auth/login >/dev/null || fail "login"
api -X PUT -d '{"role":"wan","ipv4_mode":"static","ipv4":["192.0.2.1/24"],"gateway4":"192.0.2.2"}' $B/api/interfaces/wan0 >/dev/null || fail "role wan"
api -X PUT -d '{"role":"lan","ipv4_mode":"static","ipv4":["192.168.50.1/24"]}' $B/api/interfaces/lan0 >/dev/null || fail "role lan"
ok "router up with a WAN and a LAN port"

# ---- before: no phones
n=$(api $B/api/v1/ui/vpn/overview | jq '.devices|length'); [ "$n" = 0 ] || fail "devices before = $n"
ok "no devices yet, no VPN yet"

# ---- ONE request: tunnel + keys + address + firewall rules
R=$(api -d '{"name":"Alex phone","reach":"home+internet"}' $B/api/v1/ui/vpn/phones) || fail "add phone"
echo "$R" | jq -c 'del(.endpoint)'
ID=$(echo "$R" | jq .id); [ "$(echo "$R" | jq -r .created_tunnel)" = true ] || fail "tunnel was not created"
[ "$(echo "$R" | jq -r .endpoint)" = 192.0.2.1 ] || fail "dial address is not the WAN address: $(echo "$R" | jq -r .endpoint)"
ok "added in one step: tunnel wg0, keys, address $(echo "$R" | jq -r .address), $(echo "$R" | jq .rules) firewall rules"
wg show wg0 >/dev/null || fail "wg0 not in the kernel"
NFT=$(nft list ruleset); grep -q 'udp dport 51820 accept' <<<"$NFT" || fail "no input rule for the WireGuard port"
grep -q 'iifname "wg0" oifname "wan0" ip saddr 10.99.0.2' <<<"$NFT" || fail "no forward rule to the internet for the phone"
grep -q 'iifname "wg0" oifname "lan0" ip saddr 10.99.0.2' <<<"$NFT" || fail "no forward rule to home for the phone"
ok "listen port open, forward rules for home and the internet in the live nftables"

# ---- before the phone connects: the page says so
S=$(api $B/api/v1/ui/vpn/overview | jq -r '.devices[0].status'); [ "$S" = waiting ] || fail "status before connecting = $S (want waiting)"
ok "status before the phone connects: waiting (never connected)"

# ---- the phone: configured ONLY from the QR code
curl -ksf -b $CJ -o $T/qr.png $B/api/v1/ui/vpn/phones/$ID/qr.png || fail "qr png"
zbarimg -q --raw -Sqrcode.enable $T/qr.png > $T/phone.conf || fail "could not read the QR code"
grep -q '^\[Interface\]' $T/phone.conf || fail "QR does not hold a WireGuard config"
grep -q '^Endpoint = 192.0.2.1:51820' $T/phone.conf || fail "config endpoint wrong"
ok "QR code decoded to a WireGuard configuration"
vpn_phone_up $T/phone.conf
ip netns exec phone ping -c 3 -W 2 10.99.0.1 >/dev/null || fail "phone cannot reach the router over the tunnel"
ok "phone reaches the router through the tunnel (10.99.0.1)"
ip netns exec phone ping -c 2 -W 2 192.168.50.10 >/dev/null || fail "phone cannot reach a home device"
ok "phone reaches a device at home (192.168.50.10) through the router"
ip netns exec phone ping -c 2 -W 2 198.51.100.7 >/dev/null || fail "phone cannot reach the internet through home"
ok "phone reaches the internet host through home (masqueraded)"

# ---- after: the page shows it has really connected
for _ in $(seq 1 10); do S=$(api $B/api/v1/ui/vpn/overview | jq -r '.devices[0].status'); [ "$S" = connected ] && break; sleep 1; done
[ "$S" = connected ] || fail "status after connecting = $S"
L=$(api $B/api/v1/ui/vpn/overview | jq '.devices[0].last_secs'); [ "$L" != null ] && [ "$L" -lt 30 ] || fail "last contact = $L"
ok "page data: connected, last contact ${L}s ago"

# ---- reach is real: internet only means no way into home
api -X PUT -d '{"reach":"internet"}' $B/api/v1/ui/vpn/phones/$ID >/dev/null || fail "change reach"
sleep 1
if ip netns exec phone ping -c 2 -W 2 192.168.50.10 >/dev/null 2>&1; then fail "internet-only device still reaches home"; fi
ip netns exec phone ping -c 2 -W 2 198.51.100.7 >/dev/null || fail "internet-only device lost the internet"
ok "after changing to Internet only: home is blocked, the internet works"
api -X PUT -d '{"reach":"home"}' $B/api/v1/ui/vpn/phones/$ID >/dev/null || fail "change reach"; sleep 1
ip netns exec phone ping -c 2 -W 2 192.168.50.10 >/dev/null || fail "home-only device cannot reach home"
if ip netns exec phone ping -c 2 -W 2 198.51.100.7 >/dev/null 2>&1; then fail "home-only device still uses the internet through home"; fi
ok "after changing to Home only: home works, the internet through home is blocked"
CFG=$(curl -ksf -b $CJ $B/api/v1/ui/vpn/phones/$ID/config); grep -q '^AllowedIPs = 10.99.0.0/24, 192.168.50.0/24' <<<"$CFG" || fail "home-only config has the wrong AllowedIPs"
ok "downloaded config follows the reach (home networks only)"

# ---- off, then remove
api -X PUT -d '{"enabled":false}' $B/api/v1/ui/vpn/phones/$ID >/dev/null || fail "switch off"; sleep 1
if ip netns exec phone ping -c 2 -W 2 10.99.0.1 >/dev/null 2>&1; then fail "a switched-off device still connects"; fi
ok "a switched-off device is locked out"
api -X DELETE $B/api/v1/ui/vpn/phones/$ID >/dev/null || fail "remove"
[ "$(api $B/api/v1/ui/vpn/overview | jq '.devices|length')" = 0 ] || fail "device still listed"
NFT=$(nft list ruleset); if grep -q "Alex phone" <<<"$NFT"; then fail "firewall rules of the removed device are still there"; fi
ok "removed: gone from the list and its firewall rules are gone"
echo "ALL OK"
