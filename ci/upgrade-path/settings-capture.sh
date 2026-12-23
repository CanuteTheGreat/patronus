#!/usr/bin/env bash
# Runs IN the guest (settings-guest.sh pipes it to `bash -s -- USER PASSWORD`): what an administrator sees and what the router does.
set -eu
u=$1; p=$2
jar=$(mktemp)
# traffic passes: the WAN lease is back (default route) and the QEMU gateway answers, before anything is compared
for _ in $(seq 1 40); do
    ip -4 route show default | grep default >/dev/null && ping -c1 -W2 10.0.2.2 >/dev/null 2>&1 && break
    sleep 3
done
ip -4 route show default | grep default >/dev/null
ping -c1 -W3 10.0.2.2 >/dev/null
code=000
for _ in $(seq 1 20); do
    code=$(curl -ksS -m 8 -c "$jar" -o /dev/null -w '%{http_code}' -H 'content-type: application/json' \
        -d "{\"username\":\"$u\",\"password\":\"$p\"}" https://127.0.0.1/api/auth/login 2>/dev/null || true)
    [ "$code" = 200 ] && break
    sleep 3
done
[ "$code" = 200 ] || { echo "login $code" >&2; exit 1; }
api() { curl -ksS -m 10 -b "$jar" "https://127.0.0.1$1"; }
echo "--- effective web settings"
api /api/system/web | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["effective"], sort_keys=True))'
echo "--- effective update settings"
api /api/system/updates/channel | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["effective"], sort_keys=True))'
echo "--- sign-in: who am I"
api /api/auth/me | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("username"), d.get("role"))'
echo "--- ports"
for port in 443 9443; do
    printf '%s ' "$port"; curl -ks -m 6 -o /dev/null -w '%{http_code}\n' "https://127.0.0.1:$port/login" || true
done
printf 'http80 '; curl -s -m 6 -o /dev/null -w '%{http_code}\n' http://127.0.0.1/ || true
echo "--- ruleset"
nft -s list ruleset
echo "--- routes"
# the LAN address is a DHCP lease on a release before main's dhcp-lan change (269be62bd) and a static address after it: compare the
# routes, not how they were installed
ip -4 route show table main | sed -E 's/ (proto [a-z]+|metric [0-9]+)//g; s/ +$//' | sort
test "$(sysctl -n net.ipv4.ip_forward)" = 1
