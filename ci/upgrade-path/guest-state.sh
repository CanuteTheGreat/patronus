#!/usr/bin/env bash
# Emit only stable fingerprints from the disposable guest.
set -euo pipefail
for service in patronus-firewall patronus-applyd patronus-web; do
    case ${1:-openrc} in
        openrc) rc-service "$service" status >/dev/null 2>&1 ;;
        systemd) systemctl is-active --quiet "$service" ;;
    esac
done
curl -kfS --max-time 5 -o /dev/null https://127.0.0.1/login 2>/dev/null ||
    curl -kfSs --max-time 5 -o /dev/null https://127.0.0.1:8443/login
ip -4 route get 1.1.1.1 >/dev/null
test "$(sysctl -n net.ipv4.ip_forward)" = 1

normalize() {
    python3 -c '
import json, sys
items = json.load(sys.stdin)
for item in items:
    for key in ("expires", "cache"):
        item.pop(key, None)
print("\n".join(sorted(json.dumps(item, sort_keys=True) for item in items)))
'
}
for family in -4 -6; do
    ip -j "$family" rule list | normalize | sha256sum
    ip -j "$family" route list table all | normalize | sha256sum
done
# Stateless output excludes per-rule packet and byte counters. Keep rule order.
nft -s list table inet patronus | sha256sum
