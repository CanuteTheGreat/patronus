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
# Router-advertisement routes are installed twice depending on boot timing: by
# networkd (metric 1002) and by the kernel accept_ra handler (metric 1024, a
# kernel-protocol SLAAC prefix). Compare the routes themselves, not that race.
lines = set()
for item in items:
    if item.get("protocol") == "kernel" and item.get("dst", "").endswith("/64") \
            and not item["dst"].startswith("fe80:"):
        continue
    for key in ("expires", "cache", "metric", "metrics"):
        item.pop(key, None)
    lines.add(json.dumps(item, sort_keys=True))
print("\n".join(sorted(lines)))
'
}
for family in -4 -6; do
    ip -j "$family" rule list | normalize
    ip -j "$family" route list table all | normalize
done
# Stateless output excludes per-rule packet and byte counters. Keep rule order.
nft -s list table inet patronus | sha256sum
