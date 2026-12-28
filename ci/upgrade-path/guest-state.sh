#!/usr/bin/env bash
# Emit only stable fingerprints from the disposable guest.
set -euo pipefail
# say WHICH command failed (a bare "Network is unreachable" from `ip route get` was all the CI log showed, run 65112)
trap 'echo "guest-state.sh: line $LINENO failed (exit $?): $BASH_COMMAND" >&2' ERR
case ${1:-openrc} in
    systemd) failed=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ') ;;
    openrc) failed=$(rc-status --crashed 2>/dev/null | awk 'NF && $1 != "Runlevel:" && $1 != "Dynamic" {print $1}' | tr '\n' ' ') ;;
esac
# A package update must not leave a unit failed (patronus-motd-1-r8 shipped a console menu that could not import netlayout: live-netfix failed)
[[ -z ${failed// } ]] || { echo "Failed services after boot: $failed" >&2; exit 1; }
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

# The LAN port is a downstream link: how it learns its own address (DHCP lease or static) and whether it accepts router advertisements
# is a product decision that changed between releases (the LAN is static now and takes no default route from its own clients' side), so
# the LAN's IPv6 state and the origin ("protocol") of its connected IPv4 prefix are not part of the fingerprint. Everything the
# WAN side and the user's own routes and rules say is.
lan=$(sed -n 's/^lan_interface *= *"\(.*\)"/\1/p' /etc/patronus/patronus.toml | head -1)
export LAN_IF=$lan
normalize() {
    python3 -c '
import json, sys
items = json.load(sys.stdin)
# Router-advertisement routes are installed twice depending on boot timing: by
# networkd (metric 1002) and by the kernel accept_ra handler (metric 1024, a
# kernel-protocol SLAAC prefix). Compare the routes themselves, not that race.
import os
lan = os.environ.get("LAN_IF", "")
lines = set()
for item in items:
    v6 = ":" in item.get("dst", "") or ":" in item.get("gateway", "")
    if lan and item.get("dev") == lan and v6:
        continue
    # The own IPv6 link-local addresses (local-table host routes) come and go with address-generation timing
    # (stable-privacy and EUI-64 forms); they are not routing policy.
    if item.get("table") == "local" and item.get("type") == "local" and item.get("dst", "").startswith("fe80:"):
        continue
    if item.get("scope") == "link" and "gateway" not in item and item.get("protocol") in ("dhcp", "kernel", "static", "boot"):
        item["protocol"] = "connected"
    if item.get("protocol") == "kernel" and item.get("dst", "").endswith("/64") \
            and not item["dst"].startswith("fe80:"):
        continue
    # The own IPv6 host addresses (link-local and SLAAC) are not routing state. A port that the system dhcpcd runs with `slaac private`
    # gets its stable interface identifier from dhcpcd; when `patronus apply` raises the link before dhcpcd takes over address
    # generation (patronus-firewall.service and dhcpcd.service are unordered), the kernel MAC-derived EUI-64 identifier is used
    # instead or as well (about 1 boot in 7, any boot, not only after a rollback; CI run 60274). It is fixed for the rest of the
    # boot, so waiting does not help, and it says nothing about routes or the firewall.
    if item.get("table") == "local" and item.get("type") == "local" and ":" in item.get("dst", "") \
            and item.get("dev") != "lo":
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
