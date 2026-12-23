#!/usr/bin/env bash
# Browser e2e of the VPN pages on a real install with a real WireGuard client: ci/ui2-vpn-e2e.sh <patronus-web binary> [shots dir]
# One container: the router (patronus-web), its WAN/LAN/phone namespaces, zbarimg + wg for the phone, Playwright for the browser.
set -euo pipefail
BIN=$(readlink -f "${1:?usage: ui2-vpn-e2e.sh <patronus-web binary> [shots dir]}")
SHOTS=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
PW_IMAGE=${PW_IMAGE:-mcr.microsoft.com/playwright/python:v1.65.2-noble}
N=ui2vpne2e-$$
cleanup() { rc=$?; docker rm -f -v "$N" >/dev/null 2>&1 || true; exit $rc; }
trap cleanup EXIT
PWV=${PW_IMAGE##*:v}; PWV=${PWV%%-*}
docker pull -q "$PW_IMAGE" >/dev/null
docker create --name "$N" --memory 4g --memory-swap 4g --cpus 3 --ipc host --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --security-opt systempaths=unconfined --device /dev/net/tun -e PWV="$PWV" -e E2E_SHOTS=/shots \
  --entrypoint bash "$PW_IMAGE" /ci/ui2-vpn-e2e-inner.sh >/dev/null
docker cp "$HERE" "$N:/ci"; docker cp "$BIN" "$N:/patronus-web"
rc=0; docker start -a "$N" || rc=$?
[ -n "$SHOTS" ] && { mkdir -p "$SHOTS"; docker cp "$N:/shots/." "$SHOTS/" >/dev/null 2>&1 || true; }
[ $rc -eq 0 ] || { echo "::error::ui2 vpn e2e failed"; exit 1; }
echo "[ui2-vpn] ok"
