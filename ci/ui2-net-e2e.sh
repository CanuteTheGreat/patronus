#!/usr/bin/env bash
# Run the Network (lane C) browser e2e on a real patronus-web in plain containers: ci/ui2-net-e2e.sh <patronus-web binary> [shots dir]
set -euo pipefail
BIN=${1:?usage: ui2-net-e2e.sh <patronus-web binary> [shots dir]}
SHOTS=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
PW_IMAGE=${PW_IMAGE:-mcr.microsoft.com/playwright/python:v1.65.2-noble}
TAG=ui2net-$$
A=$TAG-web; B=$TAG-browser; IMG=$TAG-img
cleanup() { rc=$?; [ $rc -ne 0 ] && { docker logs --tail 40 "$A" 2>&1 || true; }; docker rm -f -v "$A" "$B" >/dev/null 2>&1 || true; docker rmi -f "$IMG" >/dev/null 2>&1 || true; exit $rc; }
trap cleanup EXIT
docker build -q -t "$IMG" "$HERE/ui2-net-lab" >/dev/null
docker pull -q "$PW_IMAGE" >/dev/null
rc_all=0
BROWSERS=${E2E_BROWSERS:-chromium,firefox}
for BR in ${BROWSERS//,/ }; do
  # a fresh router for every browser: the test creates networks, so it cannot run twice on one
  docker rm -f -v "$A" "$B" >/dev/null 2>&1 || true
  PW="E2e-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')-Pw1"
  docker create --name "$A" -e PATRONUS_AUTH_ETC=/tmp/auth --cap-add NET_ADMIN --cap-add NET_RAW --memory 1g --memory-swap 1g --cpus 1 \
    -e RUST_LOG=info -e PATRONUS_HTTPS_PORT=8443 -e PATRONUS_HTTP_REDIRECT_PORT=0 -e PATRONUS_ADMIN_PASSWORD="$PW" -e PATRONUS_WEB_UI=v2 --entrypoint /patronus-web "$IMG" >/dev/null
  docker cp "$BIN" "$A:/patronus-web"; docker start "$A" >/dev/null
  docker exec "$A" mkdir -p /run/openrc /var/lib/misc
  # the browser runs in its OWN network namespace and reaches the router over the docker bridge: creating a VLAN
  # inside the router's namespace must not look like a "network change" to the browser (Chromium aborts requests then)
  IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$A")
  for _ in $(seq 1 60); do docker run --rm "$PW_IMAGE" curl -ksf -o /dev/null "https://$IP:8443/login" -L && break; sleep 1; done
  echo "[ui2-net] $BR: router container $(docker inspect -f '{{.Id}}' "$A" | cut -c1-12) at $IP; interfaces before the test: $(docker exec "$A" ip -o link | wc -l); store: $(docker exec "$A" sh -c 'ls -la /var/lib/patronus 2>&1 | tr "\n" " "')"
  # a device that already holds a lease on the network the test is going to create
  docker exec "$A" sh -c "echo \"\$(( \$(date +%s) + 3600 )) aa:bb:cc:00:11:22 192.168.10.150 printer-lab *\" > /var/lib/misc/dnsmasq.leases"
  PWV=${PW_IMAGE##*:v}; PWV=${PWV%%-*}
  docker create --name "$B" --memory 3g --memory-swap 3g --cpus 2 --ipc host -e BASE_URL=https://$IP:8443 -e E2E_USER=admin -e E2E_PASSWORD="$PW" -e E2E_SHOTS=/shots -w /e2e --entrypoint sh "$PW_IMAGE" -c \
    "pip install -q --root-user-action=ignore --break-system-packages playwright==$PWV && python3 /e2e/${E2E_SCRIPT:-ui2-net-e2e.py} $BR" >/dev/null
  docker cp "$HERE/${E2E_SCRIPT:-ui2-net-e2e.py}" "$B:/e2e/${E2E_SCRIPT:-ui2-net-e2e.py}" 2>/dev/null || docker cp "$HERE" "$B:/e2e"
  rc=0; docker start -a "$B" || rc=$?
  [ -n "$SHOTS" ] && { mkdir -p "$SHOTS"; docker cp "$B:/shots/." "$SHOTS/" >/dev/null 2>&1 || true; }
  [ $rc -eq 0 ] || rc_all=1
done
[ $rc_all -eq 0 ] || { echo "::error::ui2 net e2e failed"; exit 1; }
echo "[ui2-net] ok"
