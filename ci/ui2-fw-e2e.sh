#!/usr/bin/env bash
# Run the Firewall (lane B) browser e2e of the UI v2 on a real patronus-web in a plain container (no image build): ci/ui2-e2e.sh <patronus-web binary> [shots dir]
# One server with an administrator (ci/ui2-fw-e2e.py).
set -euo pipefail
BIN=${1:?usage: ui2-fw-e2e.sh <patronus-web binary> [shots dir]}
SHOTS=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
PW_IMAGE=${PW_IMAGE:-mcr.microsoft.com/playwright/python:v1.65.2-noble}
WEB_RUN_IMAGE=${WEB_RUN_IMAGE:-debian:bookworm}
TAG=ui2fwe2e-$$
SCRIPT=${E2E_SCRIPT:-ui2-fw-e2e.py}   # ui2-fw-feed-e2e.py: the threat feed form (needs APPLYD_BIN)
A=$TAG-web; B=$TAG-browser
cleanup() { rc=$?; [ $rc -ne 0 ] && { docker logs --tail 40 "$A" 2>&1 || true; }; docker rm -f -v "$A" "$B" >/dev/null 2>&1 || true; exit $rc; }
trap cleanup EXIT
PW="E2e-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')-Pw1"
start() { # name, extra env...
  local n=$1; shift
  docker create --name "$n" -e PATRONUS_AUTH_ETC=/tmp/auth --cap-add NET_ADMIN --cap-add NET_RAW ${WEB_DOCKER_ARGS:-} --memory 1g --memory-swap 1g --cpus 1 \
    -e RUST_LOG=info -e PATRONUS_HTTPS_PORT=8443 -e PATRONUS_HTTP_REDIRECT_PORT=0 "$@" --entrypoint /patronus-web "$WEB_RUN_IMAGE" >/dev/null
  docker cp "$BIN" "$n:/patronus-web"; docker start "$n" >/dev/null
  for _ in $(seq 1 60); do docker run --rm --network "container:$n" "$PW_IMAGE" curl -ksf -o /dev/null https://localhost:8443/login -L && return 0; sleep 1; done
  echo "::error::$n did not come up"; return 1
}
start "$A" -e PATRONUS_ADMIN_PASSWORD="$PW"
# A firewall change made on the page is collected and applied with a safety net that applyd enforces: with APPLYD_BIN set
# (a patronus binary) the helper runs beside the web server, like on a real install.
if [ -n "${APPLYD_BIN:-}" ]; then
  docker cp "$APPLYD_BIN" "$A:/patronus-applyd"
  docker exec -d "$A" sh -c 'mkdir -p /run/patronus && exec /patronus-applyd applyd --group root --db /var/lib/patronus/config.db >/tmp/applyd.log 2>&1'
  sleep 2
fi
PWV=${PW_IMAGE##*:v}; PWV=${PWV%%-*}
docker pull -q "$PW_IMAGE" >/dev/null
docker create --name "$B" --network "container:$A" --memory 3g --memory-swap 3g --cpus 2 --ipc host -e BASE_URL=https://localhost:8443 -e E2E_USER=admin -e E2E_PASSWORD="$PW" -e E2E_SHOTS=/shots -w /e2e --entrypoint sh "$PW_IMAGE" -c \
  "pip install -q --root-user-action=ignore --break-system-packages playwright==$PWV && python3 /e2e/$SCRIPT chromium,firefox" >/dev/null
docker cp "$HERE/." "$B:/e2e"
rc=0; docker start -a "$B" || rc=$?
[ -n "$SHOTS" ] && { mkdir -p "$SHOTS"; docker cp "$B:/shots/." "$SHOTS/" >/dev/null 2>&1 || true; }
docker rm -f -v "$B" >/dev/null
[ $rc -eq 0 ] || { echo "::error::ui2 firewall e2e failed"; exit 1; }
echo "[ui2-fw] ok"
