#!/usr/bin/env bash
# Run the UI v2 browser e2e on a real patronus-web in a plain container (no image build): ci/ui2-e2e.sh <patronus-web binary> [shots dir]
# Two servers: one with an administrator (ci/ui2-e2e.py), one without an account (ci/ui2-firstrun-e2e.py).
set -euo pipefail
BIN=${1:?usage: ui2-e2e.sh <patronus-web binary> [shots dir]}
SHOTS=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
PW_IMAGE=${PW_IMAGE:-mcr.microsoft.com/playwright/python:v1.65.2-noble}
WEB_RUN_IMAGE=${WEB_RUN_IMAGE:-debian:bookworm}
TAG=ui2e2e-$$
A=$TAG-web; F=$TAG-first; B=$TAG-browser
cleanup() { rc=$?; [ $rc -ne 0 ] && { docker logs --tail 40 "$A" 2>&1 || true; docker logs --tail 40 "$F" 2>&1 || true; }; docker rm -f -v "$A" "$F" "$B" >/dev/null 2>&1 || true; exit $rc; }
trap cleanup EXIT
PW="E2e-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')-Pw1"
start() { # name, extra env...
  local n=$1; shift
  docker create --name "$n" -e PATRONUS_AUTH_ETC=/tmp/auth --cap-add NET_ADMIN --cap-add NET_RAW --memory 1g --memory-swap 1g --cpus 1 \
    -e RUST_LOG=info -e PATRONUS_HTTPS_PORT=8443 -e PATRONUS_HTTP_REDIRECT_PORT=0 "$@" --entrypoint /patronus-web "$WEB_RUN_IMAGE" >/dev/null
  docker cp "$BIN" "$n:/patronus-web"; docker start "$n" >/dev/null
  for _ in $(seq 1 60); do docker run --rm --network "container:$n" "$PW_IMAGE" curl -ksf -o /dev/null https://localhost:8443/login -L && return 0; sleep 1; done
  echo "::error::$n did not come up"; return 1
}
start "$A" -e PATRONUS_ADMIN_PASSWORD="$PW"
start "$F" -e PATRONUS_WEB_UI=v2 -e PATRONUS_FIRST_RUN_SETUP=1 -e PATRONUS_FIRST_RUN_CONSOLE=0 -e PATRONUS_FIRST_RUN_CODE_FILE=/tmp/first-run-code
PWV=${PW_IMAGE##*:v}; PWV=${PWV%%-*}
docker pull -q "$PW_IMAGE" >/dev/null
CODE=$(docker exec "$F" sh -c 'for i in 1 2 3 4 5; do cat /tmp/first-run-code 2>/dev/null && break; sleep 1; done' | tr -d '\n')
docker create --name "$B" --network "container:$A" --memory 3g --memory-swap 3g --cpus 2 --ipc host -e BASE_URL=https://localhost:8443 -e E2E_USER=admin -e E2E_PASSWORD="$PW" -e E2E_SHOTS=/shots -w /e2e --entrypoint sh "$PW_IMAGE" -c \
  "pip install -q --root-user-action=ignore --break-system-packages playwright==$PWV && python3 /e2e/ui2-e2e.py chromium,firefox" >/dev/null
docker cp "$HERE/ui2-e2e.py" "$B:/e2e/ui2-e2e.py" 2>/dev/null || { docker cp "$HERE" "$B:/e2e"; }
rc=0; docker start -a "$B" || rc=$?
[ -n "$SHOTS" ] && { mkdir -p "$SHOTS"; docker cp "$B:/shots/." "$SHOTS/" >/dev/null 2>&1 || true; }
docker rm -f -v "$B" >/dev/null
[ $rc -eq 0 ] || { echo "::error::ui2 e2e failed"; exit 1; }
# first run: its own browser container on the other server's network namespace
docker create --name "$B" --network "container:$F" --memory 2g --memory-swap 2g --cpus 2 --ipc host -e BASE_URL=https://localhost:8443 -e FIRSTRUN_CODE="$CODE" -e E2E_SHOTS=/shots -w /e2e --entrypoint sh "$PW_IMAGE" -c \
  "pip install -q --root-user-action=ignore --break-system-packages playwright==$PWV && python3 /e2e/ui2-firstrun-e2e.py" >/dev/null
docker cp "$HERE/ui2-firstrun-e2e.py" "$B:/e2e/ui2-firstrun-e2e.py" 2>/dev/null || docker cp "$HERE" "$B:/e2e"
rc=0; docker start -a "$B" || rc=$?
[ -n "$SHOTS" ] && docker cp "$B:/shots/." "$SHOTS/" >/dev/null 2>&1 || true
[ $rc -eq 0 ] || { echo "::error::ui2 first-run e2e failed"; exit 1; }
echo "[ui2] ok"
