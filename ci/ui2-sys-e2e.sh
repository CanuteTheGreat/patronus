#!/usr/bin/env bash
# Run the System (lane F) browser e2e on a real patronus-web in plain containers: ci/ui2-sys-e2e.sh <patronus-web binary> [shots dir] [browsers]
set -euo pipefail
BIN=${1:?usage: ui2-sys-e2e.sh <patronus-web binary> [shots dir] [browsers]}
SHOTS=${2:-}
BROWSERS=${3:-chromium,firefox}
HERE=$(cd "$(dirname "$0")" && pwd)
PW_IMAGE=${PW_IMAGE:-mcr.microsoft.com/playwright/python:v1.65.2-noble}
WEB_RUN_IMAGE=${WEB_RUN_IMAGE:-debian:bookworm}
TAG=ui2sys-$$
A=$TAG-web; B=$TAG-browser
cleanup() { rc=$?; [ $rc -ne 0 ] && { docker logs --tail 40 "$A" 2>&1 || true; }; docker rm -f -v "$A" "$B" >/dev/null 2>&1 || true; exit $rc; }
trap cleanup EXIT
PW="E2e-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')-Pw1"
docker create --name "$A" -e PATRONUS_AUTH_ETC=/tmp/auth --cap-add NET_ADMIN --cap-add NET_RAW --memory 1g --memory-swap 1g --cpus 1 \
  -e RUST_LOG=info -e PATRONUS_HTTPS_PORT=8443 -e PATRONUS_HTTP_REDIRECT_PORT=0 -e PATRONUS_ADMIN_PASSWORD="$PW" --entrypoint /patronus-web "$WEB_RUN_IMAGE" >/dev/null
docker cp "$BIN" "$A:/patronus-web"; docker start "$A" >/dev/null
for _ in $(seq 1 60); do docker run --rm --network "container:$A" "$PW_IMAGE" curl -ksf -o /dev/null https://localhost:8443/login -L && break; sleep 1; done
PWV=${PW_IMAGE##*:v}; PWV=${PWV%%-*}
docker pull -q "$PW_IMAGE" >/dev/null
docker create --name "$B" --network "container:$A" --memory 3g --memory-swap 3g --cpus 2 --ipc host -e BASE_URL=https://localhost:8443 -e E2E_USER=admin -e E2E_PASSWORD="$PW" -e E2E_SHOTS=/shots -w /e2e --entrypoint sh "$PW_IMAGE" -c \
  "pip install -q --root-user-action=ignore --break-system-packages playwright==$PWV && python3 /e2e/ui2-sys-e2e.py $BROWSERS" >/dev/null
docker cp "$HERE/ui2-sys-e2e.py" "$B:/e2e/ui2-sys-e2e.py" 2>/dev/null || docker cp "$HERE" "$B:/e2e"
rc=0; docker start -a "$B" || rc=$?
[ -n "$SHOTS" ] && { mkdir -p "$SHOTS"; docker cp "$B:/shots/." "$SHOTS/" >/dev/null 2>&1 || true; }
docker rm -f -v "$B" >/dev/null
[ $rc -eq 0 ] || { echo "::error::ui2 system e2e failed"; exit 1; }
echo "[ui2-sys] ok"
