#!/usr/bin/env bash
# System > Updates (track and policy) in a real browser on a real patronus-web in plain containers:
#   ci/updates-policy-page-e2e.sh <patronus-web binary> [shots dir] [browsers]
# The fixture: installed 0.3.4, a synced overlay (0.3.1 0.3.2 0.4.0_rc1 and a daily build) and a stored update.status that says
# the last automatic update was rolled back.
set -euo pipefail
BIN=${1:?usage: updates-policy-page-e2e.sh <patronus-web binary> [shots dir] [browsers]}
SHOTS=${2:-}
BROWSERS=${3:-chromium}
HERE=$(cd "$(dirname "$0")" && pwd)
PW_IMAGE=${PW_IMAGE:-mcr.microsoft.com/playwright/python:v1.65.2-noble}
WEB_RUN_IMAGE=${WEB_RUN_IMAGE:-}
if [ -z "$WEB_RUN_IMAGE" ]; then
  # the web binary links the system libraries a plain bookworm does not carry
  WEB_RUN_IMAGE=updpol-web-run:bookworm
  printf 'FROM debian:bookworm\nRUN apt-get update -qq && apt-get install -y -qq libssl3 libmnl0 libnftnl11 libelf1 zlib1g ca-certificates nftables iproute2 >/dev/null && rm -rf /var/lib/apt/lists/*\n' | docker build -q -t "$WEB_RUN_IMAGE" - >/dev/null
fi
TAG=updpol-$$
A=$TAG-web; B=$TAG-browser; V=$TAG-data
cleanup() { rc=$?; [ $rc -ne 0 ] && { docker logs --tail 40 "$A" 2>&1 || true; }; docker rm -f -v "$A" "$B" >/dev/null 2>&1 || true; docker volume rm "$V" >/dev/null 2>&1 || true; rm -rf "${FX:-/nonexistent}"; exit $rc; }
trap cleanup EXIT
PW="E2e-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')-Pw1"
FX=$(mktemp -d)
O=$FX/var/db/repos/patronus/net-firewall/patronus; mkdir -p "$O" "$FX/var/db/pkg/net-firewall/patronus-0.3.4"
for f in patronus-0.3.1 patronus-0.3.2 patronus-0.4.0_rc1 patronus-0.4.0_p202612231500 patronus-9999; do : > "$O/$f.ebuild"; done
touch -d '2026-12-10' "$O/patronus-0.3.1.ebuild"; touch -d '2026-12-18' "$O/patronus-0.3.2.ebuild"; touch -d '2026-12-21' "$O/patronus-0.4.0_rc1.ebuild"
mkdir -p "$FX/usr/bin"; printf '#!/bin/sh\nexit 0\n' > "$FX/usr/bin/emerge"; chmod +x "$FX/usr/bin/emerge"   # a Portage stand-in: the page offers its buttons and a save writes /etc/portage
docker volume create "$V" >/dev/null
docker create --name "$A" -v "$V:/var/lib/patronus" -e PATRONUS_AUTH_ETC=/tmp/auth --cap-add NET_ADMIN --cap-add NET_RAW --memory 1g --memory-swap 1g --cpus 1 \
  -e RUST_LOG=info -e PATRONUS_HTTPS_PORT=8443 -e PATRONUS_HTTP_REDIRECT_PORT=0 -e PATRONUS_ADMIN_PASSWORD="$PW" --entrypoint /patronus-web "$WEB_RUN_IMAGE" >/dev/null
docker cp "$BIN" "$A:/patronus-web"; docker cp "$FX/var" "$A:/"; docker cp "$FX/usr" "$A:/"
docker start "$A" >/dev/null
for _ in $(seq 1 60); do docker run --rm --network "container:$A" "$PW_IMAGE" curl -ksf -o /dev/null https://localhost:8443/login -L && break; sleep 1; done
PWV=${PW_IMAGE##*:v}; PWV=${PWV%%-*}
docker pull -q "$PW_IMAGE" >/dev/null
cat > "$FX/seed.py" <<'PY'
import json, sqlite3, time
now = int(time.time())
st = {"last_check": now - 3600, "last_run": now - 7200, "last_result": "rolled-back",
      "message": "Version 0.3.5 was installed and taken out again.", "from_version": "0.3.4", "to_version": "0.3.5",
      "regressions": [{"what": "DNS", "detail": "name lookups worked before the update and do not now"},
                      {"what": "VPN office", "detail": "the tunnel was up before the update and is not now"}],
      "reboot_needed": False}
c = sqlite3.connect("/data/config.db", timeout=30)
c.execute("INSERT INTO system_config (key, value, updated_at) VALUES ('update.status', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (json.dumps(st), now))
c.commit()
PY
docker create --name "$B" -v "$V:/data" --network "container:$A" --memory 3g --memory-swap 3g --cpus 2 --ipc host -e BASE_URL=https://localhost:8443 -e E2E_USER=admin -e E2E_PASSWORD="$PW" -e E2E_SHOTS=/shots -w /e2e --entrypoint sh "$PW_IMAGE" -c \
  "pip install -q --root-user-action=ignore --break-system-packages playwright==$PWV && python3 /e2e/seed.py && python3 /e2e/updates-policy-page-e2e.py $BROWSERS" >/dev/null
docker cp "$HERE/updates-policy-page-e2e.py" "$B:/e2e/updates-policy-page-e2e.py" 2>/dev/null || { docker cp "$HERE" "$B:/e2e"; }
docker cp "$FX/seed.py" "$B:/e2e/seed.py"
rc=0; docker start -a "$B" || rc=$?
[ -n "$SHOTS" ] && { mkdir -p "$SHOTS"; docker cp "$B:/shots/." "$SHOTS/" >/dev/null 2>&1 || true; }
docker rm -f -v "$B" >/dev/null
if [ $rc -eq 0 ]; then
  # the saved policy is also in Portage itself: In-series on 0.3.4 keeps the 0.4 series off a hand-run world update
  M=$(docker exec "$A" cat /etc/portage/package.mask/patronus-policy 2>&1 || true)
  case "$M" in *">=net-firewall/patronus-0.4_alpha"*) echo "PASS: Portage mask written from the policy";; *) echo "FAIL: no policy mask in Portage: $M"; rc=1;; esac
fi
[ $rc -eq 0 ] || { echo "::error::updates policy e2e failed"; exit 1; }
echo "[updates-policy] ok"
