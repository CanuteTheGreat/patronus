#!/bin/bash
# E2 (WAN lease adoption) harness. One command:
#   ci/ha-lab/e2-wan/run.sh [--quick] [--runs N] [--workers N] [--out DIR]
# Needs: docker (or E2_NATIVE=1 inside a container/host that already has iproute2 nftables conntrack conntrackd dhcpcd tcpdump python3),
# CAP_NET_ADMIN/NET_RAW/SYS_ADMIN for network namespaces. Lab only: nothing here touches a product binary or a real network.
# Exit: 0 = verdict "holds", 3 = verdict "disproved", 2 = the harness itself failed.
# NOT wired into any CI workflow on purpose (the whole HA redesign stays off until proven); a job may call it with --quick.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RUNS=50; WORKERS=3; QUICK=""; OUT="$PWD/e2-out"
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1; RUNS=3 ;;
    --runs) RUNS=$2; shift ;;
    --workers) WORKERS=$2; shift ;;
    --out) OUT=$(readlink -f "$2"); shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
mkdir -p "$OUT"
if [ -n "${E2_NATIVE:-}" ]; then
  RUNS=$RUNS WORKERS=$WORKERS QUICK=$QUICK OUT=$OUT WORK=${WORK:-$OUT/work} bash "$HERE/lib/inner.sh" || exit 2
else
  tag=e2wan-lab:$(cat "$HERE/Dockerfile" | sha256sum | cut -c1-12)
  docker image inspect "$tag" >/dev/null 2>&1 || docker build -q -t "$tag" "$HERE" >/dev/null
  work=$(mktemp -d "${TMPDIR:-/tmp}/e2wan-work.XXXXXX")
  trap 'rm -rf "$work"' EXIT
  docker run --rm --init --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
    --security-opt apparmor=unconfined --security-opt systempaths=unconfined \
    -v "$HERE:/e2:ro" -v "$OUT:/out" -v "$work:/work" -e RUNS="$RUNS" -e WORKERS="$WORKERS" -e QUICK="$QUICK" -e OUT=/out -e WORK=/work -e HOST_UID="$(id -u)" \
    "$tag" bash /e2/lib/inner.sh || exit 2
fi
python3 -I - "$OUT/verdict.json" <<'P'
import json, sys
v = json.load(open(sys.argv[1]))
print("E2 verdict:", v["verdict"], "failed:", v["failed"] or "none", "| wan runs", v["wan_runs"], "unnat runs", v["unnat_runs"])
sys.exit(0 if v["verdict"] == "holds" else 3)
P
