#!/usr/bin/env bash
# run-ci.sh: the NIGHTLY SHORT run of the HA bench (the first 12 faults of the baseline plan, about 1-2 h). Needs the lab (ci/habench/lab/README.md) on this host:
# KVM, the router images in $HABENCH_HOME. Result in $OUT; exit 1 when the run is WORSE than ci/habench/baseline.json (compare), 3 when no lab.
# Off by default: .forgejo/workflows/ha-bench-nightly.yml only runs when the repository variable HABENCH_NIGHTLY is 1 (or on workflow_dispatch).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-${AGENT_WORKDIR:-/tmp}/habench-nightly-$(date +%Y%m%d)}
SEED=${SEED:-20261227}   # the baseline seed: the plan is prefix-stable, so the first FAULTS faults are the same ones as in baseline.json
FAULTS=${FAULTS:-12}
python3 -I -m unittest discover -s "$HERE/tests"
[ -x "$HERE/lab/labctl.sh" ] || { echo "no lab: $HERE/lab/labctl.sh missing"; exit 3; }
"$HERE/lab/labctl.sh" up
trap '"$HERE/lab/labctl.sh" down || true' EXIT
python3 "$HERE/bench.py" run --seed "$SEED" --faults "$FAULTS" --gap "${GAP:-120:420}" --max-dwell "${MAX_DWELL:-300}" --out "$OUT"
python3 "$HERE/bench.py" report "$OUT" >/dev/null
[ -s "$HERE/baseline.json" ] && python3 "$HERE/bench.py" compare "$OUT" "$HERE/baseline.json"
echo "habench nightly: $OUT/summary.json"
