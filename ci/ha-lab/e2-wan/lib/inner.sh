#!/bin/bash
# runs INSIDE the lab container: golden bring-up, the WAN matrix, the row-10 matrix, the judge.
# env: RUNS (per arm/scenario), WORKERS, QUICK=1, OUT (mounted), WORK (scratch, mounted)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RUNS=${RUNS:-50}; WORKERS=${WORKERS:-3}; OUT=${OUT:-/out}; WORK=${WORK:-/work}
mkdir -p "$OUT" "$WORK"
trap '[ -n "${HOST_UID:-}" ] && chown -R "$HOST_UID" "$OUT" "$WORK" 2>/dev/null || true' EXIT
python3 "$HERE/e2lab.py" golden "$WORK"
python3 "$HERE/e2lab.py" matrix "$WORK" "$OUT/wan" "$RUNS" --workers "$WORKERS"
python3 "$HERE/unnat.py" matrix "$WORK" "$OUT/unnat" "$RUNS" --workers "$WORKERS"
cp -r "$WORK/golden/golden-"*.log "$OUT/" 2>/dev/null || true
E2_QUICK=${QUICK:-} python3 "$HERE/judge.py" "$HERE/../criteria.json" "$OUT/wan" "$OUT/unnat" "$OUT"
