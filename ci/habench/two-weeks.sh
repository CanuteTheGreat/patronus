#!/usr/bin/env bash
# two-weeks.sh: THE command of the two-week random-failure run (design 5.5). One command, no human, survives logout (a systemd --user unit).
#   ci/habench/two-weeks.sh [SEED] [OUT]
# 336 h, one fault every 10..60 min from the seed, the full duration table of 5.5 (modem silent up to 1 h). Look: journalctl --user -u habench-2w -f
# Stop it: systemctl --user stop habench-2w. Resume after a stop or a host reboot: run the same command with the same OUT (it continues at the next fault).
# Report at any time: python3 ci/habench/bench.py report OUT
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SEED=${1:-$(date +%Y%m%d)}
OUT=${2:-$HOME/habench-2w-$SEED}
"$HERE/lab/labctl.sh" status >/dev/null 2>&1 || "$HERE/lab/labctl.sh" up
exec systemd-run --user --unit=habench-2w --collect --property=KillMode=control-group \
  python3 "$HERE/bench.py" run --seed "$SEED" --hours 336 --gap 600:3600 --max-dwell 3600 --out "$OUT" --resume
