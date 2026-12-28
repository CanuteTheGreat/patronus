#!/bin/bash
# full_combo.sh COMBO [SEED]: the whole proof of one combo in its box: the cuts (run_combo.sh) and then the three bad versions (scenarios.py).
set -uo pipefail
C=$1; P=/w/src/ci/powercut; O=/w/out/$C
bash $P/run_combo.sh $C 26 6 ${2:-$(date +%s)} > $O/run_combo.log 2>&1
python3 -u $P/scenarios.py $C never-boots no-network selftest-fails > $O/scenarios.log 2>&1
echo FULL-COMBO-DONE >> $O/scenarios.log
