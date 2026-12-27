#!/bin/bash
# run_combo.sh COMBO [PRE_CUTS [WORLD_CUTS [SEED]]]: the whole campaign of one combo in its box: PRE_CUTS (default 26) cuts of an update whose `@world`
# part is already done (prepare, merge, verify, reboot, first boot), then WORLD_CUTS (default 6) cuts inside the `@world` update itself. Logs in out/COMBO/.
set -uo pipefail
C=$1; PRE=${2:-26}; WORLD=${3:-6}; SEED=${4:-$(date +%s)}
P=/w/src/ci/powercut; O=/w/out/$C
cp $P/guest_*.sh /w/guest-scripts/
bash $P/serve_new.sh > /dev/null
python3 -u $P/campaign.py $C $PRE --seed $SEED > $O/campaign.log 2>&1
python3 -u $P/campaign.py $C $WORLD --world --seed $((SEED + 1)) > $O/campaign-world.log 2>&1
echo "RUN-COMBO-DONE" >> $O/campaign-world.log
