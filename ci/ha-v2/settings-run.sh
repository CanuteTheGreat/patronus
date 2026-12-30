#!/bin/bash
# settings-run.sh MODE N OUT   On the KVM host (W = the lab work dir, made by settings-base.sh; W/browser = node + playwright + firefox).
#   MODE good     N cycles: pair by a code, one button updates both, switch off (the update is the good newer package)
#   MODE failure  N cycles: the same, but the newer package is one whose web service cannot start (the standby's own self-test fails: rolled back, owner untouched)
# Each cycle: fresh member overlays of the base image, the lab (modem, far side, mirrors), ONE browser run from a client namespace that has no ssh to the routers
# (settings-cycle.cjs). OUT/MODE-NN.json (the test's result line), MODE-NN.log (its output), MODE-NN.members.log (what the routers say afterwards, read by the lab, not by the test),
# OUT/summary.tsv (NN rc seconds). Exit 0 when every cycle was green.
set -uo pipefail
MODE=${1:?good|failure}; N=${2:?runs}; OUT=${3:?outdir}; W=${W:?}; export W
L=$W/lab; CTL=$L/labctl.sh; B=$W/browser
mkdir -p "$OUT"; . "$L/lab.env"
FROM=$(sed -n 's/^package=//p' "$W/img/base.info"); TO=$(sed -n 's/^update_to=//p' "$W/img/base.info")
PW='Kx9!mQv2-tle-77Zp'
mkdir -p "$B/ci/ha-v2"; cp "$(dirname "$0")/settings-cycle.cjs" "$B/ci/ha-v2/"
green=0
for i in $(seq -w 1 "$N"); do
  t0=$SECONDS; t0epoch=$(date +%s); tag=$MODE-$i
  "$CTL" down >/dev/null 2>&1; "$CTL" reset >/dev/null 2>&1
  if ! "$CTL" up --settings >"$OUT/$tag.up.log" 2>&1; then echo -e "$i\tup-failed\t$((SECONDS-t0))" | tee -a "$OUT/summary.tsv"; continue; fi
  "$CTL" mirror start >>"$OUT/$tag.up.log" 2>&1; [[ $MODE = failure ]] && "$CTL" mirror use bad
  extra=; [[ $MODE = failure ]] && extra=--failed-self-test
  # the user plugs the standby's internet cable in once the pairing has closed its WAN gate (the standby's own gate table exists); the browser test does not touch cables
  ( for _ in $(seq 1 600); do "$CTL" ssh b 'nft list table netdev patronus_ha_gate >/dev/null 2>&1' >/dev/null 2>&1 && { "$CTL" link up b wan; echo "cable plugged $(date +%T)" >>"$OUT/$tag.up.log"; break; }; sleep 1; done ) &
  cable=$!
  "$CTL" nsx ip netns exec client sudo -u "$(id -un)" env HOME="$HOME" HA_SETTINGS_ISOLATED_LAB=yes HA_LAB_PASSWORD="$PW" HA_FROM="$FROM" HA_TO="$TO" \
     FIREFOX_PATH="$B/firefox/firefox" PATH="$B:$PATH" bash -c "cd $B && node ci/ha-v2/settings-cycle.cjs $extra" >"$OUT/$tag.out" 2>"$OUT/$tag.log"
  rc=$?
  kill "$cable" 2>/dev/null; wait "$cable" 2>/dev/null
  tail -n1 "$OUT/$tag.out" >"$OUT/$tag.json"; awk -v t0="$t0epoch" '$1>t0' "$W/lab/modem.log" | grep -a " v4 " | tail -n 400 >"$OUT/$tag.modem4.log" 2>/dev/null
  for m in a b; do { echo "== $m"; "$CTL" ssh $m 'qlist -Iv net-firewall/patronus; patronus update status 2>&1 | head -20; tail -40 /var/log/patronus/autoupdate.log 2>/dev/null; tail -20 /var/log/patronus/web.log 2>/dev/null; echo --- wan; cat /run/patronus/ha-wan-watch.log /run/patronus/ha-v2-notify.log 2>/dev/null; ip -br a show scope global 2>/dev/null' 2>&1; } >>"$OUT/$tag.members.log"; done
  [[ $rc = 0 ]] && green=$((green+1))
  echo -e "$i\t$rc\t$((SECONDS-t0))" | tee -a "$OUT/summary.tsv"
  [[ $rc != 0 && -n ${KEEP_ON_FAIL:-} ]] && { echo "lab kept for inspection"; exit 1; }
  "$CTL" down >/dev/null 2>&1
done
echo "green $green of $N"; [[ $green = "$N" ]]
