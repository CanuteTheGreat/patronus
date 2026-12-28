#!/usr/bin/env bash
# ci/netlab/repeat-under-load.sh LANE N [CPUS]
# Runs one netlab lane N times, each time in a lab container pinned to CPUS (default 6,7) while busy loops
# are pinned to the SAME CPUs, so the test runs on a slow, busy box and nothing else on the host is loaded.
# Prints one line per run and a final "RESULT lane=... runs=N fails=F". Needs NETLAB_BIN_DIR (and NETLAB_IMAGE).
# STOP_AFTER_FAILS (default 0 = never): end the series at that many failures (the result then says runs=<done> of N).
# Load: LOAD_SPINNERS busy loops (default 4) under `taskset -c CPUS`; they are killed by pid on exit.
set -uo pipefail
lane=${1:?lane script, e.g. ci/netlab/lane-u-dashboard-ui.sh}; n=${2:?runs}; cpus=${3:-6,7}
spin=${LOAD_SPINNERS:-4}
cd "$(dirname "$0")/../.."
pids=()
stop_load() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; pids=(); }
trap stop_load EXIT
for _ in $(seq "$spin"); do taskset -c "$cpus" sh -c 'while :; do :; done' & pids+=("$!"); done
export NETLAB_DOCKER_ARGS="--cpuset-cpus $cpus"
fails=0
for i in $(seq "$n"); do
  log=${REPEAT_LOGDIR:-/tmp}/$(basename "$lane" .sh)-$i.log
  start=$(date +%s)
  if ci/netlab/run.sh "$lane" >"$log" 2>&1 && grep -q "^PASS " "$log"; then r=ok; else r=FAIL; fails=$((fails+1)); fi
  echo "run $i $r $(( $(date +%s) - start )) s ($log)"
  done_runs=$i
  if [ "${STOP_AFTER_FAILS:-0}" -gt 0 ] && [ "$fails" -ge "${STOP_AFTER_FAILS:-0}" ]; then echo "stopping: $fails failures"; break; fi
done
echo "RESULT lane=$(basename "$lane") runs=${done_runs:-0} of=$n fails=$fails cpus=$cpus spinners=$spin"
[ "$fails" = 0 ]
