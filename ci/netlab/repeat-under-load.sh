#!/usr/bin/env bash
# ci/netlab/repeat-under-load.sh LANE N [CPUS]
# Runs one netlab lane N times, each time in a lab container pinned to CPUS (default 6,7) while busy loops
# are pinned to the SAME CPUs, so the test runs on a slow, busy box and nothing else on the host is loaded.
# Prints one line per run and a final "RESULT lane=... runs=N fails=F". Needs NETLAB_BIN_DIR (and NETLAB_IMAGE).
# STOP_AFTER_FAILS (default 0 = never): end the series at that many failures (the result then says runs=<done> of N).
# LAB_DOCKER_ARGS: more docker args for the lab container (e.g. "--cpus 0.2" for a router-class share of one core).
# LIMIT_CPUS_AFTER_BOOT (e.g. 0.2): the lab installs its packages at full speed, and once the lane prints
# "ok - booted" the lab container is cut to that many CPUs (docker update), so the test itself runs on a router-class share.
# LANE may also be `lan:openrc|systemd:TEST.sh` (a lan-services shard, e.g. lan:systemd:ha-sync-v2-test.sh); NETLAB_BIN_DIR then holds
# patronus-cli and patronus-web. A lane whose script prints "PASS" is not needed there: the exit status decides.
# Load: LOAD_SPINNERS busy loops (default 4) under `taskset -c CPUS`; they are killed by pid on exit.
set -uo pipefail
lane=${1:?lane script, e.g. ci/netlab/lane-u-dashboard-ui.sh}; n=${2:?runs}; cpus=${3:-6,7}
spin=${LOAD_SPINNERS:-4}
cd "$(dirname "$0")/../.."
pids=()
stop_load() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; pids=(); }
trap stop_load EXIT
for _ in $(seq "$spin"); do taskset -c "$cpus" sh -c 'while :; do :; done' & pids+=("$!"); done
export NETLAB_DOCKER_ARGS="--cpuset-cpus $cpus ${LAB_DOCKER_ARGS:-}"
fails=0
for i in $(seq "$n"); do
  log=${REPEAT_LOGDIR:-/tmp}/$(basename "$lane" .sh)-$i.log
  start=$(date +%s)
  limiter=
  if [ -n "${LIMIT_CPUS_AFTER_BOOT:-}" ]; then
    ( for _ in $(seq 1800); do
        if grep -q "^ok - booted" "$log" 2>/dev/null; then
          c=$(docker ps -q --filter name=netlab-local | head -1)
          [ -n "$c" ] && docker update --cpus "$LIMIT_CPUS_AFTER_BOOT" "$c" >/dev/null && echo "lab cut to $LIMIT_CPUS_AFTER_BOOT CPUs after boot" >>"$log"
          exit 0
        fi
        sleep 1
      done ) &
    limiter=$!
  fi
  case "$lane" in
    lan:*)
      IFS=: read -r _ init test <<<"$lane"; log=${REPEAT_LOGDIR:-/tmp}/lan-$init-$(basename "$test" .sh)-$i.log
      if NETLAB_TEST="$test" ci/netlab/lan-services.sh "$init" "${NETLAB_BIN_DIR:?}/patronus-cli" "$NETLAB_BIN_DIR/patronus-web" >"$log" 2>&1; then r=ok; else r=FAIL; fails=$((fails+1)); fi ;;
    *) if ci/netlab/run.sh "$lane" ${LANE_EXTRA_FILES:-} >"$log" 2>&1 && grep -q "^PASS " "$log"; then r=ok; else r=FAIL; fails=$((fails+1)); fi ;;
  esac
  [ -n "$limiter" ] && kill "$limiter" 2>/dev/null
  echo "run $i $r $(( $(date +%s) - start )) s ($log)"
  done_runs=$i
  if [ "${STOP_AFTER_FAILS:-0}" -gt 0 ] && [ "$fails" -ge "${STOP_AFTER_FAILS:-0}" ]; then echo "stopping: $fails failures"; break; fi
done
echo "RESULT lane=$(basename "$lane") runs=${done_runs:-0} of=$n fails=$fails cpus=$cpus spinners=$spin"
[ "$fails" = 0 ]
