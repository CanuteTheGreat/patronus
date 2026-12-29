# shellcheck shell=bash
# ci/netlab/run-exit-reason.sh: sourced by run.sh (and tested by test-run-exit-reason.sh).
# netlab_exit_reason RC LOGFILE [OOM] -> prints ONE line naming why run.sh exits non-zero when NO scenario failed
# (no "##### FAILED: <scenario>" line). Prints nothing when a scenario failed (its FAILED line already says what) or RC is 0.
# 2026-12-29: Netlab shard 1/6 (run 67312) ended with "FAILED: none" in the summary and a non-zero exit: the lab container was killed
# from outside (exit 137) a second time and nothing in the log said so.
netlab_exit_reason() {
  local rc=$1 log=$2 oom=${3:-false} last done_
  [ "$rc" != 0 ] || return 0
  if grep -E '^##### FAILED: ' "$log" >/dev/null 2>&1; then return 0; fi
  # the scenario that had started and never reported ("##### name.sh" without "passed in" / "FAILED (exit")
  last=$(awk '/^##### [^ ]+\.sh$/ {cur=$2} /^##### [^ ]+\.sh (passed in|FAILED)/ {if ($2==cur) cur=""} END {print cur}' "$log" 2>/dev/null)
  done_=$(grep -c -E '^##### [^ ]+\.sh passed in' "$log" 2>/dev/null || true)
  case "$rc" in
    137) if [ "$oom" = true ]; then
           echo "##### FAILED: no scenario failed, the lab container was killed by the OOM killer (exit 137, memory cap 2g)${last:+ while running $last}; $done_ scenarios passed before"
         else
           echo "##### FAILED: no scenario failed, the lab container was killed from outside (exit 137, not OOM) again after the one rerun${last:+ while running $last}; $done_ scenarios passed before; a runner restart or another job's container cleanup"
         fi ;;
    *)   echo "##### FAILED: no scenario failed, ci/netlab/run.sh exits $rc${last:+ while running $last}; $done_ scenarios passed before" ;;
  esac
}
