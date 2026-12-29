#!/usr/bin/env bash
# Unit test of netlab_exit_reason (ci/netlab/run-exit-reason.sh): the last line of run.sh names the reason of a non-zero exit when no test failed.
set -euo pipefail
cd "$(dirname "$0")"; . ./run-exit-reason.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
printf '##### a.sh\nok\n##### a.sh passed in 3 s\n##### b.sh\nok - x\nFAILED: none\n' >"$T/killed"
out=$(netlab_exit_reason 137 "$T/killed"); grep -F 'killed from outside' <<<"$out" >/dev/null && grep -F 'while running b.sh' <<<"$out" >/dev/null && grep -F '1 scenarios passed' <<<"$out" >/dev/null || fail "killed: $out"
out=$(netlab_exit_reason 137 "$T/killed" true); grep -F 'OOM killer' <<<"$out" >/dev/null || fail "oom: $out"
out=$(netlab_exit_reason 2 "$T/killed"); grep -F 'exits 2' <<<"$out" >/dev/null || fail "other rc: $out"
printf '##### a.sh\n##### a.sh FAILED (exit 1) after 4 s\n##### netlab summary: 0 passed, 1 failed\n##### FAILED: a.sh\n' >"$T/real"
[ -z "$(netlab_exit_reason 1 "$T/real")" ] || fail "a real scenario failure must not get a second reason"
[ -z "$(netlab_exit_reason 0 "$T/killed")" ] || fail "rc 0 prints nothing"
: >"$T/empty"; out=$(netlab_exit_reason 137 "$T/empty"); grep -F '0 scenarios passed' <<<"$out" >/dev/null || fail "empty log: $out"
out=$(netlab_exit_reason 137 "$T/killed" false netlab-1-2-ab12 yes); grep -F 'container netlab-1-2-ab12, already REMOVED by another process' <<<"$out" >/dev/null || fail "gone: $out"
out=$(netlab_exit_reason 137 "$T/killed" false netlab-1-2-ab12 no); grep -F 'container netlab-1-2-ab12)' <<<"$out" >/dev/null || fail "named: $out"
grep -F 'REMOVED' <<<"$out" >/dev/null && fail "a present container must not be called removed"
# the container name is unique per job on the docker host ($$ alone is not: two jobs of one run killed each other's lab)
grep -E '^CBASE=.*\$\$-\$\(od -An -N4 -tx1 /dev/urandom' run.sh >/dev/null || fail "run.sh: CBASE lost its random suffix"
echo "PASS test-run-exit-reason"
