#!/usr/bin/env bash
# Host-side unit test of the Wi-Fi job's skip policy (ci/hwsim-lock.sh): a green run needs every scenario EXECUTED; a
# SKIP, a missing module or a scenario that prints no check line fails unless HWSIM_ALLOW_SKIP=1. Pure bash, no radios.
set -euo pipefail
cd "$(dirname "$0")/.."
fails=0
t() { # NAME EXPECTED_RC SCRIPT_BODY
  local out rc=0; out=$(HWSIM_ALLOW_SKIP="${ALLOW:-0}" bash -c "set -euo pipefail; . ci/hwsim-lock.sh; $3" 2>&1) || rc=$?
  if [ "$rc" = "$2" ]; then echo "ok - $1"; else echo "FAIL - $1: rc=$rc want $2"; echo "$out" | sed 's/^/    /'; fails=$((fails + 1)); fi
}
t "all scenarios executed -> green" 0 'hwsim_run a bash -c "echo ok - x"; hwsim_run b bash -c "echo PASS b"; hwsim_summary'
t "summary counts them" 0 'hwsim_run a bash -c "echo ok - x"; hwsim_summary | grep -F "executed=1" >/dev/null || exit 9'
t "a failing scenario -> red" 1 'hwsim_run a bash -c "echo ok - x; exit 3"; hwsim_summary'
t "a SKIP line -> red" 1 'hwsim_run a bash -c "echo SKIP: need 4 radios"; hwsim_summary'
t "no check line -> red" 1 'hwsim_run a bash -c "echo nothing"; hwsim_summary'
t "no scenario at all -> red" 1 'hwsim_summary'
t "missing module -> red" 1 'hwsim_skip_or_fail "this kernel has no mac80211_hwsim"'
ALLOW=1 t "missing module with HWSIM_ALLOW_SKIP=1 -> skip" 0 'hwsim_skip_or_fail "this kernel has no mac80211_hwsim"'
ALLOW=1 t "SKIP only with HWSIM_ALLOW_SKIP=1 and nothing executed -> red" 1 'hwsim_run a bash -c "echo SKIP: x"; hwsim_summary'
# leaked-module reclaim (hwsim_reclaim_leaked): fake docker prints the radio state, a fake /proc/modules says loaded
LM=$(mktemp); echo 'mac80211_hwsim 139264 0 - Live 0x0' > "$LM"; NM=$(mktemp); echo 'mac80211 1912832 0 - Live 0x0' > "$NM"
export HWSIM_RECHECK_S=0
rc_t() { # NAME WANT_UNLOAD(0/1) MODULES STATE
  local out; out=$(HWSIM_PROC_MODULES=$3 bash -c "set -euo pipefail; . ci/hwsim-lock.sh; fake() { echo '$4'; }; HWSIM_DOCKER=fake
    unl() { echo UNLOADED; }; hwsim_reclaim_leaked img unl" 2>&1) || { echo "FAIL - $1: rc!=0"; fails=$((fails + 1)); return; }
  local got=0; grep -F UNLOADED <<<"$out" >/dev/null && got=1
  if [ "$got" = "$2" ]; then echo "ok - $1"; else echo "FAIL - $1: unloaded=$got want $2"; echo "$out" | sed 's/^/    /'; fails=$((fails + 1)); fi; }
rc_t "leaked module, all radios idle in the host netns -> unloaded" 1 "$LM" "3 3"
rc_t "module in use (radios moved into a container) -> left alone" 0 "$LM" "4 0"
rc_t "partly moved radios -> left alone" 0 "$LM" "4 2"
rc_t "module not loaded -> nothing" 0 "$NM" "3 3"
rc_t "unreadable state -> left alone" 0 "$LM" ""
# orphan reaping (hwsim_reap_orphans): fake docker lists two scenario containers + an unrelated one; only the old one
# whose name ends in hwsim-<pid> is removed
FD=$(mktemp); cat > "$FD" <<'F'
#!/bin/sh
case "$1" in
  ps) printf '%s\n' bandsteer-hwsim-153 xbss-hwsim-9 FORGEJO-ACTIONS-TASK-1_JOB-x-hwsim-job;;
  inspect) case "$4" in bandsteer-hwsim-153) date -u -d '10 hours ago' +%Y-%m-%dT%H:%M:%SZ;; *) date -u +%Y-%m-%dT%H:%M:%SZ;; esac;;
  rm) echo "RM $3" >> "$FAKE_LOG";;
esac
F
chmod +x "$FD"; FL=$(mktemp)
HWSIM_RECHECK_S=0 FAKE_LOG=$FL HWSIM_DOCKER=$FD bash -c "set -euo pipefail; . ci/hwsim-lock.sh; hwsim_reap_orphans" >/dev/null 2>&1 || true
if [ "$(cat "$FL")" = "RM bandsteer-hwsim-153" ]; then echo "ok - orphaned scenario container removed, fresh and unrelated ones kept"
else echo "FAIL - orphan reaping: got '$(cat "$FL")'"; fails=$((fails + 1)); fi
rm -f "$FD" "$FL"
# the host lock: first come, first served, and a refusal names its reason. Stateful fake docker (networks = files).
FS=$(mktemp -d); mkdir -p "$FS/net"; FD=$FS/docker; cat > "$FD" <<'F'
#!/bin/bash
N=$FAKE_STATE/net
case "$1 $2" in
  "network create") shift 2; h=; ts=; while [ "$1" = --label ]; do case "$2" in patronus.hwsim-holder=*) h=${2#*=};; patronus.hwsim-lock=*) ts=${2#*=};; esac; shift 2; done
    [ -e "$N/$1" ] && exit 1; echo "$h $ts" > "$N/$1";;
  "network inspect") [ -e "$N/${@: -1}" ] || exit 1; case "$4" in *.Id*) echo "${@: -1} $(cat "$N/${@: -1}")";; *) cat "$N/${@: -1}";; esac;;
  "network rm") rm -f "$N/$3";;
  "network ls") ls "$N";;
  "container inspect") exit 1;;
esac
F
chmod +x "$FD"; export FAKE_STATE=$FS HWSIM_DOCKER=$FD HWSIM_POLL_S=0.2
echo "somebody $(date +%s)" > "$FS/net/patronus-hwsim-lock"
tk() { bash -c ". ci/hwsim-lock.sh; hwsim_lock_take >/dev/null; echo $1 >> $FS/order; sleep 1; hwsim_lock_drop" & }
tk B; for _ in $(seq 50); do [ "$(ls "$FS/net" | grep -c -- '-q-')" -ge 1 ] && break; sleep 0.1; done
tk C; for _ in $(seq 50); do [ "$(ls "$FS/net" | grep -c -- '-q-')" -ge 2 ] && break; sleep 0.1; done
rm -f "$FS/net/patronus-hwsim-lock"; wait
if [ "$(tr '\n' ' ' < "$FS/order")" = "B C " ] && [ -z "$(ls "$FS/net")" ]; then echo "ok - waiters get the host lock in the order they arrived; no ticket or lock is left"
else echo "FAIL - lock order: '$(tr '\n' ' ' < "$FS/order")' left: $(ls "$FS/net" | tr '\n' ' ')"; fails=$((fails + 1)); fi
echo "somebody $(( $(date +%s) - 125 * 60 + 5400 ))" > "$FS/net/patronus-hwsim-lock"
out=$(HWSIM_WAIT_S=1 bash -c ". ci/hwsim-lock.sh; hwsim_lock_take" 2>&1) && rc=0 || rc=$?
if [ "$rc" = 1 ] && grep -F '::error::another mac80211_hwsim run still holds' <<<"$out" >/dev/null && grep -F 'holder: somebody' <<<"$out" >/dev/null && [ -z "$(ls "$FS/net" | grep -- '-q-' || true)" ]; then echo "ok - a refusal names the holder, its age and the queue, and leaves no ticket"
else echo "FAIL - refusal: rc=$rc"; echo "$out" | sed 's/^/    /'; fails=$((fails + 1)); fi
unset HWSIM_DOCKER HWSIM_POLL_S FAKE_STATE; rm -rf "$FS"
rm -f "$FL"
rm -f "$LM" "$NM"
[ "$fails" = 0 ] || { echo "$fails hwsim policy test(s) failed"; exit 1; }
echo "PASS hwsim-policy-test"
