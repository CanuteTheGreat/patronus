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
rm -f "$LM" "$NM"

# --- owner labels + orphan reaping (hwsim_reap_orphans): a fake docker over a table of containers ----------------------
# FAKE_C rows: ID|KIND|OWNER|HOST|PID|PIDSTART|PIDNS|START|EXPIRES (KIND "-" = no patronus.hwsim-test label: not listed).
# FAKE_ALIVE: running ids; FAKE_STOPPED: existing but not running; FAKE_FAIL: ps | daemon (owner check) | rm.
TD=$(mktemp -d); HN=$(hostname); NOW=$(date +%s); OLD=$((NOW - 36000)); EXP_OLD=$((NOW - 25200)); EXP_NEW=$((NOW + 3600))
cat > "$TD/docker" <<'FAKEDOCKER'
#!/bin/sh
case "$1 $2" in
  "ps -a") [ "${FAKE_FAIL:-}" = ps ] && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
    grep -v '^[^|]*|-|' "$FAKE_C" | cut -d'|' -f1;;
  "container inspect")
    for last; do :; done
    if [ "$3" = -f ] && [ "$4" = '{{.State.Running}}' ]; then
      case " $FAKE_ALIVE " in *" $last "*) echo true; exit 0;; esac
      case " ${FAKE_STOPPED:-} " in *" $last "*) echo false; exit 0;; esac
      [ "${FAKE_FAIL:-}" = daemon ] && { echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock" >&2; exit 1; }
      echo "Error: No such container: $last" >&2; exit 1
    fi
    [ "${FAKE_FAIL_LABELS:-}" = 1 ] && exit 1
    grep "^$last|" "$FAKE_C" | cut -d'|' -f2-;;
  "rm -fv") [ "${FAKE_FAIL:-}" = rm ] && exit 1; echo "$3" >> "$FAKE_LOG";;
  *) exit 0;;
esac
FAKEDOCKER
chmod +x "$TD/docker"
mkdir -p "$TD/proc/self/ns" "$TD/proc/4242" "$TD/proc/4243"; ln -s 'pid:[111]' "$TD/proc/self/ns/pid"
echo '4242 (sl eep) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 9 9' > "$TD/proc/4242/stat"
echo '4243 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 888 9 9' > "$TD/proc/4243/stat"
reap_t() { # NAME "REMOVED ids ('none')" ROWS [VAR=value ...]
  local name=$1 want=$2 rows=$3; shift 3; local out rc=0 got
  printf '%s\n' "$rows" > "$TD/c"; : > "$TD/log"
  out=$(env FAKE_C="$TD/c" FAKE_LOG="$TD/log" FAKE_ALIVE="${FAKE_ALIVE:-}" FAKE_STOPPED="${FAKE_STOPPED:-}" HWSIM_DOCKER="$TD/docker" HWSIM_PROC_DIR="$TD/proc" "$@" \
    bash -c "set -euo pipefail; . ci/hwsim-lock.sh; hwsim_reap_orphans" 2>&1) || rc=$?
  got=$(tr '\n' ' ' < "$TD/log" | sed 's/ $//'); [ -n "$got" ] || got=none
  if [ "$rc" = 0 ] && [ "$got" = "$want" ]; then echo "ok - $name"
  else echo "FAIL - $name: rc=$rc removed=[$got] want [$want]"; echo "$out" | sed 's/^/    /'; fails=$((fails + 1)); fi; }
DEADC=aaaaaaaaaaaa; LIVEC=bbbbbbbbbbbb
FAKE_ALIVE=$LIVEC reap_t "reap: owner job container gone -> removed" "c1" "c1|container|$DEADC|$DEADC||||$OLD|$EXP_OLD"
FAKE_ALIVE=$LIVEC reap_t "reap: owner job container gone, lifetime not expired -> still removed (dead owner)" "c1" "c1|container|$DEADC|$DEADC||||$NOW|$EXP_NEW"
FAKE_ALIVE=$LIVEC reap_t "reap: live owner is never removed, even past the age cap" "none" "c1|container|$LIVEC|$LIVEC||||$OLD|$EXP_OLD"
FAKE_ALIVE=$LIVEC FAKE_STOPPED=$DEADC reap_t "reap: owner container exited -> removed" "c1" "c1|container|$DEADC|$DEADC||||$OLD|$EXP_OLD"
FAKE_ALIVE=$LIVEC reap_t "reap: unlabelled container is never removed" "none" "c1|-|||||||$OLD|$EXP_OLD"
FAKE_ALIVE=$LIVEC reap_t "reap: partly labelled (no owner) is left alone" "none" "c1|container||||||$OLD|$EXP_OLD"
FAKE_ALIVE=$LIVEC reap_t "reap: partly labelled (no times) is left alone" "none" "c1|container|$DEADC|$DEADC||||||"
FAKE_ALIVE=$LIVEC reap_t "reap: mixed table removes only the dead-owner one" "c2" "c1|container|$LIVEC|$LIVEC||||$OLD|$EXP_OLD
c2|container|$DEADC|$DEADC||||$OLD|$EXP_OLD
c3|-|||||||$OLD|$EXP_OLD"
# direct runs: the owner is the physical host's name, not a container id
reap_t "reap: direct run, same host + pid namespace, process alive -> kept" "none" "c1|host|$HN|$HN|4242|777|pid:[111]|$OLD|$EXP_OLD"
reap_t "reap: direct run, process gone -> removed" "c1" "c1|host|$HN|$HN|4299|777|pid:[111]|$OLD|$EXP_NEW"
reap_t "reap: direct run, pid reused by another process -> removed" "c1" "c1|host|$HN|$HN|4243|777|pid:[111]|$OLD|$EXP_NEW"
reap_t "reap: direct run seen from another host name (job container), not expired -> kept" "none" "c1|host|otherhost|otherhost|4299|777|pid:[111]|$NOW|$EXP_NEW"
reap_t "reap: direct run, other host, expired lifetime -> removed" "c1" "c1|host|otherhost|otherhost|4299|777|pid:[111]|$OLD|$EXP_OLD"
reap_t "reap: same host name but other pid namespace, not expired -> kept (never falsely dead)" "none" "c1|host|$HN|$HN|4299|777|pid:[999]|$NOW|$EXP_NEW"
reap_t "reap: direct run without pid labels, not expired -> kept" "none" "c1|host|$HN|$HN||||$NOW|$EXP_NEW"
# docker failures
reap_t "reap: docker ps fails -> nothing removed, caller not failed" "none" "c1|container|$DEADC|$DEADC||||$OLD|$EXP_OLD" FAKE_FAIL=ps
reap_t "reap: owner check fails (daemon error) -> left alone even when expired" "none" "c1|container|$DEADC|$DEADC||||$OLD|$EXP_OLD" FAKE_FAIL=daemon
reap_t "reap: docker rm fails -> not counted, caller not failed" "none" "c1|container|$DEADC|$DEADC||||$OLD|$EXP_OLD" FAKE_FAIL=rm
reap_t "reap: cannot read labels -> left alone" "none" "c1|container|$DEADC|$DEADC||||$OLD|$EXP_OLD" FAKE_FAIL_LABELS=1
# labels written by this run
lab=$(HWSIM_PROC_DIR="$TD/proc" bash -c '. ci/hwsim-lock.sh; echo "$HWSIM_LABELS"')
labok=1; for k in patronus.hwsim-test=1 "patronus.hwsim-owner=$HN" patronus.hwsim-owner-kind= patronus.hwsim-start= patronus.hwsim-expires=; do case "$lab" in *"$k"*) :;; *) labok=0; echo "    missing label $k in: $lab";; esac; done
st=$(echo "$lab" | sed 's/.*hwsim-start=\([0-9]*\).*/\1/'); ex=$(echo "$lab" | sed 's/.*hwsim-expires=\([0-9]*\).*/\1/')
if [ "$labok" = 1 ] && [ $((ex - st)) -gt $((90 * 60)) ]; then echo "ok - labels: owner, kind, start, expires > the longest CI timeout (90 min)"; else echo "FAIL - labels: $lab"; fails=$((fails + 1)); fi
# every hwsim script labels each container it starts, bounds the scenario container's life and reaps under the lock
for f in ci/netlab/wifi-hwsim.sh ci/embedded-aarch64/ax1800/tests/xbss-hwsim.sh ci/embedded-aarch64/ax1800/tests/steer-hwsim.sh ci/embedded-aarch64/ax1800/tests/bandsteer-hwsim.sh; do
  bad=$(grep -E '(docker|\$DOCKER) (run|create) ' "$f" | grep -v 'HWSIM_LABELS' || true)
  take=$(grep -n '^hwsim_lock_take' "$f" | head -1 | cut -d: -f1); reap=$(grep -n '^hwsim_reap_orphans' "$f" | head -1 | cut -d: -f1)
  if [ -n "$bad" ] || grep -q 'sleep infinity >' "$f" || [ -z "$reap" ] || [ -z "$take" ] || [ "$take" -gt "$reap" ]; then
    echo "FAIL - $f: unlabelled docker run, sleep infinity, or no reap after the lock"; echo "$bad" | sed 's/^/    /'; fails=$((fails + 1)); else echo "ok - $f labels its containers and reaps under the lock"; fi
done
if [ -n "$(grep -A1 '^hwsim_radio_state' ci/hwsim-lock.sh | grep HWSIM_LABELS)" ]; then echo "ok - the radio-state helper container is labelled"; else echo "FAIL - radio-state helper unlabelled"; fails=$((fails + 1)); fi
rm -rf "$TD"
[ "$fails" = 0 ] || { echo "$fails hwsim policy test(s) failed"; exit 1; }
echo "PASS hwsim-policy-test"
