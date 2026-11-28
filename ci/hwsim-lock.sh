#!/bin/sh
# hwsim-lock.sh: sourced by every script that loads mac80211_hwsim (ci/netlab/wifi-hwsim.sh,
# ci/embedded-aarch64/ax1800/tests/xbss-hwsim.sh). The module is host-global and CI job containers each have their own
# /tmp, so a flock on a file does not exclude a run in another job container: one run's rmmod then pulled the radios
# out of a second run (hostapd kept a dead radio, the coordination re-check never saw its neighbour, the job ran into
# its time limit). The mutex is a docker network of a fixed name: its creation is atomic on the host's docker daemon
# and visible to every job container that has the docker socket.
# Settings (all overridable): HWSIM_DOCKER (docker command, default "docker"), HWSIM_LOCK_NAME, HWSIM_STALE_MIN (a lock
# older than this belongs to a run that died without cleanup: removed), HWSIM_WAIT_MIN (longest wait for the lock).
# The lock label also records the holder's job container (its hostname = the short container id); when that container
# no longer exists (cancelled/killed run whose EXIT trap never ran) the lock is removed at once instead of after
# HWSIM_STALE_MIN. The default wait (65 min) is longer than the stale limit (60 min) on purpose: a waiter must outlast
# the longest legitimate holder (the Wi-Fi job, 60 min limit) or a leaked lock, otherwise it fails a green tree red
# (xbss-hwsim 2026-11-19 gave up after 20 min).
hwsim_lock_take() {
  _d=${HWSIM_DOCKER:-docker}; _n=${HWSIM_LOCK_NAME:-patronus-hwsim-lock}
  _stale=$(( ${HWSIM_STALE_MIN:-60} * 60 )); _wait=$(( ${HWSIM_WAIT_MIN:-65} * 60 )); _t0=$(date +%s)
  while ! $_d network create --label "patronus.hwsim-lock=$(date +%s)" --label "patronus.hwsim-holder=$(hostname)" "$_n" >/dev/null 2>&1; do
    _h=$($_d network inspect -f '{{index .Labels "patronus.hwsim-holder"}}' "$_n" 2>/dev/null)
    case "$_h" in
      [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
        if [ "$_h" != "$(hostname)" ] && ! $_d container inspect "$_h" >/dev/null 2>&1; then
          echo "removing the mac80211_hwsim lock of the dead job container $_h"; $_d network rm "$_n" >/dev/null 2>&1; continue; fi;;
    esac
    _ts=$($_d network inspect -f '{{index .Labels "patronus.hwsim-lock"}}' "$_n" 2>/dev/null)
    if [ -n "$_ts" ] && [ "$_ts" -gt 0 ] 2>/dev/null && [ $(( $(date +%s) - _ts )) -gt "$_stale" ]; then
      echo "removing the stale mac80211_hwsim lock ($(( ($(date +%s) - _ts) / 60 )) min old)"; $_d network rm "$_n" >/dev/null 2>&1; continue; fi
    [ $(( $(date +%s) - _t0 )) -gt "$_wait" ] && { echo "another mac80211_hwsim run still holds the host lock $_n after $((_wait / 60)) min: refusing"; return 1; }
    echo "another mac80211_hwsim run holds the host lock: waiting"; sleep 15
  done
  HWSIM_LOCK_HELD=1; }
hwsim_lock_drop() {
  [ "${HWSIM_LOCK_HELD:-}" = 1 ] || return 0
  ${HWSIM_DOCKER:-docker} network rm "${HWSIM_LOCK_NAME:-patronus-hwsim-lock}" >/dev/null 2>&1; HWSIM_LOCK_HELD=; }

# --- owner labels and orphan reaping for every hwsim test container --------------------------------------------------
# A cancelled/killed job leaves its scenario container (sleep infinity, radios moved into its namespaces) behind: the
# module cannot be unloaded and the next runs wait out HWSIM_WAIT_MIN. Every container the hwsim scripts start (scenario
# containers AND the throw-away --rm helpers) therefore carries $HWSIM_LABELS (use unquoted: `docker run -d $HWSIM_LABELS
# --name ...`; no value contains a space) and the scenario containers run `sleep $HWSIM_LIFE_S` instead of `sleep
# infinity`. Labels: patronus.hwsim-test=1; hwsim-owner (hostname of the owning run); hwsim-owner-kind (container = a CI
# job container, its hostname is the 12-hex container id; host = a direct run on a machine, hostname is the physical host);
# hwsim-owner-host; hwsim-owner-pid, -pidstart (field 22 of /proc/PID/stat) and -pidns (host kind only); hwsim-start
# (epoch s) and hwsim-expires (start + HWSIM_LIFE_MIN, default 150 min: longer than the longest hwsim job, 90 min).
# hwsim_reap_orphans runs UNDER THE HOST LOCK (after hwsim_lock_take) and removes only containers that carry these labels
# AND whose owner is verified dead, or whose owner cannot be verified (unknown) and whose lifetime has expired. Never:
# an unlabelled or partly labelled container, one with a live owner (however old), one while docker itself fails.
# Owner state (hwsim_owner_state): live | dead | unknown | error
#  - container kind: `docker container inspect` of the id: Running=true live; Running=false or "No such container" dead;
#    any other docker failure = error (nothing is removed).
#  - host kind: dead only when we are on the same host (hostname) AND in the same pid namespace AND the pid is gone or
#    now belongs to another process (start time differs); same pid+start time = live; a reader in a job container (other
#    hostname/pid namespace) cannot see the pid: unknown, so the physical host's name is never taken for a dead owner.
# HWSIM_PROC_DIR (default /proc) is for the unit test (ci/hwsim-policy-test.sh).
HWSIM_LIFE_MIN=${HWSIM_LIFE_MIN:-150}
HWSIM_LIFE_S=$(( HWSIM_LIFE_MIN * 60 ))
hwsim_pidstart() { # PID -> start time ticks, empty if the process is gone
  sed 's/^.*) //' "${HWSIM_PROC_DIR:-/proc}/$1/stat" 2>/dev/null | cut -d' ' -f20; }
hwsim_labels_init() {
  _hn=$(hostname); _now=$(date +%s)
  case "$_hn" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) _kind=container; _x=;;
    *) _kind=host
       _x="--label patronus.hwsim-owner-pid=$$ --label patronus.hwsim-owner-pidstart=$(hwsim_pidstart $$) --label patronus.hwsim-owner-pidns=$(readlink "${HWSIM_PROC_DIR:-/proc}/self/ns/pid" 2>/dev/null)";;
  esac
  HWSIM_LABELS="--label patronus.hwsim-test=1 --label patronus.hwsim-owner=$_hn --label patronus.hwsim-owner-kind=$_kind --label patronus.hwsim-owner-host=$_hn --label patronus.hwsim-start=$_now --label patronus.hwsim-expires=$(( _now + HWSIM_LIFE_S )) $_x"
}
hwsim_labels_init
# hwsim_owner_state KIND OWNER HOST PID PIDSTART PIDNS -> prints live|dead|unknown|error
hwsim_owner_state() {
  _d=${HWSIM_DOCKER:-docker}
  case "$1" in
    container)
      [ "$2" = "$(hostname)" ] && { echo live; return 0; }
      _r=$($_d container inspect -f '{{.State.Running}}' "$2" 2>&1) && {
        [ "$_r" = true ] && echo live || echo dead; return 0; }
      case "$_r" in *[Nn]o\ such*) echo dead;; *) echo error;; esac;;
    host)
      [ "$3" = "$(hostname)" ] && [ -n "$4" ] && [ -n "$5" ] && [ -n "$6" ] \
        && [ "$6" = "$(readlink "${HWSIM_PROC_DIR:-/proc}/self/ns/pid" 2>/dev/null)" ] || { echo unknown; return 0; }
      _ps=$(hwsim_pidstart "$4")
      if [ -n "$_ps" ] && [ "$_ps" = "$5" ]; then echo live; else echo dead; fi;;
    *) echo unknown;;
  esac; }
# hwsim_reap_orphans: call with the host lock held. Sets HWSIM_REAPED (number removed). Never fails the caller.
hwsim_reap_orphans() {
  HWSIM_REAPED=0; _d=${HWSIM_DOCKER:-docker}; _kept=0; _err=0
  _ids=$($_d ps -a -q --filter label=patronus.hwsim-test=1 2>/dev/null) || { echo "hwsim reap: docker ps failed, nothing removed"; return 0; }
  for _c in $_ids; do
    _i=$($_d container inspect -f '{{index .Config.Labels "patronus.hwsim-owner-kind"}}|{{index .Config.Labels "patronus.hwsim-owner"}}|{{index .Config.Labels "patronus.hwsim-owner-host"}}|{{index .Config.Labels "patronus.hwsim-owner-pid"}}|{{index .Config.Labels "patronus.hwsim-owner-pidstart"}}|{{index .Config.Labels "patronus.hwsim-owner-pidns"}}|{{index .Config.Labels "patronus.hwsim-start"}}|{{index .Config.Labels "patronus.hwsim-expires"}}' "$_c" 2>/dev/null) \
      || { echo "hwsim reap: cannot inspect $_c, left alone"; _err=$((_err + 1)); continue; }
    _o=$IFS; IFS='|'; set -- $_i; IFS=$_o
    _k=${1:-}; _own=${2:-}; _host=${3:-}; _pid=${4:-}; _pst=${5:-}; _pns=${6:-}; _st=${7:-}; _ex=${8:-}
    case "$_k" in container|host) :;; *) echo "hwsim reap: $_c has incomplete labels, left alone"; continue;; esac
    case "$_st$_ex" in ""|*[!0-9]*) echo "hwsim reap: $_c has incomplete labels, left alone"; continue;; esac
    [ -n "$_st" ] && [ -n "$_ex" ] && [ -n "$_own" ] || { echo "hwsim reap: $_c has incomplete labels, left alone"; continue; }
    _s=$(hwsim_owner_state "$_k" "$_own" "$_host" "$_pid" "$_pst" "$_pns")
    _life=; [ "$(date +%s)" -gt "$_ex" ] && _life=expired
    case "$_s:$_life" in
      dead:*|unknown:expired)
        echo "hwsim reap: removing $_c (owner $_k $_own is $_s${_life:+, lifetime expired}, started $(( ($(date +%s) - _st) / 60 )) min ago)"
        if $_d rm -fv "$_c" >/dev/null 2>&1; then HWSIM_REAPED=$((HWSIM_REAPED + 1)); else echo "hwsim reap: could not remove $_c"; _err=$((_err + 1)); fi;;
      error:*) echo "hwsim reap: docker could not verify the owner of $_c, left alone"; _err=$((_err + 1));;
      *) _kept=$((_kept + 1));;
    esac
  done
  echo "hwsim reap: removed=$HWSIM_REAPED kept=$_kept errors=$_err"
  return 0; }

# hwsim_reclaim_leaked IMAGE CMD...: call with the host lock HELD, before refusing or waiting because mac80211_hwsim is
# loaded. Every user of the module loads it only while holding the lock and moves its radios into a scenario container
# right away, so a module that is loaded while we hold the lock AND has every radio back in the host network namespace
# (no container owns one) was left by a run that was killed before its EXIT trap ran. The dead-holder check above frees
# that run's lock, but the module stayed, and every later run waited its 65 min and failed (xbss + band steering jobs on
# rw-man-02/03, 2026-11-27). Such a module is unloaded with CMD (the caller's unload); one whose radios sit in some
# container's namespace is in use and is left alone. Reads sysfs from a --net=host IMAGE container: hwsimN/ieee80211
# lists only the phys of the reading network namespace, the hwsimN devices themselves are host-wide.
# HWSIM_RECHECK_S (default 10): the idle state must hold for two readings this far apart. HWSIM_PROC_MODULES: for the
# unit test (ci/hwsim-policy-test.sh, fake docker + modules file).
hwsim_radio_state() { # IMAGE -> "radios radios_in_host_netns"
  ${HWSIM_DOCKER:-docker} run --rm $HWSIM_LABELS --net=host "$1" sh -c 'n=0; h=0
    for r in /sys/devices/virtual/mac80211_hwsim/hwsim*; do [ -d "$r" ] || continue; n=$((n + 1))
      [ -n "$(ls "$r/ieee80211" 2>/dev/null)" ] && h=$((h + 1)); done; echo "$n $h"' 2>/dev/null; }
hwsim_reclaim_leaked() {
  _img=$1; shift
  grep '^mac80211_hwsim ' "${HWSIM_PROC_MODULES:-/proc/modules}" >/dev/null 2>&1 || return 0
  _st1=$(hwsim_radio_state "$_img") || return 0
  case "$_st1" in ""|"0 0"|*[!0-9\ ]*) return 0;; esac
  if [ "${_st1% *}" != "${_st1#* }" ]; then
    echo "mac80211_hwsim is loaded and $(( ${_st1% *} - ${_st1#* } )) of its ${_st1% *} radios are in a container: in use"; return 0; fi
  sleep "${HWSIM_RECHECK_S:-10}"
  _st2=$(hwsim_radio_state "$_img") || return 0
  [ "$_st2" = "$_st1" ] || return 0
  echo "mac80211_hwsim is loaded with all ${_st1% *} radios idle in the host namespace while we hold the lock: a dead run left it, unloading"
  "$@" || { sleep 3; "$@"; } || echo "could not unload the leaked mac80211_hwsim"
  return 0; }

# --- skip policy and scenario accounting (bash; sourced by ci/netlab/wifi-hwsim.sh and xbss-hwsim.sh) -------------------
# A Wi-Fi job that cannot load mac80211_hwsim proves nothing, so in CI it FAILS: it is routed to the hwsim-x86_64 runner
# lane (rw-man-02/03, declared in redweek-devops runners-expected.json) whose kernel package ships the module, and a
# host without it is an error, never a green SKIP (the job used to "pass" on rw-man-01, whose 6.8 kernel has none, and the
# Wi-Fi code went unproven for weeks). HWSIM_ALLOW_SKIP=1 turns that back into a SKIP for a developer box without the module.
HWSIM_RUN=0; HWSIM_EXEC=0; HWSIM_SKIPPED=0; HWSIM_FAILED=0; HWSIM_CHECKS=0; HWSIM_FAILED_LIST=
hwsim_skip_or_fail() { # REASON
  if [ "${HWSIM_ALLOW_SKIP:-0}" = 1 ]; then echo "SKIP wifi-hwsim: $1 (HWSIM_ALLOW_SKIP=1)"; exit 0; fi
  echo "FAIL wifi-hwsim: $1 on $(hostname) (kernel $(uname -r)). This job needs a runner of the hwsim-x86_64 lane; set HWSIM_ALLOW_SKIP=1 only for a local run." >&2
  exit 1; }
# hwsim_run NAME CMD...: run one scenario, stream its output, and count it as EXECUTED only when it exited 0, printed no
# line starting with SKIP and produced at least one check line (ok - ... / PASS...).
hwsim_run() {
  local name=$1 f rc checks; shift
  f=$(mktemp); HWSIM_RUN=$((HWSIM_RUN + 1))
  echo "=== HWSIM scenario $HWSIM_RUN: $name"
  if "$@" 2>&1 | tee "$f"; then rc=0; else rc=${PIPESTATUS[0]}; fi   # survives set -e/pipefail in the caller
  checks=$(grep -c -E '^(ok - |PASS)' "$f" || true)
  if [ "$rc" != 0 ]; then HWSIM_FAILED=$((HWSIM_FAILED + 1)); HWSIM_FAILED_LIST="$HWSIM_FAILED_LIST $name"; echo "--- HWSIM $name: FAILED (rc=$rc)"
  elif grep -q -E '^SKIP' "$f"; then HWSIM_SKIPPED=$((HWSIM_SKIPPED + 1)); HWSIM_FAILED_LIST="$HWSIM_FAILED_LIST $name(skipped)"; echo "--- HWSIM $name: SKIPPED"
  elif [ "$checks" -lt 1 ]; then HWSIM_FAILED=$((HWSIM_FAILED + 1)); HWSIM_FAILED_LIST="$HWSIM_FAILED_LIST $name(no checks)"; echo "--- HWSIM $name: ran but printed no check line"
  else HWSIM_EXEC=$((HWSIM_EXEC + 1)); HWSIM_CHECKS=$((HWSIM_CHECKS + checks)); echo "--- HWSIM $name: EXECUTED ($checks checks)"; fi
  rm -f "$f"; }
# hwsim_summary: one line the job log can be audited by; returns non-zero unless every scenario executed.
hwsim_summary() {
  echo "HWSIM SUMMARY: host=$(hostname) kernel=$(uname -r) scenarios=$HWSIM_RUN executed=$HWSIM_EXEC skipped=$HWSIM_SKIPPED failed=$HWSIM_FAILED checks=$HWSIM_CHECKS${HWSIM_FAILED_LIST:+ problems:$HWSIM_FAILED_LIST}"
  [ "$HWSIM_RUN" -ge 1 ] && [ "$HWSIM_EXEC" = "$HWSIM_RUN" ] && return 0
  [ "${HWSIM_ALLOW_SKIP:-0}" = 1 ] && [ "$HWSIM_FAILED" = 0 ] && [ "$HWSIM_EXEC" -ge 1 ] && return 0
  return 1; }
