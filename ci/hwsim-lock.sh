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
# Waiters take the lock in the order they arrived: every waiter first creates a ticket network `<lock>-q-<ns time>-<pid>` and only the lowest
# ticket may try to create the lock. A plain spin lock let later arrivals overtake: run 11246 (2026-12-27) started its xbss job at 04:08 PT, three
# later jobs of the same push got the lock one after the other (band steering, active steering, per-device credentials: 6 + 22 + 13 min) and it gave
# up after 65 min with only "another run still holds the lock". Tickets of waiters that are gone (their job container no longer exists, or older than
# the longest wait plus 10 min) are removed by whoever looks. On a refusal the reason names the holder, its age, the queue and the hwsim containers.
# HWSIM_WAIT_S / HWSIM_POLL_S override the 65 min / 15 s (unit test).
hwsim_queue() { # prints the ticket names in arrival order
  ${HWSIM_DOCKER:-docker} network ls --format '{{.Name}}' 2>/dev/null | grep -E "^${HWSIM_LOCK_NAME:-patronus-hwsim-lock}-q-[0-9]+-[0-9]+$" | sort; }
hwsim_queue_prune() { # LONGEST_WAIT_S
  _d=${HWSIM_DOCKER:-docker}; for _t in $(hwsim_queue); do
    [ "$_t" = "${_q:-}" ] && continue
    _i=$($_d network inspect -f '{{index .Labels "patronus.hwsim-holder"}} {{index .Labels "patronus.hwsim-lock"}}' "$_t" 2>/dev/null) || continue
    _h=${_i%% *}; _ts=${_i#* }
    case "$_h" in [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
      if [ "$_h" != "$(hostname)" ] && ! $_d container inspect "$_h" >/dev/null 2>&1; then echo "removing the queue ticket $_t of the dead job container $_h"; $_d network rm "$_t" >/dev/null 2>&1; continue; fi;; esac
    if [ -n "$_ts" ] && [ "$_ts" -gt 0 ] 2>/dev/null && [ $(( $(date +%s) - _ts )) -gt $(( $1 + 600 )) ]; then
      echo "removing the stale queue ticket $_t"; $_d network rm "$_t" >/dev/null 2>&1; fi; done; }
hwsim_lock_why() { # what is in the way, for the refusal
  _d=${HWSIM_DOCKER:-docker}; _n=${HWSIM_LOCK_NAME:-patronus-hwsim-lock}
  _i=$($_d network inspect -f '{{index .Labels "patronus.hwsim-holder"}} {{index .Labels "patronus.hwsim-lock"}}' "$_n" 2>/dev/null) || _i="? 0"
  _h=${_i%% *}; _ts=${_i#* }; _age="?"; [ "$_ts" -gt 0 ] 2>/dev/null && _age=$(( ($(date +%s) - _ts) / 60 ))
  echo "holder: ${_h:-?} (a job container id, or a host name for a run started by hand), holding for $_age min; waiting in the queue: $(hwsim_queue | wc -l); hwsim containers on this host: $($_d ps --format '{{.Names}}' 2>/dev/null | grep -E '(^|-)hwsim-[0-9]+$' | tr '\n' ' ')"; }
hwsim_lock_take() {
  _d=${HWSIM_DOCKER:-docker}; _n=${HWSIM_LOCK_NAME:-patronus-hwsim-lock}
  _stale=$(( ${HWSIM_STALE_MIN:-60} * 60 )); _wait=${HWSIM_WAIT_S:-$(( ${HWSIM_WAIT_MIN:-65} * 60 ))}; _poll=${HWSIM_POLL_S:-15}; _t0=$(date +%s)
  _q="${_n}-q-$(date +%s%N)-$$"
  $_d network create --label "patronus.hwsim-lock=$(date +%s)" --label "patronus.hwsim-holder=$(hostname)" "$_q" >/dev/null 2>&1 || _q=
  while :; do
    hwsim_queue_prune "$_wait"
    _head=$(hwsim_queue | head -1) || _head=
    if [ -z "$_q" ] || [ -z "$_head" ] || [ "$_head" = "$_q" ]; then
      if $_d network create --label "patronus.hwsim-lock=$(date +%s)" --label "patronus.hwsim-holder=$(hostname)" "$_n" >/dev/null 2>&1; then
        [ -n "$_q" ] && $_d network rm "$_q" >/dev/null 2>&1; HWSIM_LOCK_HELD=1; return 0; fi
      # one inspect gives the lock's id, holder and age together; removal is by ID, so a lock that a racing waiter re-created
      # under the same name (a different network id) is never removed by a waiter that judged the OLD one dead (run 10550:
      # two jobs both removed a dead lock and both "held" it, one loaded the module under the other, which then waited 65 min)
      _i=$($_d network inspect -f '{{.Id}} {{index .Labels "patronus.hwsim-holder"}} {{index .Labels "patronus.hwsim-lock"}}' "$_n" 2>/dev/null) || { continue; }
      _id=${_i%% *}; _r=${_i#* }; _h=${_r%% *}; _ts=${_r#* }
      case "$_h" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
          if [ "$_h" != "$(hostname)" ] && ! $_d container inspect "$_h" >/dev/null 2>&1; then
            echo "removing the mac80211_hwsim lock of the dead job container $_h"; $_d network rm "$_id" >/dev/null 2>&1; continue; fi;;
      esac
      if [ -n "$_ts" ] && [ "$_ts" -gt 0 ] 2>/dev/null && [ $(( $(date +%s) - _ts )) -gt "$_stale" ]; then
        echo "removing the stale mac80211_hwsim lock ($(( ($(date +%s) - _ts) / 60 )) min old)"; $_d network rm "$_id" >/dev/null 2>&1; continue; fi
    fi
    if [ $(( $(date +%s) - _t0 )) -gt "$_wait" ]; then
      [ -n "$_q" ] && $_d network rm "$_q" >/dev/null 2>&1
      echo "::error::another mac80211_hwsim run still holds the host lock $_n after $((_wait / 60)) min: refusing. $(hwsim_lock_why)"; return 1; fi
    echo "waiting for the mac80211_hwsim host lock (queue place $(hwsim_queue | grep -n -x -F "${_q:-none}" | cut -d: -f1 | head -1 | sed 's/^$/-/') of $(hwsim_queue | wc -l)); $(hwsim_lock_why)"; sleep "$_poll"
  done; }
hwsim_lock_drop() {
  [ "${HWSIM_LOCK_HELD:-}" = 1 ] || return 0
  ${HWSIM_DOCKER:-docker} network rm "${HWSIM_LOCK_NAME:-patronus-hwsim-lock}" >/dev/null 2>&1; HWSIM_LOCK_HELD=; }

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
  ${HWSIM_DOCKER:-docker} run --rm --net=host "$1" sh -c 'n=0; h=0
    for r in /sys/devices/virtual/mac80211_hwsim/hwsim*; do [ -d "$r" ] || continue; n=$((n + 1))
      [ -n "$(ls "$r/ieee80211" 2>/dev/null)" ] && h=$((h + 1)); done; echo "$n $h"' 2>/dev/null; }
# hwsim_reap_orphans: with the host lock HELD, remove scenario containers of runs that died without their EXIT trap.
# hwsim_reclaim_leaked above leaves a module alone when a container owns radios ("in use"), but the owner can be an
# orphan: bandsteer-hwsim-153 (job killed 12:52) kept its radios, hostapd and wpa_supplicant for 10 h on one CI host, so
# the module stayed "in use" and every xbss/band-steering job on that host waited its 65 min and failed (2026-11-29).
# Holding the lock means no live run owns the module, so a scenario container (name <something>hwsim-<pid>) older than
# HWSIM_STALE_MIN (default 60, the longest legitimate job) is an orphan. Prints what it removed; returns 0 always.
hwsim_reap_orphans() {
  _d=${HWSIM_DOCKER:-docker}; _lim=$(( ${HWSIM_STALE_MIN:-60} * 60 )); _reaped=0
  for _o in $($_d ps -a --format '{{.Names}}' 2>/dev/null | grep -E '(^|-)hwsim-[0-9]+$'); do
    _c=$($_d inspect -f '{{.Created}}' "$_o" 2>/dev/null) || continue
    _age=$(( $(date +%s) - $(date -d "$_c" +%s 2>/dev/null || date +%s) ))
    if [ "$_age" -gt "$_lim" ]; then
      echo "removing orphaned hwsim scenario container $_o (${_age}s old, its run is gone)"
      $_d rm -fv "$_o" >/dev/null 2>&1 && _reaped=1
    fi
  done
  [ "$_reaped" = 1 ] && sleep "${HWSIM_RECHECK_S:-10}"
  return 0; }
hwsim_reclaim_leaked() {
  _img=$1; shift
  hwsim_reap_orphans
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
