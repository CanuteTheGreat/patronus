#!/bin/sh
# Host test for embedded-common/health: failing service -> restart -> reboot with snapshot, backoff, loop breaker, grace.
# Uses PATH shims for nc/rc-service/etc.; no root, no router.
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/health-test.XXXX"); trap 'rm -rf "$W"' EXIT
pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
mkdir -p "$W/bin" "$W/state" "$W/run"
# shims: nc prints the SSH banner when $W/ssh-up exists; rc-service records restarts and may "fix" ssh; reboot records
cat > "$W/bin/nc" <<'S'
#!/bin/sh
[ -f "$W/ssh-up" ] && { echo SSH-2.0-test; exit 0; }
exit 1
S
cat > "$W/bin/rc-service" <<'S'
#!/bin/sh
echo "$*" >> "$W/restarts"
[ -f "$W/fix-on-restart" ] && : > "$W/ssh-up"
exit 0
S
cat > "$W/bin/reboot" <<'S'
#!/bin/sh
echo reboot >> "$W/reboots-called"
S
cat > "$W/bin/logger" <<'S'
#!/bin/sh
exit 0
S
cat > "$W/bin/timeout" <<'S'
#!/bin/sh
shift; exec "$@"
S
for s in iw hostapd_cli; do :; done
mkdir -p "$W/init.d"; chmod +x "$W"/bin/*
export W PATH="$W/bin:$PATH"
export HEALTH_STATE="$W/state" HEALTH_RUN="$W/run" HEALTH_TCP="22:sshd" HEALTH_WIFI=0 HEALTH_NO_GRACE=1 \
  HEALTH_FORCE_PERSIST=1 HEALTH_SLEEP=true HEALTH_REBOOT="$W/bin/reboot" HEALTH_CONF=/nonexistent HEALTH_WDT=/nonexistent HEALTH_SYSRQ="$W/sysrq" HEALTH_HARD_REBOOT_AFTER=0
H="sh $D/health"
# the restart shim needs an executable /etc/init.d/sshd: run the supervisor with that path rewritten for the test
sed "s#/etc/init.d/#$W/init.d/#" "$D/health" > "$W/health"; H="sh $W/health"; : > "$W/init.d/sshd"; chmod +x "$W/init.d/sshd"

# wait up to $2 s for $1 to appear in the supervisor's event log
waitev() { i=0; while [ "$i" -lt "$2" ]; do grep -q "$1" "$W/state/events.log" 2>/dev/null && return 0; sleep 1; i=$((i+1)); done; return 1; }
rounds() { n=$1; while [ "$n" -gt 0 ]; do $H once 2>/dev/null; n=$((n-1)); done; }

# 1 healthy
: > "$W/ssh-up"; rounds 5
[ ! -f "$W/restarts" ] && [ ! -f "$W/reboots-called" ] && ok "healthy box: no action" || no "healthy box acted"

# 2 failing sshd that a restart fixes: restart after HEALTH_FAILS rounds, no reboot, snapshot saved
rm -f "$W/ssh-up"; : > "$W/fix-on-restart"; rounds 3
[ "$(wc -l < "$W/restarts" 2>/dev/null || echo 0)" = 1 ] && ok "restart after 3 failed rounds" || no "restart count"
[ -s "$W/state/snapshot.0" ] && grep -q 'Patronus health snapshot' "$W/state/snapshot.0" && ok "pre-restart snapshot saved" || no "snapshot missing"
rounds 2; [ ! -f "$W/reboots-called" ] && ok "fixed by restart: no reboot" || no "rebooted although restart fixed it"
grep -q 'check tcp22 recovered' "$W/state/events.log" && ok "recovery recorded in events" || no "recovery event missing"
grep -q 'check tcp22 failing try=2 banner=none' "$W/state/events.log" && ok "failure event says why (tries, banner, load)" || no "failure reason missing"

# 3 unfixable: restarts exhausted -> reboot with snapshot
rm -f "$W/ssh-up" "$W/fix-on-restart" "$W/restarts" "$W/run/"*; rounds 12
[ -f "$W/reboots-called" ] && ok "unfixable failure ends in a reboot" || no "no reboot"
for _i in $(seq 1 30); do [ "$(cat "$W/sysrq" 2>/dev/null)" = b ] && break; sleep 1; done  # the background hard-reboot runs a real (bounded) sync first: slow on a loaded runner
[ "$(cat "$W/sysrq" 2>/dev/null)" = b ] && ok "a reboot that does not finish is ended by sysrq b" || no "no sysrq hard reboot"
grep -q 'reboot: tcp22' "$W/state/snapshot.0" && ok "snapshot taken before the reboot" || no "pre-reboot snapshot missing"
[ "$(wc -l < "$W/state/reboots")" = 1 ] && ok "reboot recorded" || no "reboot history"

# 4 immediately failing again (new boot): backoff suppresses the reboot, and says so
rm -f "$W/reboots-called" "$W/run/"*; now=$(date +%s)
[ "$now" -gt 1700000000 ] || echo "(clock not sane: backoff case degrades to count-only)"
rounds 12
[ ! -f "$W/reboots-called" ] && grep -q 'reboot wanted .* but not done: backoff' "$W/state/events.log" && ok "backoff suppresses a quick second reboot" || { no "backoff"; tail -3 "$W/state/events.log"; }

# 5 loop breaker: history full
now=$(date +%s); printf '%s\n%s\n%s\n' $((now-20000)) $((now-15000)) $((now-600)) > "$W/state/reboots"
rm -f "$W/reboots-called" "$W/run/"*; rounds 12
[ ! -f "$W/reboots-called" ] && grep -q 'loop breaker' "$W/state/events.log" && ok "loop breaker stops reboot loops" || no "loop breaker"
# ... but a box that never recovers still retries once per HEALTH_LOOP_GAP (never stays broken for good)
printf '%s\n%s\n%s\n' $((now-20000)) $((now-15000)) $((now-5000)) > "$W/state/reboots"
rm -f "$W/reboots-called" "$W/run/"*; rounds 12
[ -f "$W/reboots-called" ] && grep -q 'PATRONUS-RESET self-reboot' "$W/state/events.log" && ok "loop breaker lets one reboot through per hour (recovery is never given up)" || no "loop breaker hourly retry"

# 6 grace after boot: no failure counted while services start
rm -f "$W/run/"*; ( unset HEALTH_NO_GRACE; HEALTH_MIN_UPTIME=999999999 $H once 2>/dev/null )
[ ! -f "$W/run/tcp22.fails" ] && ok "boot grace period: failures not counted" || no "grace"

# 7 events and snapshots stay bounded
i=0; while [ $i -lt 600 ]; do echo "2026-01-01 up=1 filler line to grow the event log past its cap $i" >> "$W/state/events.log"; i=$((i+1)); done
rm -f "$W/run/"*; $H once 2>/dev/null; FORCE_SNAP=1 $H snapshot x 2>/dev/null; FORCE_SNAP=1 $H snapshot y 2>/dev/null; FORCE_SNAP=1 $H snapshot z 2>/dev/null; FORCE_SNAP=1 $H snapshot w 2>/dev/null
[ "$(ls "$W/state"/snapshot.[0-9] | wc -l)" -le 3 ] && ok "at most 3 snapshots kept" || no "snapshot rotation"
[ "$(wc -c < "$W/state/events.log")" -le 40000 ] && ok "event log capped" || no "event log cap: $(wc -c < "$W/state/events.log")"

# 8 Wi-Fi checks: no hostapd pidfile = Wi-Fi off/absent: nothing checked, no reboot (the QEMU gate has no radio and `iw` fails)
mkdir -p "$W/hr" "$W/hd"; printf '#!/bin/sh\nexit 1\n' > "$W/bin/iw"; chmod +x "$W/bin/iw"
: > "$W/ssh-up"; rm -f "$W/run/"* "$W/reboots-called" "$W/state/reboots"
( export HEALTH_WIFI=auto HD="$W/hd" HR="$W/hr"; rounds 8 )
[ ! -f "$W/reboots-called" ] && [ ! -f "$W/run/nl80211.fails" ] && ok "no hostapd pidfile: radio checks idle, a failing iw is not a hang" || no "radio checks fired without hostapd"
# a hostapd that died (pidfile left behind) is a failure: restart-band is tried (stub), then reboot
echo 999999 > "$W/hr/hostapd-ap24.pid"; touch "$W/hd/ap24.conf"
( export HEALTH_WIFI=auto HD="$W/hd" HR="$W/hr" HEALTH_WIFI_FAILS=2 HEALTH_RESTARTS=1; rounds 8 )
grep -q 'check band24 failing' "$W/state/events.log" && ok "dead hostapd (stale pidfile) detected" || no "dead hostapd not detected"
# a hanging iw (timeout) is a failure
rm -f "$W/hr/hostapd-ap24.pid" "$W/run/"*; echo 999999 > "$W/hr/hostapd-ap5.pid"
printf '#!/bin/sh\nexit 143\n' > "$W/bin/iw"
( export HEALTH_WIFI=auto HD="$W/hd" HR="$W/hr" HEALTH_WIFI_FAILS=2 HEALTH_RESTARTS=1; rounds 3 )
grep -q 'check nl80211 failing' "$W/state/events.log" && ok "a hung nl80211 (iw timeout) counts as failure" || no "hung iw not detected"

# the watchdog (ap-wdog): armed only after sshd (and hostapd when Wi-Fi is configured) are up; held by the trial-boot guard -> taken over once released
rm -f "$W/bin/iw" "$W/state/events.log" "$W/state/running"; rm -rf "$W/run/"* "$W/wdt"; mkdir "$W/wdt"; : > "$W/ssh-up"
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_WDT_TIMEOUT=30; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
sleep 8
! grep -q 'watchdog armed' "$W/state/events.log" 2>/dev/null && ok "busy watchdog: supervisor runs without it" || no "armed a busy watchdog?"
rmdir "$W/wdt"; : > "$W/wdt"
waitev 'armed (30s) after sshd and hostapd came up' 25
kill "$(cat "$W/daemon.pid")" 2>/dev/null
grep -q 'armed (30s) after sshd and hostapd came up' "$W/state/events.log" && ok "watchdog taken over once the guard lets go (and sshd is up)" || no "watchdog never taken over"

# arm gate: sshd down at boot -> the watchdog is not armed (a boot that never got going is the bootloader's business), it arms when sshd comes up
rm -f "$W/state/events.log" "$W/state/running" "$W/ssh-up"; rm -rf "$W/run/"* "$W/wdt"; : > "$W/wdt"
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_WDT_TIMEOUT=30 HEALTH_FAILS=99; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
sleep 9
! grep -q 'watchdog armed' "$W/state/events.log" 2>/dev/null && [ ! -s "$W/wdt" ] && ok "arm gate: sshd down -> watchdog not armed, nothing written to it" || no "armed before sshd was up"
: > "$W/ssh-up"; waitev 'watchdog armed' 25
grep -q 'watchdog armed' "$W/state/events.log" && ok "arm gate: armed once sshd answers" || no "not armed after sshd came up"
kill "$(cat "$W/daemon.pid")" 2>/dev/null

# arm gate with Wi-Fi configured: no hostapd pidfile -> not armed; hostapd up -> armed
rm -f "$W/state/events.log" "$W/state/running"; rm -rf "$W/run/"* "$W/wdt" "$W/hr" "$W/hd"; mkdir -p "$W/hr" "$W/hd"; : > "$W/wdt"; : > "$W/ssh-up"
printf 'AP_SSIDS="x"\n' > "$W/ap.env"; mkdir -p "$W/ieee80211/phy0"
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_WDT_TIMEOUT=30 HEALTH_WIFI=auto HEALTH_APENV="$W/ap.env" HEALTH_SYSWIFI="$W/ieee80211" HR="$W/hr" HD="$W/hd" HEALTH_MIN_UPTIME=0; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
sleep 9
! grep -q 'watchdog armed' "$W/state/events.log" 2>/dev/null && ok "arm gate: Wi-Fi configured but hostapd not up -> not armed" || no "armed without hostapd"
kill "$(cat "$W/daemon.pid")" 2>/dev/null
printf 'AP_SSIDS=""\n' > "$W/ap.env"; rm -f "$W/state/events.log" "$W/state/running"; rm -rf "$W/run/"*
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_WDT_TIMEOUT=30 HEALTH_WIFI=auto HEALTH_APENV="$W/ap.env" HEALTH_SYSWIFI="$W/ieee80211" HR="$W/hr" HD="$W/hd"; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
waitev 'watchdog armed' 25; kill "$(cat "$W/daemon.pid")" 2>/dev/null
grep -q 'watchdog armed' "$W/state/events.log" && ok "arm gate: Wi-Fi switched off by the admin -> armed on sshd alone" || no "never armed with Wi-Fi off"

# feed stop: a failure that restarts cannot fix and whose reboot the policy refuses ends the feeding (the box resets on its own); healthy again -> feeding resumes
rm -f "$W/state/events.log" "$W/state/running" "$W/state/no-revert" "$W/reboots-called"; rm -rf "$W/run/"* "$W/wdt"; : > "$W/wdt"; : > "$W/ssh-up"
now=$(date +%s); printf '%s\n%s\n%s\n' $((now-60)) $((now-50)) $((now-40)) > "$W/state/reboots"
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_FEED=1 HEALTH_WDT_TIMEOUT=30 HEALTH_FAILS=1 HEALTH_RESTARTS=0 HEALTH_SETTLE=1; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
# Every wait below is for an EVENT of the supervisor (its event log, its heartbeat file, the bytes it feeds), up to a generous limit that only a hung
# supervisor reaches: a fixed time outran a loaded 1-CPU runner (run 70203: 2 feeds in 60 s, so "no growth" proved nothing and the resume was not awaited).
waitfile() { i=0; while [ "$i" -lt "$2" ]; do [ -s "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
beats() { cat "$W/run/beat" 2>/dev/null; }
# $1 rounds: wait until the heartbeat has changed $1 times (each change = a whole round, feeder and all, has run since)
waitrounds() { n=$1; last=$(beats); i=0; while [ "$n" -gt 0 ] && [ "$i" -lt 300 ]; do sleep 1; i=$((i+1)); b=$(beats); [ "$b" != "$last" ] && { last=$b; n=$((n-1)); }; done; [ "$n" -le 0 ]; }
waitev 'watchdog armed' 120; waitfile "$W/wdt" 120; rm -f "$W/ssh-up"
waitev 'feed-stop' 300; s1=$(wc -c < "$W/wdt")
waitrounds 3 || echo "(note: fewer than 3 rounds seen after the feed stop)"; s2=$(wc -c < "$W/wdt")
grep -q 'PATRONUS-RESET feed-stop' "$W/state/events.log" && [ "$s1" = "$s2" ] && [ "$s2" -gt 0 ] && ok "feed stop: refused reboot -> watchdog no longer fed ($s2 bytes, constant over 3 rounds)" || no "feeding went on ($s1 -> $s2)"
: > "$W/ssh-up"; waitev 'check tcp22 recovered' 300; i=0; while [ "$(wc -c < "$W/wdt")" -le "$s2" ] && [ "$i" -lt 120 ]; do sleep 1; i=$((i+1)); done; s3=$(wc -c < "$W/wdt")
[ "$s3" -gt "$s2" ] && ok "feed stop: recovers and feeds again once healthy" || no "feeding never resumed ($s2 -> $s3)"
kill "$(cat "$W/daemon.pid")" 2>/dev/null; rm -f "$W/state/reboots"

# unclean-boot streak: 3 unclean boots of one build in a row -> previous image requested + restart; each earlier one only counts
cat > "$W/bin/patronus-guard" <<'S'
#!/bin/sh
echo "$*" >> "$W/guard-calls"; [ "$1" = rollback ] && [ ! -f "$W/no-prev" ]
S
chmod +x "$W/bin/patronus-guard"
# stop the supervisor and wait until it is really gone (a TERM only takes effect once its current check finished)
killd() { p=$(cat "$W/daemon.pid"); kill "$p" 2>/dev/null; i=0; while kill -0 "$p" 2>/dev/null && [ "$i" -lt 30 ]; do sleep 1; i=$((i+1)); done; }
# the supervisor counts the boot a moment after it starts: wait for that event (up to 60 s) instead of a fixed 3 s, which a loaded runner outran (main run 7520)
uc_count() { n=$(grep -c 'unclean boot [0-9]* of' "$W/state/events.log" 2>/dev/null); echo "${n:-0}"; }
ucw() { i=0; while [ "$(uc_count)" -le "$1" ] && [ "$i" -lt 60 ]; do sleep 1; i=$((i+1)); done; }
start_unclean() { c0=$(uc_count); echo "$1" > "$W/state/running"; ( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_GUARD="$W/bin/patronus-guard" HEALTH_GUARD_TRIAL="$W/no-trial" HEALTH_UNCLEAN_REVERT=3 HEALTH_HOLD=3; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" ); ucw "$c0"; [ -z "${2:-}" ] || waitev "$2" 60; sleep 2; killd; }
rm -f "$W/state/events.log" "$W/state/running" "$W/state/unclean-boots" "$W/state/no-revert" "$W/guard-calls" "$W/reboots-called" "$W/no-prev"; rm -rf "$W/run/"*; : > "$W/ssh-up"
start_unclean x; start_unclean x
[ ! -f "$W/guard-calls" ] && [ ! -f "$W/reboots-called" ] && ok "unclean streak: two unclean boots do not revert" || no "reverted too early"
start_unclean x 'PATRONUS-REVERT after 3 unclean boots'   # the revert follows the count after a sync: wait for it, a loaded runner outran a fixed 2 s
grep -q '^rollback' "$W/guard-calls" 2>/dev/null && [ -f "$W/reboots-called" ] && grep -q 'PATRONUS-REVERT after 3 unclean boots' "$W/state/events.log" && ok "unclean streak: the third requests the previous image and restarts" || no "no revert after 3 unclean boots"
# healthy for HEALTH_HOLD clears the streak (a later single unclean boot starts at 1 again)
rm -f "$W/state/events.log" "$W/state/running" "$W/state/unclean-boots" "$W/guard-calls" "$W/reboots-called"; rm -rf "$W/run/"*
start_unclean x; start_unclean x
rm -f "$W/state/running"; rm -rf "$W/run/"*; ( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_GUARD="$W/bin/patronus-guard" HEALTH_UNCLEAN_REVERT=3 HEALTH_HOLD=3; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" ); waitev 'streak cleared' 40; killd
[ ! -f "$W/state/unclean-boots" ] && grep -q 'unclean-boot streak cleared' "$W/state/events.log" && ok "unclean streak: cleared after the healthy hold" || { no "streak not cleared"; tail -5 "$W/state/events.log" >&2; }
# a trial boot is not counted here; no previous image -> keep running, keep feeding
rm -f "$W/state/events.log" "$W/state/unclean-boots" "$W/guard-calls" "$W/reboots-called"; rm -rf "$W/run/"*; : > "$W/no-trial-marker"
: > "$W/no-prev"; start_unclean x; start_unclean x; start_unclean x 'no previous image to fall back on'   # wait for the fallback event: the guard call follows a slow sync, a loaded runner outran a fixed 2 s (run 10326)
[ ! -f "$W/reboots-called" ] && [ -f "$W/state/no-revert" ] && ok "unclean streak: no previous image -> no restart, software recovery only" || no "restarted without a previous image"
rm -f "$W/no-prev" "$W/state/no-revert"

# 9 memory pressure: MemAvailable under the floor for HEALTH_MEM_FAILS rounds ends in a reboot; healthy memory does not
printf 'MemTotal: 100000 kB\nMemAvailable: 1000 kB\n' > "$W/meminfo"; : > "$W/ssh-up"
rm -f "$W/reboots-called" "$W/state/reboots" "$W/run/"*; ( export HEALTH_MEMINFO="$W/meminfo" HEALTH_MEM_FAILS=3; rounds 8 )
[ -f "$W/reboots-called" ] && grep -q 'mem failing and not recoverable' "$W/state/events.log" && ok "memory exhaustion ends in a reboot with evidence" || no "memory pressure ignored"
printf 'MemTotal: 100000 kB\nMemAvailable: 90000 kB\n' > "$W/meminfo"; rm -f "$W/reboots-called" "$W/run/"*
( export HEALTH_MEMINFO="$W/meminfo" HEALTH_MEM_FAILS=1; rounds 5 ); [ ! -f "$W/reboots-called" ] && ok "healthy memory: no action" || no "memory false positive"

# 10 the feeder runs every HEALTH_FEED s, not once per round: with a 1 s round and 1 s feed the watchdog file gets many writes
rm -f "$W/state/events.log" "$W/state/running"; rm -rf "$W/run/"* "$W/wdt"; : > "$W/wdt"; : > "$W/ssh-up"
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=6 HEALTH_FEED=1 HEALTH_WDT_TIMEOUT=15; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
sleep 18; kill "$(cat "$W/daemon.pid")" 2>/dev/null
[ "$(wc -c < "$W/wdt")" -ge 6 ] && ok "watchdog fed every HEALTH_FEED seconds between rounds ($(wc -c < "$W/wdt") feeds in 8 s)" || no "feeder too slow ($(wc -c < "$W/wdt") bytes)"

# 6 an update holds the supervisor: a failing check is not counted, restarted or rebooted while patronus-pkg's hold is fresh; it counts again when the hold ran out
rm -f "$W/ssh-up" "$W/fix-on-restart" "$W/restarts" "$W/reboots-called" "$W/state/reboots" "$W/run/"*
cut -d. -f1 /proc/uptime > "$W/run/hold"; rounds 12
[ ! -f "$W/restarts" ] && [ ! -f "$W/reboots-called" ] && ok "update hold: 12 failing rounds, no restart, no reboot" || no "the supervisor acted during an update hold"
[ -f "$W/run/hold" ] && grep -q hold "$W/run/beat" && ok "update hold: the beat says so, the hold stays until the updater removes it" || no "hold beat"
rm -f "$W/run/hold"; rounds 3
[ "$(wc -l < "$W/restarts" 2>/dev/null || echo 0)" = 1 ] && ok "hold removed: the failing check is counted and restarted again" || no "no restart after the hold was removed"
rm -f "$W/restarts"; echo 1 > "$W/run/hold"; HEALTH_UPDATE_HOLD_MAX=1 rounds 1
[ ! -f "$W/run/hold" ] && grep -q 'update hold ran out' "$W/state/events.log" && ok "a hold the updater never removed runs out by itself" || no "stale hold kept the supervisor quiet"
echo x > "$W/run/hold"; rounds 1
[ ! -f "$W/run/hold" ] && ok "a malformed hold is ignored and removed" || no "malformed hold kept"

echo "health tests: $pass passed, $failn failed"
[ "$failn" = 0 ]
