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
sleep 1; [ "$(cat "$W/sysrq" 2>/dev/null)" = b ] && ok "a reboot that does not finish is ended by sysrq b" || no "no sysrq hard reboot"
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

# the watchdog is held by the trial-boot guard at start: run keeps going without it, then takes it over once released
rm -f "$W/bin/iw" "$W/state/events.log" "$W/state/running"; rm -rf "$W/run/"* "$W/wdt"; mkdir "$W/wdt"; : > "$W/ssh-up"
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=1 HEALTH_WDT_TIMEOUT=30; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
sleep 3
grep -q 'busy or not available' "$W/state/events.log" && ok "busy watchdog: supervisor starts without it" || no "busy watchdog not reported"
rmdir "$W/wdt"; : > "$W/wdt"
sleep 4
kill "$(cat "$W/daemon.pid")" 2>/dev/null
grep -q 'after the boot guard released it' "$W/state/events.log" && ok "watchdog taken over once the guard lets go" || no "watchdog never taken over"

# 9 memory pressure: MemAvailable under the floor for HEALTH_MEM_FAILS rounds ends in a reboot; healthy memory does not
printf 'MemTotal: 100000 kB\nMemAvailable: 1000 kB\n' > "$W/meminfo"; : > "$W/ssh-up"
rm -f "$W/reboots-called" "$W/state/reboots" "$W/run/"*; ( export HEALTH_MEMINFO="$W/meminfo" HEALTH_MEM_FAILS=3; rounds 8 )
[ -f "$W/reboots-called" ] && grep -q 'mem failing and not recoverable' "$W/state/events.log" && ok "memory exhaustion ends in a reboot with evidence" || no "memory pressure ignored"
printf 'MemTotal: 100000 kB\nMemAvailable: 90000 kB\n' > "$W/meminfo"; rm -f "$W/reboots-called" "$W/run/"*
( export HEALTH_MEMINFO="$W/meminfo" HEALTH_MEM_FAILS=1; rounds 5 ); [ ! -f "$W/reboots-called" ] && ok "healthy memory: no action" || no "memory false positive"

# 10 the feeder runs every HEALTH_FEED s, not once per round: with a 1 s round and 1 s feed the watchdog file gets many writes
rm -f "$W/state/events.log" "$W/state/running"; rm -rf "$W/run/"* "$W/wdt"; : > "$W/wdt"; : > "$W/ssh-up"
( export HEALTH_WDT="$W/wdt" HEALTH_SLEEP=sleep HEALTH_INTERVAL=6 HEALTH_FEED=1 HEALTH_WDT_TIMEOUT=15; sh "$D/health" run >/dev/null 2>&1 & echo $! > "$W/daemon.pid" )
sleep 8; kill "$(cat "$W/daemon.pid")" 2>/dev/null
[ "$(wc -c < "$W/wdt")" -ge 6 ] && ok "watchdog fed every HEALTH_FEED seconds between rounds ($(wc -c < "$W/wdt") feeds in 8 s)" || no "feeder too slow ($(wc -c < "$W/wdt") bytes)"

echo "health tests: $pass passed, $failn failed"
[ "$failn" = 0 ]
