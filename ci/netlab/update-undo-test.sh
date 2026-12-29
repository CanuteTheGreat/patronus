#!/usr/bin/env bash
# Updates that can always be undone (lane G, design 6.3 step 8), run by
# `NETLAB_TEST=update-undo-test.sh ci/netlab/lan-services.sh openrc|systemd`.
#
# The REAL `patronus autoupdate run` engine runs under the REAL init system of the container (OpenRC or
# systemd as PID 1; systemd-run units / setsid process groups), with only the package manager, the
# snapshot tool and the health probes as stand-ins (a fake emerge that keeps a package database with
# CONTENTS, as in crates/patronus-cli/tests/autoupdate_harness.rs). The "power cut" is an ASYNCHRONOUS
# kill -9 of everything the engine started (systemd: `systemctl kill -s KILL` of the unit's cgroup,
# OpenRC: kill -9 of the process group) while the fake emerge sits half way through the merge, so
# nothing of the engine's own clean-up runs. It is a process-level cut: the disk is not cut (no VM).
#
# Proves:
#   1  a router WITHOUT ZFS is still not updated unless update.safe_swap is on (nothing changes for a
#      current user)
#   2  safe swap without ZFS: the replacement is proven installable BEFORE the old version is touched
#      (a replacement that cannot be installed leaves everything alone)
#   3  power cut mid-merge, then the next run: the old version is back (Portage reinstall works)
#   4  power cut mid-merge and Portage cannot reinstall the old version: the KEPT FILES put it back,
#      checksummed, files of the new version removed
#   5  a failed self-test of the standby after the update returns to the old version; a green one keeps it
#   6  with ZFS: nothing else works (kept files damaged, Portage refuses): the boot environment is
#      selected and the machine restarts
set -euo pipefail
INIT=${1:?openrc|systemd}

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }

echo "=== 0. install the shipped binary, the stand-ins and the engine launcher"
install -m755 /t/patronus-cli /usr/bin/patronus-cli
ln -sf patronus-cli /usr/bin/patronus
AU=/t/au
BIN=$AU/bin
FAKE=$AU/fake
ROOT=$AU/root
DB=$ROOT/var/lib/patronus/config.db
V=$ROOT/var/db/pkg/net-firewall

kv() { python3 - "$1" "$2" <<PY
import sqlite3, sys
c = sqlite3.connect("$DB", timeout=20)
c.execute("INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, strftime('%s','now')) "
          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (sys.argv[1], sys.argv[2]))
c.commit()
PY
}
lk() { python3 - "$1" <<PY
import sqlite3, sys
c = sqlite3.connect("$DB", timeout=20)
c.execute("INSERT INTO lan_settings (key, value, updated_at) VALUES (?, '1', strftime('%s','now')) "
          "ON CONFLICT(key) DO UPDATE SET value='1'", (sys.argv[1],))
c.commit()
PY
}

fake() { # NAME  (body on stdin)
  { printf '#!/bin/sh\n. "$FAKE/lib.sh"\n'; cat; } > "$BIN/$1"; chmod +x "$BIN/$1"
}
install_fakes() {
  cat > "$FAKE/lib.sh" <<'LIB_EOF'
F="$FAKE"; R="$AU_ROOT"; V="$R/var/db/pkg/net-firewall"
echo "$(basename "$0") $*" >> "$F/calls.log"
ver() { cat "$R/usr/bin/patronus-version" 2>/dev/null; }
cur() { ls "$V" 2>/dev/null | sed -n 's/^patronus-\([0-9][0-9.]*\)$/\1/p' | head -1; }
sum() { md5sum "$R$1" 2>/dev/null | cut -d' ' -f1; }
contents() { printf 'obj /usr/bin/patronus-version %s 1\n' "$(sum /usr/bin/patronus-version)" > "$1/CONTENTS"; [ -n "$2" ] && printf 'obj /usr/bin/patronus-extra-%s %s 1\n' "$2" "$(sum /usr/bin/patronus-extra-$2)" >> "$1/CONTENTS"; return 0; }
LIB_EOF
  fake patronus-be <<'E'
[ "$1" = "--help" ] && exit 0
[ "$1" = rollback ] && { echo "rollback $2" >> "$F/be-rollbacks"; exit 0; }
echo "snapshot $2"; echo "$2" >> "$F/snapshots"
E
  fake emaint <<'E'
echo " * Action: sync for repo: patronus, returned code = 0"
E
  fake df <<'E'
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "x 999999999 1 $(( ${FAKE_FREE_MB:-50000} * 1024 )) 1% /"
E
  fake quickpkg <<'E'
p="$PKGDIR/net-firewall/patronus"; mkdir -p "$p"
echo "binary package of $(cur)" > "$p/patronus-$(cur)-1.gpkg.tar"
echo ">>> Building package for net-firewall/patronus-$(cur)"
E
  fake emerge <<'E'
last=""; for a in "$@"; do last="$a"; done
case "$*" in
  *--pretend*)
    [ -n "$FAKE_PROVE_FAIL" ] && { echo "!!! masked by: use flag configuration mismatch"; exit 1; }
    echo "[binary  N     ] net-firewall/patronus-${last#*patronus-}" ;;
  *--fetchonly*)
    echo ">>> Fetching the binary package of ${last#*patronus-}" ;;
  *--nodeps*)
    [ -n "$FAKE_REINSTALL_FAIL" ] && { echo "!!! masked by: use flag configuration mismatch"; exit 1; }
    to="${last#*patronus-}"
    for d in "$V"/patronus-[0-9]*; do rm -rf "$d"; done
    mkdir -p "$V/patronus-$to"; echo "$to" > "$R/usr/bin/patronus-version"; contents "$V/patronus-$to"
    echo "restored $to from the binary package" ;;
  *"=net-firewall/patronus-"*)
    to="${last#*patronus-}"; from=$(cur)
    mkdir -p "$V/-MERGING-patronus-$to"; contents "$V/-MERGING-patronus-$to" "$to"; echo "$to" > "$R/usr/bin/patronus-version.new"
    # half way: the program file is overwritten, a file only the new version has is there
    echo partial > "$R/usr/bin/patronus-version"; echo new > "$R/usr/bin/patronus-extra-$to"
    # the power is cut HERE (the launcher kills the whole process group / unit while this sleeps)
    [ -n "$FAKE_HANG_MID" ] && { touch "$F/mid"; sleep 600; }
    rm -rf "$V/patronus-$from"; mkdir -p "$V/patronus-$to"
    mv "$R/usr/bin/patronus-version.new" "$R/usr/bin/patronus-version"; contents "$V/patronus-$to" "$to"; rm -rf "$V"/-MERGING-*
    echo ">>> Installing net-firewall/patronus-$to" ;;
  *@world*) echo "world is up to date" ;;
  *) echo "emerge: unexpected $*"; exit 2 ;;
esac
E
  fake nft <<'E'
case "$*" in
  *"list tables"*) echo "table inet patronus" ;;
  *) printf 'table inet patronus {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t\ttcp dport 443 accept\n\t}\n}\n' ;;
esac
E
  fake ip <<'E'
case "$*" in *"route show default"*) echo "default via 192.0.2.1 dev eth0" ;; *) : ;; esac
E
  fake ping <<'E'
echo "1 received"; exit 0
E
  fake reboot <<'E'
echo reboot >> "$F/reboots"
E
  # the engine, as the timer or cron runs it: root, a clean environment; extra variables from $AU/env
  cat > "$AU/engine.sh" <<EOS
#!/bin/sh
set -a; . $AU/env; set +a
exec env -i PATH="$BIN:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin" HOME=/root FAKE=$FAKE AU_ROOT=$ROOT FAKE_OLD=0.3.1 \\
  PATRONUS_AU_ROOT=$ROOT PATRONUS_DB=$DB PATRONUS_VDB=$ROOT/var/db/pkg PATRONUS_PORTAGE_CONFIGROOT=$ROOT/etc/portage \\
  PATRONUS_AU_NOW="\$1" PATRONUS_AU_HEALTH_TRIES=2 PATRONUS_AU_HEALTH_GAP_SECS=0 PATRONUS_AU_SYNC_DELAY_SECS=0 \\
  PATRONUS_AU_SERVICE_WAIT_SECS=0 PATRONUS_AU_MIN_FREE_MB=100 PATRONUS_AU_MIN_FREE_TMP_MB=100 \\
  FAKE_FREE_MB=\${FAKE_FREE_MB:-50000} FAKE_PROVE_FAIL="\${FAKE_PROVE_FAIL:-}" FAKE_REINSTALL_FAIL="\${FAKE_REINSTALL_FAIL:-}" \\
  FAKE_HANG_MID="\${FAKE_HANG_MID:-}" PATRONUS_SELFTEST_MIN_FREE_MB="\${PATRONUS_SELFTEST_MIN_FREE_MB:-200}" \\
  patronus --db $DB autoupdate run
EOS
  chmod +x "$AU/engine.sh"
}

fresh() { # [zfs|plain]: a new machine at 0.3.1, a new store
  rm -rf "$AU"
  mkdir -p "$BIN" "$FAKE" "$ROOT/proc/sys/kernel" "$V/patronus-0.3.1" "$ROOT/usr/bin" "$ROOT/var/log" \
           "$ROOT/etc/portage" "$ROOT/var/lib/patronus" "$AU/overlay/net-firewall/patronus"
  if [ "${1:-zfs}" = zfs ]; then
    echo "rpool/ROOT/gentoo / zfs rw 0 0" > "$ROOT/proc/mounts"
  else
    echo "/dev/vda2 / ext4 rw 0 0" > "$ROOT/proc/mounts"
  fi
  echo 6.12.0 > "$ROOT/proc/sys/kernel/osrelease"
  echo 0.3.1 > "$ROOT/usr/bin/patronus-version"
  printf 'obj /usr/bin/patronus-version %s 1\n' "$(md5sum "$ROOT/usr/bin/patronus-version" | cut -d' ' -f1)" > "$V/patronus-0.3.1/CONTENTS"
  for v in 0.3.1 0.3.2 0.4.0; do : > "$AU/overlay/net-firewall/patronus/patronus-$v.ebuild"; done
  install_fakes
  : > "$AU/env"
  PATRONUS_AU_ROOT=$ROOT patronus --db "$DB" autoupdate status >/dev/null 2>&1 || true   # creates the store
  kv update.policy all; kv update.track stable; kv update.offset_min 0; kv update.chosen yes
  kv update.repo_location "$AU/overlay"
}

envset() { printf '%s=%s\n' "$@" >> "$AU/env"; }       # envset NAME VALUE (for the next runs)
envclear() { : > "$AU/env"; }
run_engine() { # "YYYY-MM-DD HH:MM": the engine to its end, output in $AU/out; returns its exit code
  rm -f "$AU/out"; local rc=0
  case "$INIT" in
    systemd) systemd-run --quiet --wait --collect --unit "au-run-$RANDOM" -p StandardOutput=file:"$AU/out" -p StandardError=file:"$AU/out" "$AU/engine.sh" "$1" || rc=$? ;;
    openrc) "$AU/engine.sh" "$1" > "$AU/out" 2>&1 || rc=$? ;;
  esac
  return $rc
}
cut_engine() { # "YYYY-MM-DD HH:MM": start the engine, wait for the merge to be half done, cut the power
  rm -f "$AU/out" "$FAKE/mid"; envset FAKE_HANG_MID 1
  local unit="au-cut-$RANDOM" pid=""
  case "$INIT" in
    systemd) systemd-run --quiet --collect --unit "$unit" -p StandardOutput=file:"$AU/out" -p StandardError=file:"$AU/out" "$AU/engine.sh" "$1" ;;
    openrc) setsid "$AU/engine.sh" "$1" > "$AU/out" 2>&1 & pid=$! ;;
  esac
  for i in $(seq 1 120); do [ -e "$FAKE/mid" ] && break; sleep 0.5; done
  [ -e "$FAKE/mid" ] || { cat "$AU/out" >&2; fail "the merge never got half way"; }
  case "$INIT" in
    systemd) systemctl kill --kill-whom=all -s KILL "$unit"; for i in $(seq 1 40); do systemctl is-active --quiet "$unit" || break; sleep 0.25; done ;;
    openrc) kill -9 -- "-$pid"; wait "$pid" 2>/dev/null || true ;;
  esac
  sleep 1
  envclear
  # nothing of the engine or the fake merge lives on (a bracketed pattern: see the notes on pgrep -f)
  if pgrep -f "[a]u/engine.sh" >/dev/null; then fail "the engine survived the cut"; fi
}
status() { PATRONUS_AU_ROOT=$ROOT patronus --db "$DB" autoupdate status 2>&1; }
prog() { cat "$ROOT/usr/bin/patronus-version"; }
installed() { ls "$V" | tr '\n' ' '; }
calls() { cat "$FAKE/calls.log" 2>/dev/null || true; }
whole() { # the machine is whole at version $1: one installed version, program file right, no journal, no merge dir
  [ "$(installed)" = "patronus-$1 " ] || fail "package database: '$(installed)' (want patronus-$1)"
  [ "$(prog)" = "$1" ] || fail "program file is '$(prog)' (want $1)"
  [ ! -e "$ROOT/var/lib/patronus/autoupdate/run.json" ] || fail "the journal was left behind"
}
NIGHT="2026-12-24 03:30"; LATER="2026-12-24 09:00"

echo "=== 1. no ZFS and safe swap off (the default): still not updated, nothing touched"
fresh plain
run_engine "$NIGHT" || true
whole 0.3.1
C=$(calls)
if grep -qE 'fetchonly|quickpkg|=net-firewall/patronus-0.4.0' <<<"$C"; then fail "something ran without ZFS and without safe swap: $C"; fi
st=$(status); grep -q "^last result: skipped" <<<"$st" && grep -q "not ZFS" <<<"$st" || fail "not skipped for the right reason: $st"
ok "without ZFS and without update.safe_swap nothing is updated (as before this change)"

echo "=== 2. safe swap, no ZFS: the replacement is proven installable BEFORE the old version is touched"
fresh plain; kv update.safe_swap on; envset FAKE_PROVE_FAIL 1
run_engine "$NIGHT" || true
whole 0.3.1
[ ! -e "$ROOT/usr/bin/patronus-extra-0.4.0" ] || fail "the old version was touched"
C=$(calls)
MERGES=$(grep -v -- '--pretend\|--fetchonly' <<<"$C" || true)
if grep -q 'emerge .*=net-firewall/patronus-0.4.0' <<<"$MERGES"; then fail "a merge ran although the replacement could not be installed: $C"; fi
st=$(status); grep -q "^last result: failed" <<<"$st" || fail "not reported as failed: $st"
ok "unprovable replacement: refused, the old version and its files untouched"
fresh plain; kv update.safe_swap on
run_engine "$NIGHT" || fail "the safe-swap update failed: $(cat $AU/out)"
whole 0.4.0
C=$(calls)
grep -q -- '--pretend' <<<"$C" || fail "no proof step before the merge: $C"
[ -f "$ROOT/var/lib/patronus/autoupdate/rollback/KEPT.json" ] || fail "no kept files of the old version"
ok "safe swap without ZFS: proven first, merged, the old version's files kept ($(installed))"

echo "=== 3. power cut in the middle of the merge ($INIT): the next run puts the old version back"
fresh plain; kv update.safe_swap on
cut_engine "$NIGHT"
[ "$(prog)" = partial ] || fail "the cut left '$(prog)'"
[ -e "$ROOT/usr/bin/patronus-extra-0.4.0" ] || fail "no half-merged file of the new version"
ls "$V" | grep '^-MERGING-' >/dev/null || fail "no merge directory left"
[ -e "$ROOT/var/lib/patronus/autoupdate/run.json" ] || fail "no journal left"
ok "the cut left a half-replaced program, a file of the new version, a merge directory and the journal"
run_engine "$LATER" || true
whole 0.3.1
[ ! -e "$ROOT/usr/bin/patronus-extra-0.4.0" ] || fail "a file of the new version is still there"
st=$(status); grep -q "^last result: rolled-back" <<<"$st" || fail "not reported: $st"
ok "the next run restored 0.3.1 ($(installed)), the new version's file is gone"

echo "=== 4. power cut, and Portage cannot reinstall the old version: the kept files do it"
fresh plain; kv update.safe_swap on
cut_engine "$NIGHT"
envset FAKE_REINSTALL_FAIL 1
run_engine "$LATER" || true
whole 0.3.1
[ ! -e "$ROOT/usr/bin/patronus-extra-0.4.0" ] || fail "a file of the new version is still there"
[ -f "$V/patronus-0.3.1/CONTENTS" ] || fail "the old package database entry is missing"
st=$(status)
grep -q "^last result: rolled-back" <<<"$st" && grep -q "kept files" <<<"$st" || fail "not restored from the kept files: $st"
ok "Portage refused the old package; the checksummed kept files restored 0.3.1 and removed the new version's file"

echo "=== 5. a failed self-test of the standby after the update goes back; a green one keeps it"
fresh plain; kv update.safe_swap on; lk ha.cfgsync.accept; lk ha.cfgsync.v2
envset PATRONUS_SELFTEST_MIN_FREE_MB 999999999
run_engine "$NIGHT" || true
whole 0.3.1
st=$(status)
grep -q "^last result: rolled-back" <<<"$st" && grep -q "standby self-test" <<<"$st" || fail "no rollback on a failed self-test: $st"
ok "self-test red after the install: back on 0.3.1, reason 'standby self-test' recorded"
fresh plain; kv update.safe_swap on; lk ha.cfgsync.accept; lk ha.cfgsync.v2
envset PATRONUS_SELFTEST_MIN_FREE_MB 1
run_engine "$NIGHT" || fail "a green self-test was refused: $(cat $AU/out)"
whole 0.4.0
ok "self-test green: the update is kept"

echo "=== 6. with ZFS, when nothing else can put the old version back: the boot environment is selected and the machine restarts"
fresh zfs; kv update.safe_swap on
cut_engine "$NIGHT"
printf damaged > "$ROOT/var/lib/patronus/autoupdate/rollback/files.tar"
envset FAKE_REINSTALL_FAIL 1
run_engine "$LATER" || true
[ -s "$FAKE/snapshots" ] || fail "no boot environment was made before the update"
[ -s "$FAKE/be-rollbacks" ] || fail "the boot environment was not selected"
[ -s "$FAKE/reboots" ] || fail "the machine was not restarted"
ok "boot environment made before the update; with Portage and the kept files both failing it was selected ($(tr '\n' ' ' < "$FAKE/be-rollbacks")) and a restart requested"

echo "=== update undo ($INIT): all checks passed"
