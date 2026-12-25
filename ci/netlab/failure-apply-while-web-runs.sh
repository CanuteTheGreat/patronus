#!/usr/bin/env bash
# `patronus apply` on a running router while patronus-web holds the config store (audit 2026-12-22, FW-063).
# The old build gave up after one busy timeout ("database is locked") and then loaded the LOCKDOWN ruleset,
# which removed every user rule, NAT entry and forward rule until the next web apply.
# The store is WAL now: a write lock held by another process blocks other WRITERS only, never readers, so apply
# (which only reads to render the rules) keeps working; its first-boot seeding write waits for the lock.
#  A. the store is write-locked for longer than apply's busy timeout (4 s here, 20 s in the product), then
#     released: apply succeeds, the ruleset is the same as before and real traffic is unchanged all the way.
#  B. the store stays locked past the apply's wait (PATRONUS_STORE_LOCK_WAIT_SECS): whatever apply answers,
#     it never loads the lockdown ruleset over the running router, the running ruleset is untouched byte for
#     byte, and traffic (allow and block) is still enforced.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/awr.db
rm -f "$DB" "$DB-journal" "$DB-wal" "$DB-shm"
nl_write_installer_toml
nl_boot "$DB"
nl_web_start "$DB"; nl_login
nl_api POST /firewall/rules '{"name":"keep-me","chain":"forward","action":"drop","interface":"@lan","protocol":"tcp","source":"any","destination":"198.51.100.20","port":"80","description":"keep-me","enabled":true}'
[ "$NL_CODE" = 201 ] || nl_fail "add keep-me: $NL_CODE $(cat "$NL_OUT")"
nl_expect_http_blocked "user rule enforced" http://blocked.example.test/
nl_expect_online
before=$(nl_ruleset_fingerprint)

# hold the store's write lock for SECS seconds from another process. The probe tries to TAKE the write lock
# (a read is not refused in WAL, and the lock is what this scenario is about).
hold_store() {
  { echo '.timeout 20000'; echo 'BEGIN IMMEDIATE;'; sleep "$1"; echo 'COMMIT;'; } | command sqlite3 "$DB" >/dev/null &
  HOLDER=$!
  for _ in $(seq 1 100); do
    out=$(command sqlite3 "$DB" 'BEGIN IMMEDIATE; ROLLBACK;' 2>&1 || true)
    case "$out" in *"database is locked"*) return 0 ;; esac
    sleep 0.1
  done
  nl_fail "could not lock the store"
}

echo "=== A. store locked for 14 s (longer than apply's 4 s busy timeout), apply must still succeed"
hold_store 14
set +e
PATRONUS_DB_BUSY_TIMEOUT_MS=4000 R "$P" --db "$DB" apply --bootstrap "$NL_TOML" >"$NL_OUT" 2>&1 &
APPLY=$!
# the whole time: traffic keeps flowing through the running rules
for _ in 1 2 3 4; do
  sleep 3
  nl_expect_http_blocked "during the apply: user rule still enforced" http://blocked.example.test/
done
wait "$APPLY"; rc=$?
set -e
wait "$HOLDER" || true
cat "$NL_OUT"
[ "$rc" = 0 ] || nl_fail "apply while the store was busy failed (rc=$rc)"
[ "$(nl_ruleset_fingerprint)" = "$before" ] || nl_fail "ruleset changed by an apply that only waited for a lock"
nl_ok "apply waited for the lock and succeeded; ruleset identical"
nl_expect_online
nl_expect_http_blocked "user rule enforced after the apply" http://blocked.example.test/

echo "=== B. store locked past the apply's patience: no lockdown, running rules stay"
hold_store 12
set +e
PATRONUS_DB_BUSY_TIMEOUT_MS=1000 PATRONUS_STORE_LOCK_WAIT_SECS=2 R "$P" --db "$DB" apply --bootstrap "$NL_TOML" >"$NL_OUT" 2>&1
rc=$?
set -e
wait "$HOLDER" || true
cat "$NL_OUT"
echo "apply answered rc=$rc while the store was write-locked (reads still work in WAL; either answer is fine)"
if grep -q 'lockdown ruleset loaded' "$NL_OUT"; then nl_fail "apply loaded the lockdown ruleset over a running router"; fi
[ "$(nl_ruleset_fingerprint)" = "$before" ] || nl_fail "running ruleset changed by a failed apply"
nl_ok "the apply left the running ruleset byte for byte and loaded no lockdown"
nl_expect_online
nl_expect_http_blocked "user rule still enforced" http://blocked.example.test/
nl_web_stop
echo "PASS failure-apply-while-web-runs"
