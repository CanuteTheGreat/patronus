#!/usr/bin/env bash
# Refuse a direct open of the config store (and of any transaction on it) outside the one shared module.
#
# Every process that touches config.db (patronus-web, applyd and its monitors, the CLI, the HA sync, the
# boot units) must open it through `patronus_config::db` (via `ConfigStore::open`) and start write
# transactions with `begin_write()` (BEGIN IMMEDIATE). A private SqlitePool / SqliteConnectOptions, a
# bare `.begin()` (deferred: reads, then writes, then fails at once with SQLITE_BUSY/BUSY_SNAPSHOT) or the
# sqlite3 CLI without a busy timeout is what made a settings save answer 500 and a restore undo itself with
# "(code: 5) database is locked" on a busy or slow machine. See crates/patronus-config/src/db.rs.
#
# Allowed:
#   crates/patronus-config/src/db.rs            the shared module itself
#   crates/patronus-dashboard, crates/patronus-sdwan   their OWN databases (dashboard / SD-WAN controller), not config.db
#   a line carrying the marker  lint-store-open: allow  with the reason after it
#   ci/netlab and the other ci/ scripts: they use the harness' sqlite3 wrapper (lib.sh adds .timeout)
#
# Usage: ci/lint-store-open.sh [repo-root]
set -u
cd "${1:-$(dirname "$0")/..}"

pat_open='SqlitePoolOptions|SqliteConnectOptions|SqlitePool::connect|SqliteConnection::connect|sqlx::Connection::connect|rusqlite|Connection::open\(|sqlite3_open'
pat_tx='\.begin\(\)|\.begin_with\('
pat_tune='journal_mode\(|busy_timeout\(|synchronous\(|PRAGMA +(journal_mode|busy_timeout|synchronous) *='

rs=$(grep -rnE --include='*.rs' -e "$pat_open|$pat_tx|$pat_tune" crates 2>/dev/null \
  | grep -v '^crates/patronus-config/src/db\.rs:' \
  | grep -v '^crates/patronus-dashboard/' \
  | grep -v '^crates/patronus-sdwan/' \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' \
  | grep -v 'lint-store-open: allow' || true)

# the product's own scripts (init scripts, units, packaging): the sqlite3 CLI has a busy timeout of 0
sh=$(grep -rnE -e '(^|[^a-z_-])sqlite3[[:space:]]' gentoo crates --include='*.initd' --include='*.sh' --include='*.service' --include='*.confd' --include='*.ebuild' --include='*.start' 2>/dev/null \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
  | grep -v 'lint-store-open: allow' || true)

if [ -n "$rs$sh" ]; then
  echo "::error::direct open of the config store (or a bare transaction / sqlite3 CLI): use patronus_config::db (ConfigStore::open, begin_write, db::connect_options) - see crates/patronus-config/src/db.rs"
  [ -n "$rs" ] && echo "$rs"
  [ -n "$sh" ] && echo "$sh"
  exit 1
fi
echo "lint-store-open: ok"
