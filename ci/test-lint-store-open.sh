#!/usr/bin/env bash
# The lint must be live: each shape of direct open is refused, the allowed ones pass.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mk() { rm -rf "$tmp/t"; mkdir -p "$tmp/t/crates/patronus-web/src" "$tmp/t/gentoo"; printf '%s\n' "$1" > "$tmp/t/crates/patronus-web/src/x.rs"; }
expect() { # expect <rc> <label>
  "$here/lint-store-open.sh" "$tmp/t" >"$tmp/out" 2>&1; rc=$?
  if [ "$rc" != "$1" ]; then echo "FAIL: $2 (lint exit $rc, wanted $1)"; cat "$tmp/out"; exit 1; fi
}
mk 'let pool = SqlitePoolOptions::new().connect_with(o).await?;'            ; expect 1 "private pool"
mk 'let o = SqliteConnectOptions::new().filename(p);'                        ; expect 1 "private connect options"
mk 'let mut tx = pool.begin().await?;'                                        ; expect 1 "deferred begin()"
mk 'let mut tx = pool.begin_with("BEGIN").await?;'                            ; expect 1 "begin_with"
mk 'let o = opts.busy_timeout(Duration::from_secs(1));'                       ; expect 1 "own busy timeout"
mk 'sqlx::query("PRAGMA journal_mode = DELETE").execute(&p).await?;'          ; expect 1 "own journal mode"
mk 'let c = rusqlite::Connection::open(p)?;'                                  ; expect 1 "rusqlite"
mk 'let mut tx = pool.begin().await?; // lint-store-open: allow own scratch db' ; expect 0 "marked exception"
mk 'let mut tx = pool.begin_write().await?;'                                  ; expect 0 "begin_write"
mk '// SqlitePoolOptions is only in db.rs'                                    ; expect 0 "comment"
mk 'let mode = sqlx::query("PRAGMA journal_mode").fetch_one(&p).await?;'      ; expect 0 "reading a pragma"
mk 'fn x() {}'; printf 'sqlite3 /var/lib/patronus/config.db "select 1"\n' > "$tmp/t/gentoo/x.initd"; expect 1 "sqlite3 CLI in an init script"
echo "test-lint-store-open: ok"
