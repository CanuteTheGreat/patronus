# The config store under load: one way to open it, short writes, plain errors

**Symptom (2026-12-25, netlab on a busy runner):** a settings save answered `500`
(`router_ports off: 500`, `read gateways: ... (code: 5) database is locked`), and a restore was
refused with `409 restore of generation 3 was undone because it could not be applied: ... database
is locked`. It was green on idle machines. That is a product fault: a Slate or an access point has
slower flash than the busy runner.

## Why it happened

* The store was a **rollback-journal** file with `synchronous=FULL`. Every commit takes the exclusive
  lock for several fsyncs and blocks every reader meanwhile; on a slow disk that is seconds, and a reader
  (the gateway monitor, an applier) gave up after the 10 s busy timeout.
* Transactions were **deferred** (`pool.begin()`): one that reads and then writes fails *at once* with
  `SQLITE_BUSY` (WAL: `SQLITE_BUSY_SNAPSHOT`) when another writer got in between, whatever the timeout.
* **Config generations / staged apply** (`generations.rs`, now on main) made each save much heavier: a
  snapshot exports the whole configuration (one read per table) up to three times and wrote the
  generation, the boot default and the pruning as three separate commits, each with its own fsyncs.
  Measured with `tests/store_contention.rs` (`a_settings_save_costs_few_fsyncs`, one save alone on
  an otherwise idle store): a bare save + audit row cost **7.6 fsyncs**, a save through the generations
  path **24.0**: three times as long holding the write lock, which is the contention window. After this
  change: **5.0** (WAL needs one fsync per commit, and the generation is one commit).

## The rules (enforced by `ci/lint-store-open.sh`)

1. **One way to open**: `ConfigStore::open` (`crates/patronus-config/src/db.rs`). WAL,
   `synchronous=FULL` (a saved change survives a power cut, `failure-power-cut.sh`), `busy_timeout`
   20 s, 4 connections, `journal_size_limit` 8 MiB. No other `SqlitePool`, `SqliteConnectOptions`,
   pragma or `sqlite3` CLI in product code. (`patronus-dashboard` and `patronus-sdwan` keep their own,
   different databases.)
2. **Writes** start as `BEGIN IMMEDIATE`: `pool.begin_write()`. Short: SQL only.
3. **No read transaction or open cursor across an apply or a network call.** Read, let the connection
   go back to the pool, then act. `export_json` reads all tables in one short read transaction (one
   consistent snapshot, never held while anything is applied).
4. **Bounded retry** (`db::retry_busy`, 3 attempts) for `SQLITE_BUSY`, `SQLITE_LOCKED` and
   `SQLITE_BUSY_SNAPSHOT`: around `begin_write`, the generation operations, `import_json`, and the web
   restore's applier runs. `patronus apply` / applyd (`ApplierRegistry::apply_all`) retry an applier for
   the apply patience (`PATRONUS_STORE_LOCK_WAIT_SECS`, default 60 s, `db::retry_busy_for`): a boot-time
   apply must not give up on a store another process holds for a while. `PATRONUS_DB_BUSY_TIMEOUT_MS`
   shortens the busy timeout (tests and netlab lanes only).
5. **A text a person understands** (`db::describe`): "the configuration store is busy: ... Nothing
   was changed. Wait a few seconds and try again". The web layer answers it `503` + `Retry-After: 5`
   (code `store_busy`); the same words appear in the CLI and logs.
6. **The first open waits for the other first opens.** At the first start applyd, patronus-web and the
   command line open the not yet existing store within the same second. `migrate::run` applies every
   pending migration in ONE write transaction (one commit, about 10 fsyncs for a whole fresh store, not
   one commit per migration: that was 78 fsyncs, and on a slow disk another opener starved between two
   of them and ended with `create schema_migrations: ... (code: 5) database is locked`, rust-ci run
   70583). The others wait for it for the apply patience (`PATRONUS_STORE_LOCK_WAIT_SECS`, 60 s), not
   for one busy timeout, and find nothing left to do. When the store is still held after that, the
   error names who and how long and says what to do. Tests: `tests/store_open_slow_disk.rs` (several
   processes at a start gate, every fsync slowed by `tests/support/slowfsync.c`),
   `patronus-cli/tests/slow_disk_open.rs`, `migrate::tests::a_store_held_for_too_long_is_reported_in_words`.
7. **A write waits while the others make progress** (`db_busy.rs`). The busy timeout is not a stopwatch
   per statement any more: every store connection has a busy handler that watches the store's files
   (`-wal`, the database, `-journal`; every commit by anyone changes them) and keeps waiting while they
   change. It gives up after the stall time without a change (`PATRONUS_DB_BUSY_TIMEOUT_MS`, 20 s) or
   after 30 times that. Reason: with several processes committing on a slow disk the fixed 20 s
   was unfair and one unlucky statement (an audit entry) failed although the others worked all the time
   (rust-ci run 71788). When the store is stuck for real, `audit()` keeps the entry in
   `<db>.audit-pending` and writes it with the next audit or the next open; it is never dropped.
   Tests: `tests/store_busy_progress.rs`, `store_contention.rs` (`SLOWFSYNC_MS=400`).

## WAL and the shared file (root boot unit + `patronus` user)

The earlier design avoided WAL because root-owned `-wal`/`-shm` files would lock the web UI out. SQLite
creates both files with the owner and mode of the database file (and the init scripts / units chown them
as well); `tests/store_wal_owner.rs` pins that as root. A file system that cannot map shared memory
leaves SQLite in the rollback journal: it still works, and a warning says so once.

Rolling back to an older binary: it opens the store with `journal_mode=DELETE`, which folds the `-wal`
back into the database file; nothing is lost.
