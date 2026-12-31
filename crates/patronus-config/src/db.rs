//! The ONE way to open and use the config store's SQLite file.
//!
//! Every process that touches `config.db` (patronus-web, `patronus applyd` and its gateway
//! monitor, the CLI, the HA sync, the boot units) goes through here, so they all get the same
//! tuning, and `ci/lint-store-open.sh` refuses a direct `SqlitePool`/`SqliteConnectOptions`/
//! `.begin()` anywhere else.
//!
//! Why each choice (evidence: netlab lane-t-guest.sh `router_ports off: 500` and
//! failure-restore-effect.sh `restore ... undone: read gateways ... (code: 5) database is locked`
//! on a loaded runner; the same fault would hit a Slate or an access point, whose flash is slower):
//!
//! * **WAL.** A rollback journal makes every commit take the exclusive lock for several fsyncs
//!   and blocks every reader meanwhile; on slow flash that is seconds, and a reader gave up after
//!   the busy timeout. In WAL readers never wait for a writer. `synchronous=FULL` stays (a saved
//!   change survives a power cut: ci/netlab/failure-power-cut.sh). The root boot unit and the
//!   `patronus` user share the file: SQLite gives `-wal`/`-shm` the owner and mode of the database
//!   file when root creates them (and the init scripts/units chown them as well), so the old
//!   "root-owned -wal locks the web UI out" fear does not apply (tests/store_wal_owner.rs).
//! * **Busy timeout 20 s** per attempt: a few queued writers on slow flash take seconds each.
//! * **Writes start as `BEGIN IMMEDIATE`** ([`begin_write`]): a deferred transaction that reads and
//!   then writes fails at once with SQLITE_BUSY (rollback journal) or SQLITE_BUSY_SNAPSHOT (WAL)
//!   when another writer got in between, and no busy timeout helps. Taking the write lock first
//!   makes the wait a normal, timed one.
//! * **Short transactions, no read transaction across an apply or a network call.** Read, drop
//!   the connection back to the pool, then apply; a write transaction holds only SQL.
//! * **Bounded retry** ([`retry_busy`], and inside [`begin_write`]) for SQLITE_BUSY,
//!   SQLITE_LOCKED and SQLITE_BUSY_SNAPSHOT.
//! * **A text a person understands** ([`describe`]) when it still fails.

use patronus_core::{Error, Result};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{Sqlite, Transaction};
use std::future::Future;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// How long one statement waits for a lock held by another connection or process. Slow flash
/// under load needs seconds per commit and several writers queue; the old 10 s ran out.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(20);

/// The busy timeout in effect: [`BUSY_TIMEOUT`], or `PATRONUS_DB_BUSY_TIMEOUT_MS` (100 ms .. 120 s) for a
/// test or lane that needs a short patience (netlab failure-apply-while-web-runs.sh).
pub fn busy_timeout() -> Duration {
    std::env::var("PATRONUS_DB_BUSY_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.clamp(100, 120_000)))
        .unwrap_or(BUSY_TIMEOUT)
}

/// Attempts of a whole operation on a busy store (the first one included).
pub const RETRY_ATTEMPTS: u32 = 3;

/// Connections per process.
pub const MAX_CONNECTIONS: u32 = 4;

/// The `-wal` file is cut back to this size after a checkpoint (flash space and wear).
const JOURNAL_SIZE_LIMIT: i64 = 8 * 1024 * 1024;

/// Connection options for the store file at `path`: the one shared recipe.
pub fn connect_options(path: &Path) -> SqliteConnectOptions {
    connect_options_with(path, busy_timeout())
}

fn connect_options_with(path: &Path, busy: Duration) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(busy)
        .pragma("journal_size_limit", JOURNAL_SIZE_LIMIT.to_string())
}

/// Open the pool for the store file (the file and its directory are created by the caller,
/// [`crate::store::ConfigStore::init`]). `max_connections` is [`MAX_CONNECTIONS`] except for
/// tests that need one.
pub async fn open_pool(path: &Path, max_connections: u32) -> Result<SqlitePool> {
    open_pool_with_busy(path, max_connections, busy_timeout()).await
}

/// [`open_pool`] with an explicit busy timeout (tests that must not wait 20 s for a lock).
pub async fn open_pool_with_busy(
    path: &Path,
    max_connections: u32,
    busy: Duration,
) -> Result<SqlitePool> {
    // Switching an existing store to WAL needs a moment with no other connection open (an
    // older binary may still be running during an update): wait for it, bounded.
    let opts = connect_options_with(path, busy);
    let mut last = None;
    for attempt in 0..RETRY_ATTEMPTS {
        match crate::db_trace::install(
            SqlitePoolOptions::new()
                .max_connections(max_connections)
                // a task waits for a free connection as long as the statements holding them may
                // wait (db_busy.rs), not for the default 30 s
                .acquire_timeout(busy * crate::db_busy::HARD_CAP_FACTOR),
            max_connections,
        )
        .connect_with(opts.clone())
        .await
        {
            Ok(pool) => {
                warn_unless_wal(&pool, path).await;
                return Ok(pool);
            }
            Err(e) if is_busy(&e) => {
                last = Some(e);
                tokio::time::sleep(backoff(attempt)).await;
            }
            Err(e) => {
                return Err(Error::Config(describe(
                    &format!("open the configuration store {}", path.display()),
                    &e,
                )))
            }
        }
    }
    Err(Error::Config(describe(
        &format!("open the configuration store {}", path.display()),
        &last.expect("at least one attempt"),
    )))
}

/// ONE extra connection to the store file with the shared options (a second process' view in tests,
/// `PRAGMA data_version` watchers). Not for production code paths: use `ConfigStore`.
pub async fn connect_one(path: &Path) -> std::result::Result<sqlx::SqliteConnection, sqlx::Error> {
    use sqlx::Connection;
    let mut c = sqlx::SqliteConnection::connect_with(&connect_options(path)).await?;
    crate::db_busy::install(&mut c).await?;
    Ok(c)
}

/// Notices that the store file was committed to by anyone (another process, or another connection of
/// this one), through `PRAGMA data_version` on ONE connection of its own that is not part of the pool.
/// A poller that re-reads its configuration every second asks this first and keeps its copy while
/// nothing changed: no pool connection is taken, and nothing is read, on a quiet box.
#[derive(Default)]
pub struct ChangeWatch {
    conn: Option<sqlx::SqliteConnection>,
    last: Option<i64>,
}

impl ChangeWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// True when the store may have changed since the last call (also the first call, an in-memory
    /// store and any error: when in doubt, read again).
    pub async fn changed(&mut self, path: &Path) -> bool {
        if path.as_os_str() == ":memory:" {
            return true;
        }
        if self.conn.is_none() {
            self.conn = connect_one(path).await.ok();
            self.last = None;
        }
        let Some(c) = self.conn.as_mut() else {
            return true;
        };
        match sqlx::query_scalar::<_, i64>("PRAGMA data_version")
            .fetch_one(c)
            .await
        {
            Ok(v) => {
                let same = self.last == Some(v);
                self.last = Some(v);
                !same
            }
            Err(_) => {
                self.conn = None;
                self.last = None;
                true
            }
        }
    }
}

/// A private in-memory store (tests, dry runs): one connection, every connection to `:memory:`
/// would be a separate database.
pub async fn open_memory_pool() -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")
        .map_err(|e| Error::Config(format!("sqlite options: {e}")))?
        .foreign_keys(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .map_err(|e| Error::Config(describe("open in-memory store", &e)))
}

/// WAL needs shared memory (`-shm`) the file system can map; a flash file system that cannot
/// leaves SQLite in the rollback journal. It still works (slower under contention): say so once.
async fn warn_unless_wal(pool: &SqlitePool, path: &Path) {
    if let Ok(row) = sqlx::query_scalar::<_, String>("PRAGMA journal_mode")
        .fetch_one(pool)
        .await
    {
        if !row.eq_ignore_ascii_case("wal") {
            tracing::warn!(
                "config store {} is in journal mode {row}, not WAL: writers will block readers",
                path.display()
            );
        }
    }
}

fn backoff(attempt: u32) -> Duration {
    // 150 ms, 400 ms, 1 s ... plus a little jitter so two retrying processes do not move in step
    let base = 150u64 * 3u64.pow(attempt.min(4)) / 2;
    let jitter = (std::process::id() as u64 * 7 + attempt as u64 * 13) % 90;
    Duration::from_millis(base + jitter)
}

/// SQLITE_BUSY (5), SQLITE_LOCKED (6) and their extended codes (BUSY_RECOVERY 261, BUSY_SNAPSHOT
/// 517, BUSY_TIMEOUT 773, LOCKED_SHAREDCACHE 262, ...): the primary code is the low byte.
pub fn is_busy(e: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(d) = e {
        if let Some(code) = d.code().and_then(|c| c.parse::<i64>().ok()) {
            return matches!(code & 0xff, 5 | 6);
        }
        let m = d.message();
        return m.contains("database is locked") || m.contains("database table is locked");
    }
    matches!(e, sqlx::Error::PoolTimedOut)
}

/// Begin a WRITE transaction: `BEGIN IMMEDIATE`, retried (bounded) while the store is busy.
/// Use this for every transaction that writes, and keep it to SQL (no apply, no network call).
pub async fn begin_write(
    pool: &SqlitePool,
) -> std::result::Result<Transaction<'static, Sqlite>, sqlx::Error> {
    let mut attempt = 0;
    loop {
        match pool.begin_with("BEGIN IMMEDIATE").await {
            Err(e) if is_busy(&e) && attempt + 1 < RETRY_ATTEMPTS => {
                tokio::time::sleep(backoff(attempt)).await;
                attempt += 1;
            }
            r => return r,
        }
    }
}

/// `pool.begin_write()` at every site that used `pool.begin()`.
pub trait PoolWriteExt {
    fn begin_write(
        &self,
    ) -> impl Future<Output = std::result::Result<Transaction<'static, Sqlite>, sqlx::Error>> + Send;
}

impl PoolWriteExt for SqlitePool {
    fn begin_write(
        &self,
    ) -> impl Future<Output = std::result::Result<Transaction<'static, Sqlite>, sqlx::Error>> + Send
    {
        begin_write(self)
    }
}

/// A read transaction: one consistent snapshot of several tables (WAL: never blocks a writer
/// and is never blocked by one). Hold it only across SQL, never across an apply or a network call.
pub async fn begin_read(
    pool: &SqlitePool,
) -> std::result::Result<Transaction<'static, Sqlite>, sqlx::Error> {
    pool.begin().await
}

/// Run `op` again (up to [`RETRY_ATTEMPTS`] times, with a short growing pause) while it fails
/// because the store is busy. `op` must be safe to repeat: one write transaction that rolled back,
/// or reads. Any other error, and the last busy one, is returned as it is.
pub async fn retry_busy<T, F, Fut>(mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut attempt = 0;
    loop {
        match op().await {
            Err(Error::Config(m))
                if patronus_core::error::is_store_busy(&m) && attempt + 1 < RETRY_ATTEMPTS =>
            {
                tokio::time::sleep(backoff(attempt)).await;
                attempt += 1;
            }
            r => return r,
        }
    }
}

/// How long `patronus apply` / applyd keep retrying an applier that met a busy store:
/// `PATRONUS_STORE_LOCK_WAIT_SECS` (the same patience the CLI has when it opens the store), default 60 s.
pub fn apply_patience() -> Duration {
    Duration::from_secs(
        std::env::var("PATRONUS_STORE_LOCK_WAIT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(60),
    )
}

/// [`retry_busy`] for as long as `patience` lasts instead of a fixed number of attempts (pauses grow
/// to 2 s): a boot-time apply must not give up on a store another process holds for a minute.
pub async fn retry_busy_for<T, F, Fut>(patience: Duration, mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let start = std::time::Instant::now();
    let mut attempt = 0;
    loop {
        match op().await {
            Err(Error::Config(m))
                if patronus_core::error::is_store_busy(&m) && start.elapsed() < patience =>
            {
                tokio::time::sleep(backoff(attempt).min(Duration::from_secs(2))).await;
                attempt += 1;
            }
            r => return r,
        }
    }
}

/// The error text for a failed store operation: what failed, and when the store was only busy or
/// the disk is the problem, what a person can do. Every `db_err` helper in the workspace goes
/// through this, so the wording is the same in the web UI, the CLI and the logs.
pub fn describe(what: &str, e: &sqlx::Error) -> String {
    if is_busy(e) {
        return format!(
            "{}: {what} could not finish because another change was still being saved and this device's storage is slow right now. Nothing was changed. Wait a few seconds and try again",
            patronus_core::error::STORE_BUSY_PHRASE
        );
    }
    if let sqlx::Error::Database(d) = e {
        let primary = d
            .code()
            .and_then(|c| c.parse::<i64>().ok())
            .map(|c| c & 0xff);
        let hint = match primary {
            Some(8) => Some("the configuration store file is read-only (check the owner and mode of /var/lib/patronus)"),
            Some(13) => Some("the disk is full (free some space, then try again)"),
            Some(10) => Some("the storage reported a read/write error (check the disk)"),
            Some(11) | Some(26) => Some("the configuration store file is damaged (restore a backup)"),
            _ => None,
        };
        if let Some(h) = hint {
            return format!("{what}: {h} [{e}]");
        }
    }
    format!("{what}: {e}")
}

/// [`describe`] for an error that is only known as text (a generic `Display`).
pub fn describe_text(what: &str, e: &dyn std::fmt::Display) -> String {
    let raw = e.to_string();
    if patronus_core::error::is_store_busy(&raw) {
        return format!(
            "{}: {what} could not finish because another change was still being saved and this device's storage is slow right now. Nothing was changed. Wait a few seconds and try again",
            patronus_core::error::STORE_BUSY_PHRASE
        );
    }
    format!("{what}: {raw}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn change_watch_sees_a_commit_of_another_connection_and_is_quiet_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.db");
        let pool = open_pool(&path, 2).await.unwrap();
        sqlx::query("CREATE TABLE t(v INTEGER)")
            .execute(&pool)
            .await
            .unwrap();
        let mut w = ChangeWatch::new();
        assert!(w.changed(&path).await, "the first call always reads");
        assert!(!w.changed(&path).await, "nothing was committed");
        assert!(!w.changed(&path).await);
        sqlx::query("INSERT INTO t VALUES (1)")
            .execute(&pool)
            .await
            .unwrap();
        assert!(w.changed(&path).await, "a commit through the pool is seen");
        assert!(!w.changed(&path).await);
        assert!(ChangeWatch::new().changed(Path::new(":memory:")).await);
    }

    #[tokio::test]
    async fn memory_pool_and_begin_write_work() {
        let pool = open_memory_pool().await.unwrap();
        sqlx::query("CREATE TABLE t(v INTEGER)")
            .execute(&pool)
            .await
            .unwrap();
        let mut tx = begin_write(&pool).await.unwrap();
        sqlx::query("INSERT INTO t VALUES (1)")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn file_store_is_wal_with_full_sync_and_long_busy_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open_pool(&dir.path().join("c.db"), 2).await.unwrap();
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&pool)
            .await
            .unwrap();
        let sync: i64 = sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(mode, "wal");
        assert_eq!(
            sync, 2,
            "synchronous=FULL: a saved change survives a power cut"
        );
        // the wait for a lock is db_busy's handler (stall time = busy_timeout()); see store_busy_progress.rs
    }

    /// The deadlock-avoidance failure: a deferred transaction that read and then writes fails at
    /// once when another writer committed in between. `begin_write` cannot be in that state.
    #[tokio::test]
    async fn deferred_upgrade_fails_but_begin_write_waits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.db");
        let a = open_pool(&path, 2).await.unwrap();
        sqlx::query("CREATE TABLE t(v INTEGER)")
            .execute(&a)
            .await
            .unwrap();
        // deferred: read, another connection writes, then write -> BUSY_SNAPSHOT at once
        let mut tx = a.begin().await.unwrap();
        let _: i64 = sqlx::query_scalar("SELECT count(*) FROM t")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO t VALUES (1)")
            .execute(&a)
            .await
            .unwrap();
        let err = sqlx::query("INSERT INTO t VALUES (2)")
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(is_busy(&err), "{err}");
        drop(tx);
        // the same shape through begin_write never sees a stale snapshot
        let mut tx = begin_write(&a).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM t")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO t VALUES (3)")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn describe_names_busy_in_plain_words_and_is_recognised() {
        let e = sqlx::Error::PoolTimedOut;
        let t = describe("save the setting", &e);
        assert!(patronus_core::error::is_store_busy(&t), "{t}");
        assert!(
            t.contains("Nothing was changed") && t.contains("try again"),
            "{t}"
        );
        assert!(!t.contains("code: 5"), "no raw SQLite jargon: {t}");
    }

    #[tokio::test]
    async fn retry_busy_for_keeps_trying_for_the_patience_then_gives_up() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        let n = AtomicU32::new(0);
        let r: Result<u32> = retry_busy_for(Duration::from_millis(1500), || async {
            if n.fetch_add(1, SeqCst) < 4 {
                Err(Error::Config(describe("x", &sqlx::Error::PoolTimedOut)))
            } else {
                Ok(9)
            }
        })
        .await;
        assert_eq!(
            r.unwrap(),
            9,
            "more attempts than retry_busy's 3, inside the patience"
        );
        let t = std::time::Instant::now();
        let r: Result<u32> = retry_busy_for(Duration::from_millis(300), || async {
            Err(Error::Config(describe("x", &sqlx::Error::PoolTimedOut)))
        })
        .await;
        assert!(r.is_err());
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn retry_busy_retries_only_busy_and_is_bounded() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        let n = AtomicU32::new(0);
        let r: Result<u32> = retry_busy(|| async {
            if n.fetch_add(1, SeqCst) < 1 {
                Err(Error::Config(describe("x", &sqlx::Error::PoolTimedOut)))
            } else {
                Ok(7)
            }
        })
        .await;
        assert_eq!(r.unwrap(), 7);
        let n = AtomicU32::new(0);
        let r: Result<u32> = retry_busy(|| async {
            n.fetch_add(1, SeqCst);
            Err(Error::Config(describe("x", &sqlx::Error::PoolTimedOut)))
        })
        .await;
        assert!(r.is_err());
        assert_eq!(n.load(SeqCst), RETRY_ATTEMPTS);
        let n = AtomicU32::new(0);
        let r: Result<u32> = retry_busy(|| async {
            n.fetch_add(1, SeqCst);
            Err(Error::Config("constraint failed".into()))
        })
        .await;
        assert!(r.is_err());
        assert_eq!(n.load(SeqCst), 1, "a real error is not retried");
    }
}
