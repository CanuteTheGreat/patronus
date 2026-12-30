//! Schema migrations for the config store.
//!
//! Every `migrations/NNNN_<lane>_<description>.sql` file is compiled in by
//! `build.rs` and applied once, in version order, inside its own
//! transaction; applied versions are recorded in `schema_migrations`.
//! Lanes own disjoint version ranges (see [`LANE_RANGES`]) so migrations
//! written in parallel never collide.

use patronus_core::{Error, Result};
use sqlx::sqlite::SqlitePool;
use sqlx::Row;

/// One schema migration.
#[derive(Debug)]
pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

/// Migration number range owned by each lane (inclusive). A migration
/// outside its lane's range fails the `lane_ranges_are_respected` test.
pub const LANE_RANGES: &[(&str, u32, u32)] = &[
    ("a", 1, 99),      // foundation: store, sysctl, revisions
    ("b", 100, 199),   // firewall & NAT
    ("c", 200, 299),   // interfaces & L2
    ("d", 300, 399),   // LAN services (DHCP/DNS/NTP/DDNS)
    ("e", 400, 499),   // WAN & routing
    ("f", 500, 599),   // VPN
    ("g", 600, 699),   // data-plane HA
    ("h", 700, 799),   // system/admin (users, backups, certs)
    ("i", 800, 899),   // observability & diagnostics
    ("j", 900, 999),   // security services & shaping
    ("k", 1000, 1099), // SD-WAN
    ("m", 1100, 1199), // differentiators (eBPF, AI, GitOps, plugins)
    ("n", 1200, 1299), // stub-elimination pass: RBAC, backups, PD, proxy, OpenVPN, VRF
    ("s", 1300, 1399), // device segmentation: groups, devices, isolation, Wi-Fi credentials, DNS/time policy
    ("t", 1400, 1499), // guest network: vouchers (settings live in lan_settings)
    ("u", 1500, 1599), // reverse proxy / load balancer: frontends, backends, servers, rules
    ("v", 1600, 1699), // hardware + monitoring: S.M.A.R.T., UPS, dashboard layout, monitoring agents
    ("y", 2000, 2099), // certificate manager + ACME: CAs, certificates, CSRs, uses, accounts, DNS providers
];

/// Whether `version` is recorded in `schema_migrations`, read inside the caller's transaction.
async fn is_applied(conn: &mut sqlx::SqliteConnection, version: u32) -> Result<bool> {
    let count: i64 = sqlx::query("SELECT count(*) FROM schema_migrations WHERE version = ?")
        .bind(version as i64)
        .fetch_one(conn)
        .await
        .map_err(|e| Error::Config(format!("recheck migration {version}: {e}")))?
        .get(0);
    Ok(count > 0)
}

/// Apply every migration that has not been applied yet. Returns the
/// versions applied by this call.
///
/// Several processes opening one fresh store at the same moment (applyd, web and the CLI after
/// a first boot or a factory reset) is normal, and on slow flash the first one needs seconds. So:
///
/// * everything pending is applied in ONE write transaction (one commit, a handful of fsyncs,
///   instead of one commit per migration: a fresh store has dozens of them, and on a busy disk
///   each commit took seconds and let the other openers starve between two of them);
/// * the others wait for that transaction for as long as [`crate::db::apply_patience`]
///   (`PATRONUS_STORE_LOCK_WAIT_SECS`, 60 s), not for one busy timeout, and then find nothing left
///   to do;
/// * if the store is still held after that, the error says what happened and what to do.
pub async fn run(pool: &SqlitePool) -> Result<Vec<u32>> {
    run_waiting(pool, crate::db::apply_patience()).await
}

/// [`run`] with an explicit patience.
async fn run_waiting(pool: &SqlitePool, patience: std::time::Duration) -> Result<Vec<u32>> {
    let start = std::time::Instant::now();
    let mut attempt = 0u32;
    loop {
        match run_once(pool).await {
            Err(Error::Config(m)) if patronus_core::error::is_store_busy(&m) => {
                if start.elapsed() >= patience {
                    return Err(Error::Config(format!(
                        "{}: another process (patronus-web, applyd or the command line) has had the configuration store locked for {} s while it prepared the store, and this device's storage may be very slow. Nothing was changed. Check that no other patronus process is stuck, then try again (the wait can be raised with PATRONUS_STORE_LOCK_WAIT_SECS)",
                        patronus_core::error::STORE_BUSY_PHRASE,
                        start.elapsed().as_secs()
                    )));
                }
                if attempt == 0 {
                    tracing::info!(
                        "another process is preparing the configuration store; waiting for it (up to {} s)",
                        patience.as_secs()
                    );
                }
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(
                    (100 * u64::from(attempt)).min(1000),
                ))
                .await;
            }
            r => return r,
        }
    }
}

/// One attempt of [`run`]; safe to repeat (it commits everything or nothing).
async fn run_once(pool: &SqlitePool) -> Result<Vec<u32>> {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version INTEGER PRIMARY KEY,
             name TEXT NOT NULL,
             applied_at INTEGER NOT NULL
         )",
    )
    .execute(pool)
    .await
    .map_err(|e| Error::Config(crate::db::describe("create schema_migrations", &e)))?;

    let applied: Vec<u32> = sqlx::query("SELECT version FROM schema_migrations")
        .fetch_all(pool)
        .await
        .map_err(|e| Error::Config(crate::db::describe("read schema_migrations", &e)))?
        .iter()
        .map(|r| r.get::<i64, _>(0) as u32)
        .collect();
    if MIGRATIONS.iter().all(|m| applied.contains(&m.version)) {
        return Ok(Vec::new());
    }

    // BEGIN IMMEDIATE takes the write lock up front, so a second process
    // opening the same fresh store (web + applyd + CLI after a factory
    // reset) waits here instead of racing to INSERT the same version
    // ("UNIQUE constraint failed: schema_migrations.version").
    let mut tx = crate::db::begin_write(pool)
        .await
        .map_err(|e| Error::Config(crate::db::describe("begin migration", &e)))?;
    let mut done = Vec::new();
    for m in MIGRATIONS {
        if is_applied(&mut tx, m.version).await? {
            // applied before, or by another process while we waited for the lock
            continue;
        }
        sqlx::raw_sql(m.sql).execute(&mut *tx).await.map_err(|e| {
            Error::Config(format!("migration {:04}_{} failed: {e}", m.version, m.name))
        })?;
        sqlx::query("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)")
            .bind(m.version as i64)
            .bind(m.name)
            .bind(chrono::Utc::now().timestamp())
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::Config(format!("record migration {}: {e}", m.version)))?;
        done.push(m.version);
    }
    tx.commit()
        .await
        .map_err(|e| Error::Config(crate::db::describe("commit migrations", &e)))?;
    for m in MIGRATIONS.iter().filter(|m| done.contains(&m.version)) {
        tracing::info!("applied config migration {:04}_{}", m.version, m.name);
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two processes opening one fresh store at once must both succeed (web
    /// and applyd after a console-menu factory reset used to crash with a
    /// UNIQUE constraint failure on schema_migrations.version).
    #[test]
    fn concurrent_first_open_does_not_race() {
        let dir = std::env::temp_dir().join(format!("pat-mig-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("config.db");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
        let mut threads = Vec::new();
        for _ in 0..6 {
            let db = db.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let pool = crate::db::open_pool(&db, 1).await.unwrap();
                    barrier.wait();
                    run(&pool).await
                })
            }));
        }
        let mut applied = 0;
        for t in threads {
            applied += t
                .join()
                .unwrap()
                .expect("migration run must not fail")
                .len();
        }
        assert_eq!(
            applied,
            MIGRATIONS.len(),
            "each migration applied exactly once"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The re-check under the write lock is what stops a process that waited for the lock from
    /// applying a migration another process already recorded (the race test above only hits it by
    /// timing), so pin both answers deterministically.
    #[tokio::test]
    async fn is_applied_reflects_schema_migrations() {
        let pool = crate::db::open_memory_pool().await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        assert!(!is_applied(&mut conn, 7).await.unwrap());
        sqlx::query("INSERT INTO schema_migrations VALUES (7, 'x', 0)")
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(is_applied(&mut conn, 7).await.unwrap());
        assert!(!is_applied(&mut conn, 8).await.unwrap());
    }

    /// A store another process keeps locked: the opener waits for the patience, then says so in
    /// words (who, how long, what to do) instead of SQLite's `(code: 5) database is locked`.
    #[tokio::test]
    async fn a_store_held_for_too_long_is_reported_in_words() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held.db");
        // the other process: holds the write lock
        let holder = crate::db::open_pool(&path, 1).await.unwrap();
        sqlx::query("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)")
            .execute(&holder)
            .await
            .unwrap();
        let mut tx = crate::db::begin_write(&holder).await.unwrap();
        sqlx::query("INSERT INTO schema_migrations VALUES (999999, 'other', 0)")
            .execute(&mut *tx)
            .await
            .unwrap();
        // this process: short busy timeout so the test does not need 20 s
        let pool = crate::db::open_pool_with_busy(&path, 1, std::time::Duration::from_millis(100))
            .await
            .unwrap();
        let t = std::time::Instant::now();
        let err = run_waiting(&pool, std::time::Duration::from_millis(800))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            t.elapsed() >= std::time::Duration::from_millis(800),
            "it waited: {err}"
        );
        assert!(
            err.contains(patronus_core::error::STORE_BUSY_PHRASE)
                && err.contains("Nothing was changed")
                && err.contains("PATRONUS_STORE_LOCK_WAIT_SECS"),
            "{err}"
        );
        assert!(!err.contains("code: 5"), "no raw SQLite jargon: {err}");
        // and when the other one lets go, the same open goes through
        tx.commit().await.unwrap();
        let done = run_waiting(&pool, std::time::Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(done.len(), MIGRATIONS.len());
    }

    #[test]
    fn lane_ranges_are_respected() {
        for m in MIGRATIONS {
            let lane = m.name.split('_').next().unwrap_or("");
            let range = LANE_RANGES
                .iter()
                .find(|(l, _, _)| *l == lane)
                .unwrap_or_else(|| {
                    panic!(
                        "migration {:04}_{}: unknown lane {lane:?}",
                        m.version, m.name
                    )
                });
            assert!(
                (range.1..=range.2).contains(&m.version),
                "migration {:04}_{} is outside lane {lane}'s range {}..={}",
                m.version,
                m.name,
                range.1,
                range.2
            );
        }
    }

    #[test]
    fn migrations_are_sorted_and_unique() {
        let v: Vec<u32> = MIGRATIONS.iter().map(|m| m.version).collect();
        let mut s = v.clone();
        s.sort();
        s.dedup();
        assert_eq!(v, s);
        assert!(v.contains(&1) && v.contains(&2));
    }
}
