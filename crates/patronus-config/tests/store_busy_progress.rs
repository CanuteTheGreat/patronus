//! A write waits as long as the others make progress, gives up when nothing moves, and an audit
//! entry is never dropped (rust-ci run 71788, store_contention.rs). See `src/db_busy.rs`.
//!
//! `PATRONUS_DB_BUSY_TIMEOUT_MS` is the stall time here: 400 ms instead of 20 s, so the tests do
//! not need to wait long; what they check is that the wait is NOT a stopwatch.

use patronus_config::db::{self, PoolWriteExt};
use patronus_config::ConfigStore;
use std::time::{Duration, Instant};

const STALL_MS: u64 = 400;

fn short_stall() {
    std::env::set_var("PATRONUS_DB_BUSY_TIMEOUT_MS", STALL_MS.to_string());
}

/// Another process commits all the time for several stall times: a waiting statement must not give
/// up while that goes on, and must get in when it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_waits_while_the_others_keep_committing() {
    short_stall();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.db");
    let busy_one = db::open_pool(&path, 1).await.unwrap();
    sqlx::query("CREATE TABLE t(v INTEGER)")
        .execute(&busy_one)
        .await
        .unwrap();
    let waiter = db::open_pool(&path, 1).await.unwrap();
    let (stop, stopped) = (
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    // the holder: commits back to back, so the lock is hardly ever free, for 4 stall times
    let (s2, d2) = (stop.clone(), stopped.clone());
    let holder = tokio::spawn(async move {
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(STALL_MS * 4)
            && !s2.load(std::sync::atomic::Ordering::SeqCst)
        {
            let mut tx = busy_one.begin_write().await.unwrap();
            sqlx::query("INSERT INTO t VALUES (1)")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        d2.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r = sqlx::query("INSERT INTO t VALUES (2)")
        .execute(&waiter)
        .await;
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    holder.await.unwrap();
    r.expect("a write must not give up while the others keep committing");
}

/// Nobody moves (a holder that does nothing): the wait ends after about the stall time, with the
/// words, not forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_gives_up_when_nothing_moves() {
    short_stall();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.db");
    let holder = db::open_pool(&path, 1).await.unwrap();
    sqlx::query("CREATE TABLE t(v INTEGER)")
        .execute(&holder)
        .await
        .unwrap();
    let _tx = holder.begin_write().await.unwrap(); // takes the lock and sits on it
    let waiter = db::open_pool(&path, 1).await.unwrap();
    let t = Instant::now();
    let e = sqlx::query("INSERT INTO t VALUES (2)")
        .execute(&waiter)
        .await
        .unwrap_err();
    assert!(db::is_busy(&e), "{e}");
    let waited = t.elapsed();
    assert!(
        waited >= Duration::from_millis(STALL_MS) && waited < Duration::from_millis(STALL_MS * 10),
        "gave up after {waited:?}"
    );
}

/// The store is stuck: an audit entry is kept next to it and written with the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_audit_entry_is_kept_when_the_store_is_stuck_and_written_later() {
    short_stall();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.db");
    let store = ConfigStore::open(&path).await.unwrap();
    let holder = db::open_pool(&path, 1).await.unwrap();
    let tx = holder.begin_write().await.unwrap();
    store
        .audit(
            "web",
            "stuck-save",
            "config",
            Some("k"),
            &serde_json::json!({"a": 1}),
        )
        .await
        .expect("kept, not lost");
    assert!(dir.path().join("config.db.audit-pending").exists());
    drop(tx); // the holder lets go
    store
        .audit(
            "web",
            "later-save",
            "config",
            None,
            &serde_json::Value::Null,
        )
        .await
        .unwrap();
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(store.pool().unwrap())
        .await
        .unwrap();
    assert_eq!(actions, vec!["stuck-save", "later-save"], "{actions:?}");
    assert!(!dir.path().join("config.db.audit-pending").exists());
}
