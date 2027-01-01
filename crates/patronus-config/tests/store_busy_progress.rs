//! A write waits as long as the others make progress, gives up when nothing moves, and an audit
//! entry is never dropped (rust-ci run 71788, store_contention.rs). See `src/db_busy.rs`.
//!
//! `PATRONUS_DB_BUSY_TIMEOUT_MS` is the stall time here: 1.5 s instead of 20 s, so the tests do
//! not need to wait long; what they check is that the wait is NOT a stopwatch.

use patronus_config::db::{self, PoolWriteExt};
use patronus_config::ConfigStore;
use std::time::{Duration, Instant};

const STALL_MS: u64 = 1500;

/// The test database lives in /dev/shm when there is one: no fsync wait on a busy disk, so a stall
/// here is a stall of the code, not of the machine (rust-ci run 73998: a saturated disk, 400 ms
/// with no commit at all).
fn test_dir() -> tempfile::TempDir {
    if std::path::Path::new("/dev/shm").is_dir() {
        if let Ok(d) = tempfile::tempdir_in("/dev/shm") {
            return d;
        }
    }
    tempfile::tempdir().unwrap()
}

fn short_stall() {
    std::env::set_var("PATRONUS_DB_BUSY_TIMEOUT_MS", STALL_MS.to_string());
}

/// One round of the "others keep committing" case. The holder counts its commits and notes when
/// the last one happened; the answer says whether the waiter got in, and if it did not, whether
/// commits really went on during the last stall time before it gave up.
struct Round {
    waiter_ok: Result<(), String>,
    /// milliseconds between the holder's last commit and the moment the waiter gave up
    last_commit_before_give_up_ms: Option<u64>,
    commits: u64,
}

async fn round() -> Round {
    let dir = test_dir();
    let path = dir.path().join("c.db");
    let busy_one = db::open_pool(&path, 1).await.unwrap();
    sqlx::query("CREATE TABLE t(v INTEGER)")
        .execute(&busy_one)
        .await
        .unwrap();
    let waiter = db::open_pool(&path, 1).await.unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let t0 = Instant::now();
    let commits = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    // when the last commit happened, in ms since t0, plus 1 (0 = none yet)
    let last_ms = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    // the holder: commits back to back, so the lock is hardly ever free, for 4 stall times
    let (s2, c2, l2) = (stop.clone(), commits.clone(), last_ms.clone());
    let holder = tokio::spawn(async move {
        while t0.elapsed() < Duration::from_millis(STALL_MS * 4)
            && !s2.load(std::sync::atomic::Ordering::SeqCst)
        {
            let mut tx = busy_one.begin_write().await.unwrap();
            sqlx::query("INSERT INTO t VALUES (1)")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            c2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            l2.store(
                t0.elapsed().as_millis() as u64 + 1,
                std::sync::atomic::Ordering::SeqCst,
            );
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r = sqlx::query("INSERT INTO t VALUES (2)")
        .execute(&waiter)
        .await;
    let gave_up_ms = t0.elapsed().as_millis() as u64;
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    holder.await.unwrap();
    let last = last_ms.load(std::sync::atomic::Ordering::SeqCst);
    Round {
        waiter_ok: r.map(|_| ()).map_err(|e| e.to_string()),
        last_commit_before_give_up_ms: if last == 0 {
            None
        } else {
            Some(gave_up_ms.saturating_sub(last - 1))
        },
        commits: commits.load(std::sync::atomic::Ordering::SeqCst),
    }
}

/// Another process commits all the time for several stall times: a waiting statement must not give
/// up while that goes on, and must get in when it ends.
///
/// The failure is a STATE, not luck: the waiter gave up although the holder committed during the
/// last stall time before that. When the holder itself made no commit in that time (the machine
/// stood still), nothing was being waited for and the case is repeated, at most 3 times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_waits_while_the_others_keep_committing() {
    short_stall();
    for attempt in 1..=3 {
        let r = round().await;
        let e = match r.waiter_ok {
            Ok(()) => return,
            Err(e) => e,
        };
        let progressed = matches!(r.last_commit_before_give_up_ms, Some(ms) if ms < STALL_MS);
        assert!(
            !progressed,
            "the write gave up ({e}) although the holder committed {} ms before (of {} commits): it must wait while the others keep committing",
            r.last_commit_before_give_up_ms.unwrap(),
            r.commits
        );
        eprintln!(
            "attempt {attempt}: the holder itself made no commit in the last {STALL_MS} ms before the waiter gave up ({} commits in all, last {:?} ms before): the machine stood still, repeating the case",
            r.commits, r.last_commit_before_give_up_ms
        );
    }
    panic!("the holder stalled in all 3 attempts: no verdict possible (the machine is too loaded)");
}

/// Nobody moves (a holder that does nothing): the wait ends after about the stall time, with the
/// words, not forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_gives_up_when_nothing_moves() {
    short_stall();
    let dir = test_dir();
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
    let dir = test_dir();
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
