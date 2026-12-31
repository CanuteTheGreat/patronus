//! The busy handler of every store connection: wait for the lock as long as the OTHERS GO ON
//! WORKING, give up only when nothing moves.
//!
//! SQLite's own `busy_timeout` is a stopwatch per statement. On a slow disk with several
//! processes writing, it is also unfair: a waiter polls, the holder commits and takes the lock again
//! at once, and one unlucky statement (an audit entry, a generation marker) runs out of its 20 s
//! although every other writer made progress all the time (store_contention.rs, rust-ci run
//! 71788: "Failed to write audit log ... the configuration store is busy"). Losing a write because
//! the others were busy is wrong; losing it because the store is stuck is the honest answer.
//!
//! The handler sleeps like SQLite's default one (1 ms growing to 100 ms) and, at every call, looks
//! at the store's files (`-wal`, the database, `-journal`: size and modification time). A commit
//! by anyone changes them. The wait ends with "busy" when
//!
//! * nothing changed for the stall time ([`crate::db::busy_timeout`], 20 s, or
//!   `PATRONUS_DB_BUSY_TIMEOUT_MS`): the holder is stuck, or
//! * the statement has waited for [`HARD_CAP_FACTOR`] times that (10 min): something is badly wrong
//!   even if it moves.
//!
//! The handler runs on the connection's own worker thread, so its small state is thread-local.

use libsqlite3_sys as ffi;
use sqlx::SqliteConnection;
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{c_int, c_void, CStr};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// The longest a statement waits in total, in multiples of the stall time.
pub const HARD_CAP_FACTOR: u32 = 30;

type Marker = [(u64, Option<SystemTime>); 3];

struct Cfg {
    files: [PathBuf; 3],
    stall: Duration,
}

thread_local! {
    static START: Cell<Option<Instant>> = const { Cell::new(None) };
    static MOVED: Cell<Option<Instant>> = const { Cell::new(None) };
    static LAST: Cell<Option<Marker>> = const { Cell::new(None) };
}

fn marker(c: &Cfg) -> Marker {
    let one = |p: &PathBuf| match std::fs::metadata(p) {
        Ok(m) => (m.len(), m.modified().ok()),
        Err(_) => (0, None),
    };
    [one(&c.files[0]), one(&c.files[1]), one(&c.files[2])]
}

/// SQLite's default back-off in ms (1, 2, 5, 10, 15, 20, 25, 25, 25, 50, 50, 100, 100 ...).
fn delay_ms(count: c_int) -> u64 {
    const D: [u64; 12] = [1, 2, 5, 10, 15, 20, 25, 25, 25, 50, 50, 100];
    D[(count.max(0) as usize).min(D.len() - 1)]
}

/// The decision, separated from the clock so a test can drive it: `waited` since the statement
/// began to wait, `still` since the store's files last changed.
pub fn keep_waiting(waited: Duration, still: Duration, stall: Duration) -> bool {
    still < stall && waited < stall * HARD_CAP_FACTOR
}

extern "C" fn busy(ctx: *mut c_void, count: c_int) -> c_int {
    // SAFETY: `ctx` is the `&'static Cfg` leaked by `install`.
    let cfg: &Cfg = unsafe { &*(ctx as *const Cfg) };
    let now = Instant::now();
    if count == 0 || START.with(|s| s.get()).is_none() {
        START.with(|s| s.set(Some(now)));
        MOVED.with(|s| s.set(Some(now)));
        LAST.with(|s| s.set(Some(marker(cfg))));
    }
    std::thread::sleep(Duration::from_millis(delay_ms(count)));
    let m = marker(cfg);
    if LAST.with(|l| l.get()) != Some(m) {
        LAST.with(|l| l.set(Some(m)));
        MOVED.with(|s| s.set(Some(Instant::now())));
    }
    let start = START.with(|s| s.get()).unwrap_or(now);
    let moved = MOVED.with(|s| s.get()).unwrap_or(now);
    c_int::from(keep_waiting(start.elapsed(), moved.elapsed(), cfg.stall))
}

fn cfg_for(path: &str, stall: Duration) -> &'static Cfg {
    static CACHE: OnceLock<Mutex<HashMap<String, &'static Cfg>>> = OnceLock::new();
    let mut m = CACHE.get_or_init(Default::default).lock().unwrap();
    let key = format!("{path}|{}", stall.as_millis());
    m.entry(key).or_insert_with(|| {
        Box::leak(Box::new(Cfg {
            files: [
                PathBuf::from(format!("{path}-wal")),
                PathBuf::from(path),
                PathBuf::from(format!("{path}-journal")),
            ],
            stall,
        }))
    })
}

/// Put the handler on a freshly opened connection (not on `:memory:`, which has no other process).
///
/// The stall time is the busy timeout the connection was opened with (read back from it), so a
/// caller that asks for a short patience (`open_pool_with_busy`, `PATRONUS_DB_BUSY_TIMEOUT_MS`) gets it.
pub async fn install(conn: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    let ms: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(&mut *conn)
        .await?;
    if ms <= 0 {
        return Ok(());
    }
    let stall = Duration::from_millis(ms as u64);
    let mut h = conn.lock_handle().await?;
    let db = h.as_raw_handle().as_ptr();
    // SAFETY: `db` is the live handle of this connection, locked for the call; the file name
    // pointer is valid until the next call on the handle and is copied at once.
    let path = unsafe {
        let p = ffi::sqlite3_db_filename(db, c"main".as_ptr());
        if p.is_null() {
            return Ok(());
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    };
    if path.is_empty() {
        return Ok(());
    }
    let cfg = cfg_for(&path, stall);
    // SAFETY: the handler and its context ('static) outlive the connection.
    unsafe {
        ffi::sqlite3_busy_handler(db, Some(busy), cfg as *const Cfg as *mut c_void);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_while_the_store_moves_and_gives_up_when_it_stands_still() {
        let stall = Duration::from_secs(20);
        // 5 minutes in, but the files changed a second ago: the others work on, keep waiting
        assert!(keep_waiting(
            Duration::from_secs(300),
            Duration::from_secs(1),
            stall
        ));
        // nothing changed for the stall time: stuck
        assert!(!keep_waiting(
            Duration::from_secs(25),
            Duration::from_secs(20),
            stall
        ));
        // moves for ever, but far too long
        assert!(!keep_waiting(
            stall * HARD_CAP_FACTOR,
            Duration::from_secs(1),
            stall
        ));
        assert_eq!(delay_ms(0), 1);
        assert_eq!(delay_ms(50), 100);
    }
}
