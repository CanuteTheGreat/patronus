//! Who holds the store's pool connections (off by default).
//!
//! `PATRONUS_DB_TRACE=1` makes every pool connection leave a trace: when it is handed out the
//! caller's async stack is captured (the first `patronus_*` frames, so the handler or applier that
//! asked), and when it comes back the hold time is logged at `info` (target `patronus::dbtrace`) if
//! it is at least `PATRONUS_DB_TRACE_MIN_MS` (default 50). A watchdog logs the full list of holders
//! (caller, age) at `warn` whenever every connection is out, which is the moment a request waits in
//! `pool::acquire`. sqlx's own "acquire slow" warning is lowered to 250 ms so the two meet in one log.
//!
//! Cost when off: nothing is installed. When on: one backtrace per acquire (debug use only).

use sqlx::sqlite::SqlitePoolOptions as Opts; // lint-store-open: allow (hooks only)
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

struct Holder {
    since: Instant,
    caller: String,
}

fn held() -> &'static Mutex<HashMap<usize, Holder>> {
    static H: OnceLock<Mutex<HashMap<usize, Holder>>> = OnceLock::new();
    H.get_or_init(Default::default)
}

pub fn enabled() -> bool {
    std::env::var("PATRONUS_DB_TRACE").is_ok_and(|v| !matches!(v.trim(), "" | "0" | "false" | "no"))
}

fn min_hold() -> Duration {
    let ms = std::env::var("PATRONUS_DB_TRACE_MIN_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(50);
    Duration::from_millis(ms)
}

/// The caller, from the async stack: the first source locations (`file.rs:line`) of our own crates
/// outside this module and the pool plumbing (the symbol names of nested futures are unreadable).
fn caller() -> String {
    let bt = std::backtrace::Backtrace::force_capture().to_string();
    let mut out: Vec<String> = Vec::new();
    for line in bt.lines() {
        let Some(at) = line.trim().strip_prefix("at ") else {
            continue;
        };
        let Some(i) = at.find("crates/") else {
            continue;
        };
        let loc = &at[i + 7..];
        let loc = loc.rsplit_once(':').map_or(loc, |(l, _)| l); // drop the column
        if loc.contains("db_trace.rs") || loc.contains("patronus-config/src/db.rs") {
            continue;
        }
        let loc = loc.replacen("/src/", ":", 1);
        if !out.contains(&loc) {
            out.push(loc);
        }
        if out.len() == 4 {
            break;
        }
    }
    if out.is_empty() {
        format!(
            "(no patronus frame; task {:?})",
            tokio::task::try_id().map(|i| i.to_string())
        )
    } else {
        out.join(" < ")
    }
}

async fn key_of(c: &mut sqlx::sqlite::SqliteConnection) -> usize {
    match c.lock_handle().await {
        Ok(mut h) => h.as_raw_handle().as_ptr() as usize,
        Err(_) => 0,
    }
}

fn take(key: usize) {
    let c = caller();
    held().lock().unwrap().insert(
        key,
        Holder {
            since: Instant::now(),
            caller: c,
        },
    );
}

/// Install the hooks on `opts` when tracing is enabled; otherwise return it unchanged.
pub fn install(opts: Opts, max_connections: u32) -> Opts {
    if !enabled() {
        return opts;
    }
    spawn_watchdog(max_connections as usize);
    opts.acquire_slow_threshold(Duration::from_millis(250))
        .after_connect(|c, _| {
            Box::pin(async move {
                take(key_of(c).await);
                Ok(())
            })
        })
        .before_acquire(|c, _| {
            Box::pin(async move {
                take(key_of(c).await);
                Ok(true)
            })
        })
        .after_release(|c, _| {
            Box::pin(async move {
                let key = key_of(c).await;
                let h = held().lock().unwrap().remove(&key);
                if let Some(h) = h {
                    let d = h.since.elapsed();
                    if d >= min_hold() {
                        tracing::info!(target: "patronus::dbtrace", hold_ms = d.as_millis() as u64, caller = %h.caller, "pool connection returned");
                    }
                }
                Ok(true)
            })
        })
}

fn spawn_watchdog(max: usize) {
    static ONCE: OnceLock<()> = OnceLock::new();
    if ONCE.set(()).is_err() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    rt.spawn(async move {
        let mut last = Instant::now() - Duration::from_secs(10);
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let list = {
                let g = held().lock().unwrap();
                if g.len() < max || last.elapsed() < Duration::from_secs(1) {
                    continue;
                }
                let mut v: Vec<_> = g
                    .values()
                    .map(|h| (h.since.elapsed(), h.caller.clone()))
                    .collect();
                v.sort_by_key(|x| std::cmp::Reverse(x.0));
                v
            };
            last = Instant::now();
            let text: Vec<String> = list
                .iter()
                .map(|(a, c)| format!("{} ms {}", a.as_millis(), c))
                .collect();
            tracing::warn!(target: "patronus::dbtrace", "all {max} pool connections are held: {}", text.join(" | "));
        }
    });
}
