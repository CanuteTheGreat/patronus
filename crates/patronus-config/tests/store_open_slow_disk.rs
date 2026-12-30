//! Opening a fresh config store while the disk is slow (the "create schema_migrations: database is
//! locked" fault, rust-ci run 70583).
//!
//! At the first start of a router, `patronus applyd`, `patronus-web` and the command line open the
//! same, not yet existing, store within the same second. Each is its own process. On slow flash the
//! first one needs seconds for the migrations, and the others must WAIT for it and then go on, not
//! give up with `database is locked`.
//!
//! The test starts several processes (this test binary again, through `--ignored --exact`), holds
//! them at a start gate, releases them together and preloads `support/slowfsync.c`, which makes every
//! fsync take `SLOWFSYNC_MS` (default 150) milliseconds and counts them. Nothing here waits for a
//! fixed time: the parent waits for the processes to END, and a child that never ends is reported
//! after the store's own bounded patience, not by a stopwatch of the test.
//!
//! Also pinned: a fresh open costs a handful of fsyncs, not one commit per migration (70 of them),
//! because the cost of the first open on slow flash is `fsyncs x fsync time`.

use patronus_config::ConfigStore;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const DB: &str = "PAT_OPEN_DB";
const GATE: &str = "PAT_OPEN_GATE";

/// What a fresh open may cost in fsyncs for ONE process: the file, the WAL switch, one migration
/// commit, a few housekeeping calls. One commit per migration was ~70 and more.
const FSYNC_BUDGET: u64 = 16;

fn build_shim(dir: &Path) -> Option<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/slowfsync.c");
    let out = dir.join("slowfsync.so");
    Command::new("cc")
        .args(["-shared", "-fPIC", "-O1", "-o"])
        .arg(&out)
        .arg(&src)
        .arg("-ldl")
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        .then_some(out)
}

/// The body of one process: wait at the gate, open the store, say how it went.
#[tokio::test]
#[ignore = "child process of concurrent_processes_open_a_fresh_store_on_a_slow_disk"]
async fn open_worker() {
    let Ok(db) = std::env::var(DB) else {
        return;
    };
    let gate = PathBuf::from(std::env::var(GATE).unwrap());
    println!("READY");
    while !gate.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let t = std::time::Instant::now();
    match ConfigStore::open(&db).await {
        Ok(_) => println!("OPENED secs={:.1}", t.elapsed().as_secs_f64()),
        Err(e) => println!("FAILED {e}"),
    }
}

struct Child {
    child: std::process::Child,
    log: PathBuf,
}

fn spawn(db: &Path, gate: &Path, shim: &Path, dir: &Path, n: usize) -> Child {
    let log = dir.join(format!("fsync-{n}.log"));
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "open_worker",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(DB, db)
        .env(GATE, gate)
        .env("LD_PRELOAD", shim)
        .env(
            "SLOWFSYNC_MS",
            std::env::var("SLOWFSYNC_MS").unwrap_or_else(|_| "150".into()),
        )
        .env("SLOWFSYNC_LOG", &log)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Child { child, log }
}

fn fsyncs(log: &Path) -> u64 {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("fsyncs="))
        .filter_map(|l| l.split_whitespace().next()?.parse::<u64>().ok())
        .sum()
}

fn open_in_processes(count: usize) -> (Vec<String>, Vec<u64>, PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let Some(shim) = build_shim(dir.path()) else {
        panic!("no C compiler (cc) to build the slow-disk shim: install build-essential");
    };
    let db = dir.path().join("fresh").join("config.db");
    let gate = dir.path().join("go");
    let mut kids: Vec<Child> = (0..count)
        .map(|n| spawn(&db, &gate, &shim, dir.path(), n))
        .collect();
    // every process is at the gate (it said READY) before any of them goes
    let mut readers: Vec<_> = kids
        .iter_mut()
        .map(|k| std::io::BufReader::new(k.child.stdout.take().unwrap()))
        .collect();
    for r in readers.iter_mut() {
        use std::io::BufRead;
        let mut line = String::new();
        loop {
            line.clear();
            assert!(r.read_line(&mut line).unwrap() > 0, "a child died early");
            if line.trim().ends_with("READY") {
                break;
            }
        }
    }
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    std::fs::write(&gate, b"go").unwrap();
    let mut results = Vec::new();
    for (k, mut r) in kids.iter_mut().zip(readers) {
        use std::io::BufRead;
        let mut out = String::new();
        let mut line = String::new();
        while r.read_line(&mut line).unwrap() > 0 {
            if line.starts_with("OPENED") || line.starts_with("FAILED") {
                out = line.trim().to_string();
            }
            line.clear();
        }
        k.child.wait().unwrap();
        results.push(out);
    }
    let counts = kids.iter().map(|k| fsyncs(&k.log)).collect();
    (results, counts, db, dir)
}

#[test]
fn concurrent_processes_open_a_fresh_store_on_a_slow_disk() {
    let (results, counts, db, _dir) = open_in_processes(4);
    eprintln!("results: {results:#?}\nfsyncs per process: {counts:?}");
    for r in &results {
        assert!(
            r.starts_with("OPENED"),
            "every process must wait for the first one and then go on: {results:#?}"
        );
    }
    // the store is complete and every migration was applied exactly once
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let n: i64 = rt.block_on(async {
        let pool = patronus_config::db::open_pool(&db, 1).await.unwrap();
        sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap()
    });
    assert_eq!(n as usize, patronus_config::migrate::MIGRATIONS.len());
}

#[test]
fn a_fresh_open_costs_a_handful_of_fsyncs() {
    let (results, counts, _db, _dir) = open_in_processes(1);
    assert!(results[0].starts_with("OPENED"), "{results:?}");
    assert!(
        counts[0] <= FSYNC_BUDGET,
        "a fresh open took {} fsyncs (budget {FSYNC_BUDGET}); at 1 s per fsync on a worn flash \
         that is the time every first start waits",
        counts[0]
    );
}
