//! The first `patronus` command on a router (it opens, creates and migrates the store) while the
//! disk is slow: rust-ci run 70583, truthful.rs "cannot open a fresh store" on a busy build host.
//!
//! The same machine also starts `patronus applyd` and `patronus-web` at that moment, so three
//! processes open the one fresh store together. All three must finish with exit 0, and the cost of
//! the first open must be a handful of fsyncs, not one commit per migration: on a worn flash an
//! fsync takes a second, and a first start that needs 70 of them is a minute of nothing.
//!
//! `../patronus-config/tests/support/slowfsync.c` (LD_PRELOAD, built with `cc`) makes every fsync
//! take SLOWFSYNC_MS (default 600) milliseconds and counts them. Nothing waits for a fixed time:
//! the test waits for the processes to end.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_patronus-cli");

/// One fresh open: the file, the WAL switch, one migration commit, housekeeping.
const FSYNC_BUDGET: u64 = 16;

fn build_shim(dir: &Path) -> PathBuf {
    let src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../patronus-config/tests/support/slowfsync.c");
    let out = dir.join("slowfsync.so");
    let ok = Command::new("cc")
        .args(["-shared", "-fPIC", "-O1", "-o"])
        .arg(&out)
        .arg(&src)
        .arg("-ldl")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ok, "no C compiler (cc) to build the slow-disk shim");
    out
}

fn fsyncs(log: &Path) -> u64 {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("fsyncs="))
        .filter_map(|l| l.split_whitespace().next()?.parse::<u64>().ok())
        .sum()
}

fn spawn(dir: &Path, shim: &Path, n: usize) -> (std::process::Child, PathBuf) {
    let db = dir.join("var").join("config.db");
    let log = dir.join(format!("fsync-{n}.log"));
    let _ = std::fs::create_dir_all(dir.join("auth-etc"));
    let child = Command::new(BIN)
        .arg("--db")
        .arg(&db)
        .args(["config", "generations"])
        .env("HOME", dir)
        .env("PATRONUS_DB", &db)
        .env("PATRONUS_AUTH_ETC", dir.join("auth-etc"))
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "warn")
        .env("LD_PRELOAD", shim)
        .env(
            "SLOWFSYNC_MS",
            std::env::var("SLOWFSYNC_MS").unwrap_or_else(|_| "600".into()),
        )
        .env("SLOWFSYNC_LOG", &log)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn patronus-cli");
    (child, log)
}

fn open_together(count: usize) -> Vec<(Option<i32>, String, u64)> {
    let dir = tempfile::tempdir().unwrap();
    let shim = build_shim(dir.path());
    let kids: Vec<_> = (0..count).map(|n| spawn(dir.path(), &shim, n)).collect();
    kids.into_iter()
        .map(|(c, log)| {
            let o = c.wait_with_output().unwrap();
            (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
                fsyncs(&log),
            )
        })
        .collect()
}

#[test]
fn first_open_through_the_cli_is_a_handful_of_fsyncs() {
    let r = open_together(1);
    let (code, out, n) = &r[0];
    assert_eq!(*code, Some(0), "cannot open a fresh store: {out}");
    assert!(
        *n <= FSYNC_BUDGET,
        "a fresh open took {n} fsyncs (budget {FSYNC_BUDGET}); at 1 s each that is how long every first start waits"
    );
}

#[test]
fn three_processes_open_one_fresh_store_together() {
    let r = open_together(3);
    for (code, out, n) in &r {
        assert_eq!(
            *code,
            Some(0),
            "each must wait for the first and go on: {out} (fsyncs {n})"
        );
    }
}
