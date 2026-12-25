//! The config store under contention on a slow disk (the "database is locked" fault).
//!
//! Evidence: on a busy, slow runner a settings save answered 500 and a restore was undone with
//! `read gateways: ... (code: 5) database is locked` (netlab lane-t-guest.sh,
//! failure-restore-effect.sh). The store is shared by patronus-web (many requests), `patronus
//! applyd` (appliers, gateway monitor), the CLI and the HA sync, each its own process with its
//! own pool. Slow flash makes every commit hold the write lock for several fsyncs.
//!
//! This test is that picture: several writer processes saving settings (snapshot + writes, the
//! generations path), restore processes (import), applyd-style readers and a monitor reading
//! `route_gateways`, all on one store file, with every fsync slowed. NOT ONE operation may fail:
//! a busy store waits, retries, and only then says so in words.
//!
//! The test re-executes its own binary for each process and preloads `support/slowfsync.c`
//! (built with `cc`; the test is skipped loudly when there is no compiler).

use patronus_config::ConfigStore;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ROLE: &str = "PAT_CONTENTION_ROLE";
const DB: &str = "PAT_CONTENTION_DB";
const STOP: &str = "PAT_CONTENTION_STOP";
const SAVES: &str = "PAT_CONTENTION_SAVES";

fn build_shim(dir: &Path) -> Option<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/slowfsync.c");
    let out = dir.join("slowfsync.so");
    let ok = Command::new("cc")
        .args(["-shared", "-fPIC", "-O1", "-o"])
        .arg(&out)
        .arg(&src)
        .arg("-ldl")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    ok.then_some(out)
}

#[derive(Default, Debug)]
struct Outcome {
    ok: u64,
    errors: Vec<String>,
}

fn record(o: &mut Outcome, what: &str, r: patronus_core::Result<impl Sized>) {
    match r {
        Ok(_) => o.ok += 1,
        Err(e) => o.errors.push(format!("{what}: {e}")),
    }
}

/// The body of one process. Run by the parent through `--ignored --exact`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "child process of store_survives_contention_on_slow_disk"]
async fn contention_worker() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let db = std::env::var(DB).unwrap();
    let stop = PathBuf::from(std::env::var(STOP).unwrap());
    let saves: u64 = std::env::var(SAVES)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let mut o = Outcome::default();
    let store = match ConfigStore::open(&db).await {
        Ok(s) => std::sync::Arc::new(s),
        Err(e) => {
            println!("RESULT ok=0 errors={:?}", vec![format!("open: {e}")]);
            return;
        }
    };
    match role.as_str() {
        // patronus-web: a settings save = snapshot (generation), writes, audit, seal.
        "writer" => {
            // three requests at once, like a UI that saves several panels
            let mut tasks = Vec::new();
            for t in 0..3u64 {
                let store = store.clone();
                tasks.push(tokio::spawn(async move {
                    let mut o = Outcome::default();
                    for i in 0..saves {
                        let k = format!("contention.w{}.{}", std::process::id(), t);
                        record(
                            &mut o,
                            "snapshot",
                            store.snapshot("web", &format!("save {i}")).await,
                        );
                        record(
                            &mut o,
                            "save_system_config",
                            store.save_system_config(&k, &i.to_string()).await,
                        );
                        record(
                            &mut o,
                            "audit",
                            store
                                .audit("web", "save", "config", Some(&k), &serde_json::Value::Null)
                                .await,
                        );
                        record(&mut o, "finish_change_set", store.finish_change_set().await);
                    }
                    o
                }));
            }
            for t in tasks {
                let r = t.await.unwrap();
                o.ok += r.ok;
                o.errors.extend(r.errors);
            }
        }
        // ONE save at a time, alone: what a save costs the disk (counted by the shim)
        "single" => {
            // PAT_CONTENTION_NOGEN=1: the save without the generations bookkeeping (to see its share)
            let generations = std::env::var("PAT_CONTENTION_NOGEN").is_err();
            for i in 0..saves {
                if generations {
                    record(
                        &mut o,
                        "snapshot",
                        store.snapshot("web", &format!("save {i}")).await,
                    );
                }
                record(
                    &mut o,
                    "save_system_config",
                    store
                        .save_system_config("contention.single", &i.to_string())
                        .await,
                );
                record(
                    &mut o,
                    "audit",
                    store
                        .audit(
                            "web",
                            "save",
                            "config",
                            Some("contention.single"),
                            &serde_json::Value::Null,
                        )
                        .await,
                );
                if generations {
                    record(&mut o, "finish_change_set", store.finish_change_set().await);
                }
            }
        }
        // the restore path: import a document, then read what the appliers read.
        "restore" => {
            for _ in 0..saves.div_ceil(2) {
                match store.export_json().await {
                    Ok(doc) => record(&mut o, "import_json", store.import_json(&doc).await),
                    Err(e) => o.errors.push(format!("export_json (restore): {e}")),
                }
                record(
                    &mut o,
                    "read gateways",
                    sqlx::query("SELECT name FROM route_gateways")
                        .fetch_all(store.pool().unwrap())
                        .await
                        .map_err(|e| patronus_core::Error::Config(e.to_string())),
                );
            }
        }
        // applyd appliers + gateway monitor + CLI status: readers until told to stop.
        "reader" | "monitor" => {
            while !stop.exists() {
                if role == "reader" {
                    record(&mut o, "export_json", store.export_json().await);
                    record(&mut o, "interface_roles", store.interface_roles().await);
                    record(
                        &mut o,
                        "load_firewall_rules",
                        store.load_firewall_rules().await,
                    );
                } else {
                    record(
                        &mut o,
                        "read gateways",
                        sqlx::query("SELECT name, interface FROM route_gateways ORDER BY name")
                            .fetch_all(store.pool().unwrap())
                            .await
                            .map_err(|e| patronus_core::Error::Config(e.to_string())),
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
        other => panic!("unknown role {other}"),
    }
    println!("RESULT ok={} errors={:?}", o.ok, o.errors);
}

fn spawn_worker(
    role: &str,
    db: &Path,
    stop: &Path,
    shim: Option<&Path>,
    log: &Path,
    saves: u64,
) -> std::process::Child {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args([
        "--ignored",
        "--exact",
        "contention_worker",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(ROLE, role)
    .env(DB, db)
    .env(STOP, stop)
    .env(SAVES, saves.to_string())
    .env(
        "SLOWFSYNC_MS",
        std::env::var("SLOWFSYNC_MS").unwrap_or_else(|_| "40".into()),
    )
    .env("SLOWFSYNC_LOG", log)
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    if let Some(s) = shim {
        c.env("LD_PRELOAD", s);
    }
    c.spawn().unwrap()
}

#[test]
fn store_survives_contention_on_slow_disk() {
    let dir = tempfile::tempdir().unwrap();
    let shim = build_shim(dir.path());
    let Some(shim) = shim else {
        eprintln!("SKIPPED: no C compiler (cc) to build the slow-disk shim");
        return;
    };
    let db = dir.path().join("config.db");
    let stop = dir.path().join("stop");
    let log = dir.path().join("fsync.log");
    // Create and migrate once, as the boot unit does, before the processes race.
    {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let s = ConfigStore::open(&db).await.unwrap();
            s.close().await;
        });
    }
    let started = Instant::now();
    let mut writers: Vec<_> = (0..4)
        .map(|_| spawn_worker("writer", &db, &stop, Some(&shim), &log, 6))
        .collect();
    writers.push(spawn_worker("restore", &db, &stop, Some(&shim), &log, 6));
    let mut readers: Vec<_> = (0..2)
        .map(|_| spawn_worker("reader", &db, &stop, Some(&shim), &log, 0))
        .collect();
    readers.push(spawn_worker("monitor", &db, &stop, Some(&shim), &log, 0));

    let mut errors: Vec<String> = Vec::new();
    let mut ok = 0u64;
    let collect = |mut ch: std::process::Child, errors: &mut Vec<String>| {
        use std::io::Read;
        let mut out = String::new();
        ch.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        ch.wait().unwrap();
        // libtest prints "test name ... " first, so the marker is not at the line start
        let line = out
            .lines()
            .find_map(|l| l.find("RESULT ").map(|i| l[i..].to_string()))
            .unwrap_or_else(|| {
                format!(
                    "RESULT ok=0 errors=[\"worker produced no result: {}\"]",
                    out.replace('"', "'").replace('\n', " | ")
                )
            });
        let n: u64 = line["RESULT ok=".len()..]
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap_or(0);
        if let Some(i) = line.find("errors=[") {
            let e = &line[i + "errors=".len()..];
            if e != "[]" {
                errors.push(e.to_string());
            }
        }
        n
    };
    for w in writers {
        ok += collect(w, &mut errors);
    }
    std::fs::write(&stop, b"x").unwrap();
    for r in readers {
        ok += collect(r, &mut errors);
    }
    eprintln!(
        "contention: {ok} operations ok in {:.1}s, {} process(es) with errors; fsync log:\n{}",
        started.elapsed().as_secs_f64(),
        errors.len(),
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    for e in &errors {
        eprintln!("  ERRORS {e}");
    }
    assert!(
        errors.is_empty(),
        "store operations failed under contention: {errors:#?}"
    );
}

/// What one settings save costs the disk. The generations path (snapshot = the whole configuration
/// exported, the generation recorded, the boot default and the pruning written) used to commit
/// three or four times per save, each commit holding the store's write lock for its own fsyncs; on a
/// slow disk that is what made saves collide. One save is now a handful of fsyncs.
#[test]
fn a_settings_save_costs_few_fsyncs() {
    let dir = tempfile::tempdir().unwrap();
    let Some(shim) = build_shim(dir.path()) else {
        eprintln!("SKIPPED: no C compiler (cc) to build the slow-disk shim");
        return;
    };
    let db = dir.path().join("config.db");
    let stop = dir.path().join("stop");
    {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async { ConfigStore::open(&db).await.unwrap().close().await });
    }
    let count = |saves: u64| -> u64 {
        let log = dir.path().join(format!("count-{saves}.log"));
        let mut c = spawn_worker("single", &db, &stop, Some(&shim), &log, saves);
        use std::io::Read;
        let mut out = String::new();
        c.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        c.wait().unwrap();
        assert!(out.contains("errors=[]"), "{out}");
        std::fs::read_to_string(&log)
            .unwrap()
            .trim()
            .split(' ')
            .next()
            .unwrap()["fsyncs=".len()..]
            .parse()
            .unwrap()
    };
    let _warm = count(1);
    let base = count(0);
    let ten = count(10);
    let per_save = (ten - base) as f64 / 10.0;
    eprintln!("fsyncs per settings save: {per_save:.1} (open alone: {base}, ten saves: {ten})");
    assert!(
        per_save <= 12.0,
        "a settings save costs {per_save:.1} fsyncs: every commit holds the write lock for its own"
    );
}
