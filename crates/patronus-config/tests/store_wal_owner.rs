//! WAL and the shared file: the boot unit runs as root, patronus-web as the `patronus` user, one
//! `config.db` between them. The old store pinned the rollback journal because root-owned `-wal` /
//! `-shm` files would lock the web UI out. SQLite creates both with the OWNER AND MODE OF THE
//! DATABASE FILE when root creates them; this pins that, so the assumption db.rs relies on is
//! tested rather than believed. (Needs root, as the CI container is; skipped loudly otherwise.)

use patronus_config::ConfigStore;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

extern "C" {
    fn geteuid() -> u32;
}

#[tokio::test]
async fn root_creates_wal_and_shm_owned_like_the_database() {
    if unsafe { geteuid() } != 0 {
        eprintln!("SKIPPED: not root (the CI container is)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("config.db");
    // first open (root) creates and migrates, then close: -wal and -shm are gone
    let s = ConfigStore::open(&db).await.unwrap();
    s.close().await;
    drop(s);
    // `close()` means closed: config.db holds everything, -wal is empty or gone. (sqlx's own
    // `Pool::close` returned while a connection was still being closed by a spawned task; the
    // -wal, which held the whole migrated schema, was then still there and this test deleted it
    // from under that connection: "disk I/O error" on the next open, 8 of 30 runs beside busy
    // CPUs.)
    let wal = dir.path().join("config.db-wal");
    let wal_len = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "-wal must be empty once close() returned");
    assert!(
        std::fs::metadata(&db).unwrap().len() > 4096,
        "config.db must hold the migrated schema once close() returned"
    );
    // the `patronus` user's file
    std::os::unix::fs::chown(&db, Some(4242), Some(4343)).unwrap();
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o640)).unwrap();
    let _ = std::fs::remove_file(dir.path().join("config.db-wal"));
    let _ = std::fs::remove_file(dir.path().join("config.db-shm"));
    // root opens it again (the boot unit) and writes
    let s = ConfigStore::open(&db).await.unwrap();
    s.save_system_config("owner.test", "1").await.unwrap();
    for ext in ["-wal", "-shm"] {
        let p = dir.path().join(format!("config.db{ext}"));
        let m = std::fs::metadata(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert_eq!(
            (m.uid(), m.gid()),
            (4242, 4343),
            "{ext} must take the database file's owner"
        );
        assert_eq!(
            m.mode() & 0o777,
            0o640,
            "{ext} must take the database file's mode"
        );
    }
    s.close().await;
}
