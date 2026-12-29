//! Database compatibility probe between two builds of the store (sqlx 0.8 / libsqlite3-sys 0.30 and
//! sqlx 0.9 / libsqlite3-sys >= 0.39). Driven by `ci/db-compat.py`, which runs the build of the
//! previous release and the build of HEAD alternately on ONE database file:
//!
//! * `write DB ROUND N` opens (and migrates) the store, commits N rows of each kind with ROUND in
//!   every value (text, integers, timestamps, JSON, firewall/NAT rules, generations), then dies by
//!   SIGABRT without closing the pool, so the -wal (and -shm) of a power cut are left behind;
//! * `dump DB` opens the store, runs `PRAGMA integrity_check`, and prints one line: the number of
//!   rows in every table and the sha256 of the store's own JSON export (`export_json`).
//!
//! Not part of any shipped binary: an example of the crate.

use patronus_config::ConfigStore;
use patronus_core::types::{ChainType, FirewallAction, FirewallRule, PortSpec, Protocol};
use sha2::{Digest, Sha256};
use sqlx::Row;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("write") => {
            let (db, round, n) = (&a[2], &a[3], a[4].parse::<usize>().unwrap());
            let s = ConfigStore::open(db).await.expect("open");
            for i in 0..n {
                s.save_system_config(
                    &format!("compat.r{round}.k{i}"),
                    &format!("value {round}/{i} ünï"),
                )
                .await
                .expect("system_config");
                let mut r = FirewallRule::new(
                    format!("compat-r{round}-{i}"),
                    ChainType::Forward,
                    FirewallAction::Accept,
                );
                r.interface_in = Some("@lan".into());
                r.protocol = Some(Protocol::Tcp);
                r.dport = Some(PortSpec::Multiple(vec![22, 8443 + i as u16]));
                s.save_firewall_rule(&r).await.expect("firewall rule");
                s.audit(
                    "compat",
                    "write",
                    "round",
                    Some(&format!("{round}-{i}")),
                    &serde_json::json!({"round": round, "i": i}),
                )
                .await
                .expect("audit");
                s.snapshot("compat", &format!("round {round} row {i}"))
                    .await
                    .expect("snapshot");
            }
            // The power cut: no close(), no checkpoint. SIGABRT skips every destructor.
            std::process::abort();
        }
        Some("dump") => {
            let s = ConfigStore::open(&a[2]).await.expect("open");
            let pool = s.pool().unwrap();
            let ic: String = sqlx::query("PRAGMA integrity_check")
                .fetch_one(pool)
                .await
                .unwrap()
                .get(0);
            let doc = s.export_json().await.expect("export_json");
            let body = doc.get("tables").unwrap_or(&doc);
            let mut counts = Vec::new();
            if let Some(o) = body.as_object() {
                for (k, v) in o {
                    if let Some(rows) = v.as_array() {
                        counts.push(format!("{k}={}", rows.len()));
                    }
                }
            }
            let gens = s.generations().await.expect("generations").len();
            let revs = s.list_revisions().await.expect("revisions").len();
            counts.push(format!("generations={gens},revisions={revs}"));
            let digest: String = Sha256::digest(serde_json::to_vec(&doc).unwrap())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let ver: String = sqlx::query_scalar("SELECT sqlite_version()")
                .fetch_one(pool)
                .await
                .unwrap();
            println!(
                "integrity={ic} sqlite={ver} digest={digest} tables={}",
                counts.join(",")
            );
        }
        _ => {
            eprintln!("usage: db_compat write DB ROUND N | dump DB");
            std::process::exit(2);
        }
    }
}
