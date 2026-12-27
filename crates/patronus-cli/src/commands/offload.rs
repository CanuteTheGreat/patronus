//! `patronus offload`: NIC offload tunables (ethtool -K) from the shell.
//!
//! * `show [DEVICE] [--json]`  what each card offers (changeable / fixed), its state now and what is set
//! * `set INTERFACE FEATURE on|off`  save the wish (a fixed feature or an unknown name is refused) and apply it
//! * `unset INTERFACE FEATURE`  stop managing that feature (the card keeps its present state until the next boot)
//! * `apply`  make the kernel match the stored settings (what the boot does)

use super::apply::open_store;
use colored::Colorize;
use patronus_network::offload::{self, OffloadSvc, SystemEthtool};
use patronus_network::svc::{self, Svc};
use std::path::PathBuf;

fn e(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

pub async fn show(db: Option<PathBuf>, device: Option<String>, json: bool) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let want = offload::desired(&store).await.map_err(e)?;
    let devs = match device {
        Some(d) => vec![d],
        None => offload::live_devices(),
    };
    let v = offload::live_view(&SystemEthtool, &devs, &want);
    store.close().await;
    if json {
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    for d in v.as_array().into_iter().flatten() {
        println!("{}", d["device"].as_str().unwrap_or("").bold());
        for f in d["features"].as_array().into_iter().flatten() {
            let fixed = f["fixed"].as_bool().unwrap_or(false);
            println!(
                "  {:<8} {:<4} {:<9} {}{}",
                f["name"].as_str().unwrap_or(""),
                if f["on"].as_bool().unwrap_or(false) {
                    "on"
                } else {
                    "off"
                },
                if fixed { "[fixed]" } else { "" },
                f["what"].as_str().unwrap_or(""),
                f["wanted"]
                    .as_str()
                    .map(|w| format!("  (set: {w})"))
                    .unwrap_or_default()
            );
        }
    }
    Ok(())
}

async fn apply_now(store: &patronus_config::store::ConfigStore) -> anyhow::Result<()> {
    use patronus_config::applier::Applier;
    let rep = offload::OffloadApplier::default()
        .apply(store)
        .await
        .map_err(e)?;
    for l in rep.applied.iter().chain(rep.warnings.iter()) {
        println!("{} {l}", "•".cyan());
    }
    Ok(())
}

pub async fn set(
    db: Option<PathBuf>,
    iface: String,
    feature: String,
    state: String,
) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let rows = svc::list_rows(&store, &offload_coll()).await.map_err(e)?;
    let id = rows
        .iter()
        .find(|r| r["interface"] == iface && r["feature"] == feature)
        .and_then(|r| r["id"].as_i64());
    let body = serde_json::json!({"interface": iface, "feature": feature, "state": state});
    OffloadSvc
        .save_row(&store, "settings", id, &body)
        .await
        .map_err(e)?;
    let r = apply_now(&store).await;
    store.close().await;
    r
}

pub async fn unset(db: Option<PathBuf>, iface: String, feature: String) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let rows = svc::list_rows(&store, &offload_coll()).await.map_err(e)?;
    let id = rows
        .iter()
        .find(|r| r["interface"] == iface && r["feature"] == feature)
        .and_then(|r| r["id"].as_i64())
        .ok_or_else(|| anyhow::anyhow!("no setting for {feature} on {iface}"))?;
    OffloadSvc
        .delete_row(&store, "settings", id)
        .await
        .map_err(e)?;
    store.close().await;
    println!("{} {feature} on {iface} is no longer managed (the card keeps its present state until the next boot)", "•".cyan());
    Ok(())
}

pub async fn apply(db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let r = apply_now(&store).await;
    store.close().await;
    r
}

fn offload_coll() -> svc::Coll {
    *OffloadSvc.spec().colls.first().expect("offload collection")
}
