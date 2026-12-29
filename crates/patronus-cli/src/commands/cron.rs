//! `patronus cron`: scheduled commands from the command line. Same code path
//! as the web page and API (`patronus_network::cron`): every change is
//! validated, stored, applied (/etc/cron.d/patronus-jobs) and undone if the
//! apply fails.

use super::apply;
use crate::areas::cron::CronCommands;
use patronus_config::{Applier, ConfigStore};
use patronus_network::cron::{self, CronApplier, CronSvc};
use patronus_network::lan;
use patronus_network::svc::{self, Svc};
use serde_json::{json, Value};
use std::path::PathBuf;

async fn change(store: &ConfigStore, what: &str, snap: Value) -> anyhow::Result<()> {
    match CronApplier::default().apply(store).await {
        Ok(_) => {
            let _ = store
                .audit("cli", "update", "lan", Some(what), &Value::Null)
                .await;
            Ok(())
        }
        Err(e) => {
            lan::restore_tables(store, &snap)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            anyhow::bail!("{what} failed and was undone: {e}")
        }
    }
}

async fn id_of(store: &ConfigStore, name: &str) -> anyhow::Result<i64> {
    let rows = svc::raw_rows(store, &cron::spec().colls[0])
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    rows.iter()
        .find(|r| r["name"].as_str() == Some(name))
        .and_then(|r| r["id"].as_i64())
        .ok_or_else(|| anyhow::anyhow!("no cron job named {name:?} (see `patronus cron list`)"))
}

pub async fn run(action: CronCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = apply::open_store(db.as_deref()).await?;
    let mapped = |e: patronus_core::Error| anyhow::anyhow!("{e}");
    match action {
        CronCommands::List => {
            let jobs = cron::jobs(&store).await.map_err(mapped)?;
            if jobs.is_empty() {
                println!("no cron jobs");
            }
            for j in jobs {
                println!(
                    "{:<20} {:<3} {} {:<8} {}{}",
                    j.name,
                    if j.enabled { "on" } else { "off" },
                    j.schedule,
                    j.user,
                    j.command,
                    if j.description.is_empty() {
                        String::new()
                    } else {
                        format!("   # {}", j.description)
                    }
                );
            }
        }
        CronCommands::Show => {
            print!(
                "{}",
                CronApplier::default()
                    .render(&store)
                    .await
                    .map_err(mapped)?
            );
        }
        CronCommands::Status => {
            let v = CronApplier::default()
                .status(&store)
                .await
                .map_err(mapped)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        CronCommands::Add {
            name,
            schedule,
            command,
            user,
            description,
            disabled,
        } => {
            let f: Vec<&str> = schedule.split_whitespace().collect();
            if f.len() != 5 {
                anyhow::bail!(
                    "schedule {schedule:?}: expected five fields (minute hour day-of-month month day-of-week), for example \"*/5 * * * *\""
                );
            }
            let body = json!({
                "name": name, "minute": f[0], "hour": f[1], "dom": f[2], "month": f[3], "dow": f[4],
                "user": user, "command": command, "enabled": !disabled,
                "description": description.unwrap_or_default(),
            });
            let snap = lan::snapshot_tables(&store).await.map_err(mapped)?;
            CronSvc
                .save_row(&store, "jobs", None, &body)
                .await
                .map_err(mapped)?;
            change(&store, "add cron job", snap).await?;
            println!("cron job {name} saved and applied");
        }
        CronCommands::Remove { name } => {
            let id = id_of(&store, &name).await?;
            let snap = lan::snapshot_tables(&store).await.map_err(mapped)?;
            CronSvc
                .delete_row(&store, "jobs", id)
                .await
                .map_err(mapped)?;
            change(&store, "delete cron job", snap).await?;
            println!("cron job {name} removed");
        }
        CronCommands::Enable { name } => toggle(&store, &name, true).await?,
        CronCommands::Disable { name } => toggle(&store, &name, false).await?,
    }
    Ok(())
}

async fn toggle(store: &ConfigStore, name: &str, on: bool) -> anyhow::Result<()> {
    let mapped = |e: patronus_core::Error| anyhow::anyhow!("{e}");
    let id = id_of(store, name).await?;
    let snap = lan::snapshot_tables(store).await.map_err(mapped)?;
    CronSvc
        .save_row(store, "jobs", Some(id), &json!({"enabled": on}))
        .await
        .map_err(mapped)?;
    change(store, "change cron job", snap).await?;
    println!(
        "cron job {name} {}",
        if on { "enabled" } else { "disabled" }
    );
    Ok(())
}
