//! `patronus packages ...`: what the Packages page does with the optional programs, over
//! `patronus_network::packages` (the functions the page's routes call). A job runs in the background, as
//! on the page; `--wait` follows it the way the page's progress bar does.

use super::{netout, websys};
use crate::areas::packages::{JobCommands, PackagesCommands};
use patronus_network::{packages, supervise::NetPaths};
use std::path::Path;
use std::time::Duration;

pub async fn run(action: PackagesCommands, db: Option<&Path>) -> anyhow::Result<()> {
    let st = websys::open(db).await?;
    let store = st.lan.plugin_store();
    match action {
        PackagesCommands::List { output } => {
            let o = packages::overview(&store).await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&o)?);
            } else {
                if o["portage"] == false {
                    println!("This system has no Portage: optional programs are installed with its own package tool.");
                }
                for p in o["portage_problems"].as_array().into_iter().flatten() {
                    println!("problem: {}", p.as_str().unwrap_or(""));
                }
                for c in o["components"].as_array().into_iter().flatten() {
                    let last = &c["last_job"];
                    println!(
                        "{:<16} {:<14} {}{}",
                        c["id"].as_str().unwrap_or(""),
                        if c["installed"] == true {
                            "installed"
                        } else {
                            "not installed"
                        },
                        c["title"].as_str().unwrap_or(""),
                        if last.is_null() {
                            String::new()
                        } else {
                            format!(
                                "  (last: {} {} job {})",
                                last["action"].as_str().unwrap_or(""),
                                last["status"].as_str().unwrap_or(""),
                                last["id"]
                            )
                        }
                    );
                }
            }
        }
        PackagesCommands::Install { id, wait } => start(&st, &id, "install", wait).await?,
        PackagesCommands::Update { id, wait } => start(&st, &id, "update", wait).await?,
        PackagesCommands::Remove { id, wait } => start(&st, &id, "remove", wait).await?,
        PackagesCommands::Repair { wait } => start(&st, "portage", "repair", wait).await?,
        PackagesCommands::Job { action } => match action {
            JobCommands::Show { id } => {
                let v = packages::job_status(&store, id)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no such job"))?;
                print_job(&v);
            }
            JobCommands::Log { id } => {
                let t = packages::job_log(&store, id)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no such job"))?;
                print!("{t}");
            }
        },
    }
    Ok(())
}

fn print_job(v: &serde_json::Value) {
    println!(
        "job {}: {} {} is {}{}",
        v["id"],
        v["action"].as_str().unwrap_or(""),
        v["component"].as_str().unwrap_or(""),
        v["status"].as_str().unwrap_or(""),
        v["reason"]
            .as_str()
            .map(|r| format!(": {r}"))
            .unwrap_or_default()
    );
}

async fn start(
    st: &patronus_web::state::AppState,
    id: &str,
    action: &str,
    wait: bool,
) -> anyhow::Result<()> {
    let store = st.lan.plugin_store();
    let job = packages::start(&store, &NetPaths::default(), id, action).await?;
    println!("Started job {job}: {action} {id}. `patronus packages job show {job}` follows it.");
    if !wait {
        return Ok(());
    }
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Some(v) = packages::job_status(&store, job).await? else {
            anyhow::bail!("no such job");
        };
        if v["status"] != "running" {
            print_job(&v);
            if v["status"] != "ok" {
                if let Some(t) = v["log_tail"].as_str() {
                    println!("{t}");
                }
                anyhow::bail!("the job did not finish well");
            }
            return Ok(());
        }
    }
}
