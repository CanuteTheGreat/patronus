//! `patronus autoupdate run|status|plan|health`: the automatic updater of a full router
//! (`patronus_network::autoupdate`). `run` is what the hourly timer / cron calls (as root); the
//! engine itself decides window, offset, night and policy. `plan` and `status` never change or
//! contact anything.

use super::apply::open_store;
use patronus_config::update_policy;
#[cfg(not(feature = "ha"))]
use patronus_network::autoupdate::NoHa;
use patronus_network::autoupdate::{Engine, HaPort, Outcome, Paths, SysRunner};
use std::path::Path;

fn ha_port() -> Box<dyn HaPort> {
    #[cfg(feature = "ha")]
    {
        Box::new(patronus_network::autoupdate_ha::SystemHa {
            db: Paths::system().db,
        })
    }
    #[cfg(not(feature = "ha"))]
    {
        Box::new(NoHa)
    }
}

/// Exit status: 0 = fine (also idle, waiting, skipped, up to date); 1 = the update failed or was rolled back.
pub async fn run(db: Option<&Path>, now: bool) -> anyhow::Result<i32> {
    let store = open_store(db).await?;
    let paths = Paths::system();
    let runner = SysRunner::new(paths);
    let ha = ha_port();
    let mut e = Engine::new(store, &runner, ha.as_ref());
    e.force = now;
    let rep = e.run_once().await;
    match &rep.outcome {
        Outcome::Idle(_) => {
            if now {
                println!("nothing done: {}", rep.message);
            }
            Ok(0)
        }
        Outcome::Recorded(r) => {
            println!("{r}: {}", rep.message);
            Ok(if r == "failed" || r == "rolled-back" {
                1
            } else {
                0
            })
        }
    }
}

pub async fn plan(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let runner = SysRunner::new(Paths::system());
    let ha = ha_port();
    let e = Engine::new(store, &runner, ha.as_ref());
    println!("{}", serde_json::to_string_pretty(&e.plan().await)?);
    Ok(())
}

pub async fn status(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let st = update_policy::load_status(&store).await;
    let paths = Paths::system();
    let (reboot, why) = patronus_network::autoupdate::reboot_state(&paths);
    println!(
        "last result: {}",
        if st.last_result.is_empty() {
            "none (never run)"
        } else {
            &st.last_result
        }
    );
    if !st.message.is_empty() {
        println!("message:     {}", st.message);
    }
    if !st.from_version.is_empty() || !st.to_version.is_empty() {
        println!("version:     {} -> {}", st.from_version, st.to_version);
    }
    for r in &st.regressions {
        println!("worse:       {}: {}", r.what, r.detail);
    }
    println!(
        "last night:  {}",
        if st.last_attempt_day.is_empty() {
            "-"
        } else {
            &st.last_attempt_day
        }
    );
    println!(
        "reboot:      {}",
        if reboot {
            format!("needed ({})", why.join("; "))
        } else {
            "not needed".into()
        }
    );
    if let Some(j) = patronus_network::autoupdate::Journal::load(&paths) {
        println!(
            "journal:     an update run is in progress or was interrupted ({:?}, {} -> {})",
            j.phase, j.from, j.to
        );
    }
    if let Ok(Some(m)) = store
        .load_system_config(patronus_network::autoupdate::K_HA_MARK)
        .await
    {
        println!("ha mark:     {m}");
    }
    Ok(())
}

pub async fn health(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let runner = SysRunner::new(Paths::system());
    let cfg = patronus_network::health::cfg_from_store(&store).await;
    let h = patronus_network::health::measure(&runner, &Paths::system(), &cfg, None);
    println!("{}", serde_json::to_string_pretty(&h)?);
    Ok(())
}
