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
            println!("nothing done: {}", rep.message);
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

/// `recover --boot`: exit 0 whatever was done (a start-up unit must never fail the boot); what happened is on the console and in the log.
pub async fn recover(db: Option<&Path>, boot: bool) -> anyhow::Result<i32> {
    let store = open_store(db).await?;
    let runner = SysRunner::new(Paths::system());
    let ha = ha_port();
    let mut e = Engine::new(store, &runner, ha.as_ref());
    e.boot = boot;
    let rep = e.recover_at_boot().await;
    match &rep.outcome {
        Outcome::Idle(_) => println!("nothing done: {}", rep.message),
        Outcome::Recorded(r) => println!("{r}: {}", rep.message),
    }
    Ok(0)
}

/// `confirm`: exit 1 when the new version was taken back.
pub async fn confirm(db: Option<&Path>) -> anyhow::Result<i32> {
    let store = open_store(db).await?;
    let runner = SysRunner::new(Paths::system());
    let ha = ha_port();
    let mut e = Engine::new(store, &runner, ha.as_ref());
    let rep = e.confirm_after_boot().await;
    Ok(match &rep.outcome {
        Outcome::Idle(_) => {
            println!("nothing done: {}", rep.message);
            0
        }
        Outcome::Recorded(r) => {
            println!("{r}: {}", rep.message);
            if r == "rolled-back" || r == "failed" {
                1
            } else {
                0
            }
        }
    })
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

/// The two HA settings of the automatic update: the peer's operator API key (made on the peer; this
/// node reads the peer's update mark with it) and the minutes the first node must have been healthy.
pub async fn ha_settings(
    db: Option<&Path>,
    peer_key: Option<String>,
    soak_min: Option<u32>,
) -> anyhow::Result<()> {
    use patronus_network::autoupdate::{K_HA_PEER_KEY, K_HA_SOAK_MIN};
    let store = open_store(db).await?;
    if let Some(k) = peer_key {
        store.save_system_config(K_HA_PEER_KEY, k.trim()).await?;
        println!("the peer's API key is stored (it is never shown again)");
    }
    if let Some(m) = soak_min {
        store
            .save_system_config(K_HA_SOAK_MIN, &m.to_string())
            .await?;
    }
    let soak = store
        .load_system_config(K_HA_SOAK_MIN)
        .await?
        .unwrap_or_default();
    let key = store
        .load_system_config(K_HA_PEER_KEY)
        .await?
        .unwrap_or_default();
    println!(
        "peer key: {}",
        if key.trim().is_empty() {
            "not set (a node that cannot read its peer does nothing automatic)"
        } else {
            "set"
        }
    );
    println!(
        "soak:     {} minutes",
        if soak.trim().is_empty() {
            patronus_network::autoupdate::DEFAULT_HA_SOAK_MIN.to_string()
        } else {
            soak
        }
    );
    Ok(())
}

/// `post-update [--check]`: the kernel / skipped-update / directory-mode check of both update paths. Exit 1 when a problem is left.
pub fn post_update(check: bool, previous_rc: i32) -> anyhow::Result<i32> {
    use patronus_network::{dirmodes, kernel_repair};
    let paths = Paths::system();
    let runner = SysRunner::new(paths.clone());
    let say = |s: &str| println!("patronus-update: {s}");
    if check {
        let k = kernel_repair::check(&paths, &runner);
        println!("patronus-update: {}", k.describe());
        let w = dirmodes::check(&paths.root, 0);
        for x in &w {
            println!("patronus-update: PROBLEM: {x}");
        }
        return Ok(i32::from(k.is_problem() || !w.is_empty()));
    }
    let a = patronus_network::autoupdate::post_update(
        &paths,
        &runner,
        std::time::Duration::from_secs(1800),
        &[],
        &say,
    );
    println!("patronus-update: {}", a.kernel.describe());
    for r in &a.reasons {
        println!("patronus-update: restart needed: {r}");
    }
    for p in &a.problems {
        println!("patronus-update: PROBLEM: {p}");
    }
    if !a.problems.is_empty() {
        return Ok(1);
    }
    // 10: the emerge before this step failed (its kernel hook) and the plan merged again since then succeeded
    Ok(if previous_rc != 0 && a.plan_rerun_ok {
        10
    } else {
        0
    })
}
