//! `patronus update-settings`: the owner's update settings as `KEY=VALUE` lines for the small routers' updater
//! (`ci/embedded-common/patronus-update`, a shell script that cannot open the store). Read only: nothing here writes
//! the store, and the values are the ones `patronus_config::update_policy::load` gives (the defaults when nothing is set:
//! policy none, so a device that never chose does not update by itself).

use super::apply;
use patronus_config::update_policy;
use std::path::PathBuf;

pub async fn run(db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = apply::open_store(db.as_deref()).await?;
    let c = update_policy::load(&store).await;
    println!("UPDATE_TRACK={}", c.track.as_str());
    println!("UPDATE_POLICY={}", c.policy.as_str());
    println!(
        "UPDATE_ORIGIN={}",
        if c.default_origin { "default" } else { "user" }
    );
    println!("UPDATE_WINDOW_START={}", c.window_start);
    println!("UPDATE_WINDOW_END={}", c.window_end);
    if let Some(o) = c.offset_min {
        println!("UPDATE_OFFSET_MIN={o}");
    }
    println!(
        "UPDATE_RESTART_IN_WINDOW={}",
        if c.restart_in_window { "yes" } else { "no" }
    );
    Ok(())
}
