// area-order: 160
//! `patronus autoupdate`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Automatic updates of a full router (the hourly timer calls `run`; the engine decides)
    Autoupdate {
        #[command(subcommand)]
        action: AutoupdateCommands,
    },
}

#[derive(Subcommand)]
pub enum AutoupdateCommands {
    /// One trigger: in the window, on the policy's terms, with snapshot, health check and rollback (root)
    Run {
        /// Ignore the window and the once-a-night rule (policy None, holds, locks and HA still apply)
        #[arg(long)]
        now: bool,
    },
    /// The last result, reboot-needed, any interrupted run
    Status,
    /// What a run would do now (nothing is changed or contacted)
    Plan,
    /// Measure WAN, DNS, DHCP, firewall, VPN and the web page as the updater does
    Health,
    /// First thing at start-up (boot unit, before the Patronus services): finish or undo an update a power cut interrupted,
    /// and count the start of a machine whose new version is still on trial (root)
    Recover {
        /// Early start-up: nothing is restarted or measured
        #[arg(long)]
        boot: bool,
    },
    /// After the Patronus services started: measure a version on trial; healthy confirms it, worse than before the update
    /// takes the previous version back (root)
    Confirm,
    /// After an update (the manual `patronus update` calls it too): is the newest installed kernel startable (repaired when not),
    /// did Portage skip an update, are the directory modes right. Exit 1 = a problem is left (root)
    PostUpdate {
        /// Only look, change nothing
        #[arg(long)]
        check: bool,
        /// Exit status of the emerge that ran before (exit 10 here = that failure was made good by the repair)
        #[arg(long, default_value_t = 0)]
        previous_rc: i32,
    },
    /// HA pair: the peer's operator API key (read its update mark) and the minutes the first node must be healthy
    Ha {
        /// Operator API key made on the OTHER node
        #[arg(long)]
        peer_key: Option<String>,
        /// Minutes the first node must have been healthy before the second starts (default 30)
        #[arg(long)]
        soak_min: Option<u32>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Autoupdate { action } => match action {
            AutoupdateCommands::Run { now } => {
                let rc = commands::autoupdate::run(ctx.db.as_deref(), now).await?;
                if rc != 0 {
                    std::process::exit(rc);
                }
            }
            AutoupdateCommands::Status => commands::autoupdate::status(ctx.db.as_deref()).await?,
            AutoupdateCommands::Plan => commands::autoupdate::plan(ctx.db.as_deref()).await?,
            AutoupdateCommands::Health => commands::autoupdate::health(ctx.db.as_deref()).await?,
            AutoupdateCommands::Recover { boot } => {
                let rc = commands::autoupdate::recover(ctx.db.as_deref(), boot).await?;
                if rc != 0 {
                    std::process::exit(rc);
                }
            }
            AutoupdateCommands::Confirm => {
                let rc = commands::autoupdate::confirm(ctx.db.as_deref()).await?;
                if rc != 0 {
                    std::process::exit(rc);
                }
            }
            AutoupdateCommands::PostUpdate { check, previous_rc } => {
                let rc = commands::autoupdate::post_update(check, previous_rc)?;
                if rc != 0 {
                    std::process::exit(rc);
                }
            }
            AutoupdateCommands::Ha { peer_key, soak_min } => {
                commands::autoupdate::ha_settings(ctx.db.as_deref(), peer_key, soak_min).await?
            }
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("autoupdate", crate::help::OLD, "Old name of `patronus update auto`", "patronus autoupdate status"),
    crate::help::H("autoupdate run", "", "Run the automatic update if it is time", "patronus autoupdate run --now"),
    crate::help::H("autoupdate status", "", "Show the last result and any interrupted run", "patronus autoupdate status"),
    crate::help::H("autoupdate plan", "", "Show what an automatic update would do now", "patronus autoupdate plan"),
    crate::help::H("autoupdate health", "", "Measure WAN, DNS, DHCP, firewall, VPN and web UI", "patronus autoupdate health"),
    crate::help::H("autoupdate recover", "", "Finish or undo an update that a power cut stopped", "patronus autoupdate recover --boot"),
    crate::help::H("autoupdate confirm", "", "Keep a new version if it is healthy, else go back", "patronus autoupdate confirm"),
    crate::help::H("autoupdate ha", "", "Set how a pair of routers updates one after the other", "patronus autoupdate ha --soak-min 30"),
];
