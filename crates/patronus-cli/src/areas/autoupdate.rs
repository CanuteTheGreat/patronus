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
            AutoupdateCommands::Ha { peer_key, soak_min } => {
                commands::autoupdate::ha_settings(ctx.db.as_deref(), peer_key, soak_min).await?
            }
        },
    }
    Ok(())
}
