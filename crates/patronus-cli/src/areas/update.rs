// area-order: 150
//! `patronus update`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Updates: track and policy, status, check, apply (`patronus update` = status)
    Update {
        #[command(subcommand)]
        action: Option<UpdateCommands>,
    },
}

#[derive(Subcommand)]
pub enum UpdateCommands {
    /// Show (or with options set) the update channel and mirror
    Channel {
        /// stable, testing or daily (development = daily); the same setting as `update set --track`
        #[arg(long)]
        set: Option<String>,
        /// Overlay mirror (git or rsync URL; "" = the default)
        #[arg(long)]
        mirror: Option<String>,
        /// Binary package host URL, or "none"
        #[arg(long)]
        binhost: Option<String>,
    },
    /// Track and Updates: what is chosen, what is available, the window and the device's start time
    Settings,
    /// The tracks this machine can follow, each with its newest version and date
    Tracks,
    /// Change the update settings: --track stable|testing|daily, --updates none|in-series|all, --window HH:MM-HH:MM, --restart-in-window yes|no
    Set {
        /// stable, testing or daily (only a track that is offered)
        #[arg(long)]
        track: Option<String>,
        /// none, in-series or all
        #[arg(long, alias = "policy")]
        updates: Option<String>,
        /// Nightly window (local time), full routers: 03:00-05:00
        #[arg(long)]
        window: Option<String>,
        /// Small routers: allow the restart an update needs inside the window (yes or no)
        #[arg(long)]
        restart_in_window: Option<String>,
    },
    /// (Re)write Portage's update configuration from the current settings (repos.conf etc.); changes nothing else
    Configure,
    /// Sync the overlay and list pending updates (background job)
    Check {
        /// Do not sync the trees first
        #[arg(long)]
        no_sync: bool,
    },
    /// Update the Patronus package (or everything: --scope world)
    Apply {
        #[arg(long, default_value = "patronus")]
        scope: String,
    },
    /// The last check and the running/last job
    Status,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Update { action } => match action.unwrap_or(UpdateCommands::Status) {
            UpdateCommands::Channel {
                set,
                mirror,
                binhost,
            } => commands::update::channel(ctx.db.as_deref(), set, mirror, binhost).await?,
            UpdateCommands::Configure => commands::update::configure(ctx.db.as_deref()).await?,
            UpdateCommands::Check { no_sync } => {
                commands::update::job(ctx.db.as_deref(), "update_check", !no_sync, "world").await?
            }
            UpdateCommands::Apply { scope } => {
                commands::update::job(ctx.db.as_deref(), "update_apply", false, &scope).await?
            }
            UpdateCommands::Status => commands::update::full_status(ctx.db.as_deref()).await?,
            UpdateCommands::Settings => commands::update::settings(ctx.db.as_deref()).await?,
            UpdateCommands::Tracks => commands::update::tracks(ctx.db.as_deref()).await?,
            UpdateCommands::Set {
                track,
                updates,
                window,
                restart_in_window,
            } => {
                commands::update::set(ctx.db.as_deref(), track, updates, window, restart_in_window)
                    .await?
            }
        },
    }
    Ok(())
}
