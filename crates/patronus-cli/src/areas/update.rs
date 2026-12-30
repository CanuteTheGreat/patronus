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
        /// What to update: patronus (default) or world (everything)
        #[arg(long, default_value = "patronus")]
        scope: String,
    },
    /// The last check and the running/last job
    Status,
    /// Automatic updates (window, health check, rollback): the same as `patronus autoupdate`
    Auto {
        #[command(subcommand)]
        action: crate::areas::autoupdate::AutoupdateCommands,
    },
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
            UpdateCommands::Auto { action } => {
                crate::areas::autoupdate::run(
                    crate::areas::autoupdate::Cmd::Autoupdate { action },
                    ctx,
                )
                .await?
            }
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

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("update", crate::help::UPD, "Check for updates and install them", "patronus update\npatronus update check"),
    crate::help::H("update channel", "", "Show or set the update channel and mirror", "patronus update channel --set stable"),
    crate::help::H("update settings", "", "Show the track, the policy and the update window", "patronus update settings"),
    crate::help::H("update tracks", "", "List the tracks this router can follow", "patronus update tracks"),
    crate::help::H("update set", "", "Change the update track, policy or window", "patronus update set --track stable --window 03:00-05:00"),
    crate::help::H("update configure", "", "Rewrite the package manager's update setup", "patronus update configure"),
    crate::help::H("update check", "", "Look for updates (syncs the trees first)", "patronus update check\npatronus update check --no-sync"),
    crate::help::H("update apply", "", "Install the updates now", "patronus update apply\npatronus update apply --scope world"),
    crate::help::H("update status", "", "Show the last check and the running job", "patronus update status"),
    crate::help::H("update auto", "", "Run and watch automatic updates", "patronus update auto status"),
    crate::help::H("update auto run", "", "Run the automatic update if it is time", "patronus update auto run --now"),
    crate::help::H("update auto status", "", "Show the last result and any interrupted run", "patronus update auto status"),
    crate::help::H("update auto plan", "", "Show what an automatic update would do now", "patronus update auto plan"),
    crate::help::H("update auto health", "", "Measure WAN, DNS, DHCP, firewall, VPN and web UI", "patronus update auto health"),
    crate::help::H("update auto recover", "", "Finish or undo an update that a power cut stopped", "patronus update auto recover --boot"),
    crate::help::H("update auto confirm", "", "Keep a new version if it is healthy, else go back", "patronus update auto confirm"),
    crate::help::H("update auto post-update", "", "Check the new kernel can start, repair it if not", "patronus update auto post-update --check"),
    crate::help::H("update auto ha", "", "Set how a pair of routers updates one after the other", "patronus update auto ha --soak-min 30"),
];
