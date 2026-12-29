// area-order: 270
//! `patronus cron`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Cron jobs: scheduled commands, written to /etc/cron.d/patronus-jobs
    Cron {
        #[command(subcommand)]
        action: CronCommands,
    },
}

#[derive(Subcommand)]
pub enum CronCommands {
    /// The stored jobs
    List,
    /// The cron file the enabled jobs render to
    Show,
    /// Live state: cronie installed/running, file present
    Status,
    /// Add a job, e.g. `patronus cron add backup "30 2 * * *" "/usr/local/bin/backup.sh" --user root`
    Add {
        /// Short unique name
        name: String,
        /// Five cron fields in one quoted argument: minute hour day-of-month month day-of-week
        schedule: String,
        /// One-line command (run by /bin/sh)
        command: String,
        /// Account to run as
        #[arg(long, default_value = "nobody", value_parser = ["nobody", "root"])]
        user: String,
        /// What the job is for
        #[arg(long)]
        description: Option<String>,
        /// Store it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a job by name
    Remove {
        /// Name of the job
        name: String,
    },
    /// Switch a job on
    Enable {
        /// Name of the job
        name: String,
    },
    /// Switch a job off (kept in the list, removed from the cron file)
    Disable {
        /// Name of the job
        name: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Cron { action } => {
            commands::cron::run(action, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("cron", crate::help::AUTO, "Run commands on a schedule", "patronus cron list"),
    crate::help::H("cron list", "", "List the jobs", "patronus cron list"),
    crate::help::H("cron show", "", "Show the cron file the jobs make", "patronus cron show"),
    crate::help::H("cron status", "", "Show whether cron runs and the file is there", "patronus cron status"),
    crate::help::H("cron add", "", "Add a job", "patronus cron add backup \"30 2 * * *\" /usr/local/bin/backup.sh --user root"),
    crate::help::H("cron remove", "", "Delete a job", "patronus cron remove backup"),
    crate::help::H("cron enable", "", "Switch a job on", "patronus cron enable backup"),
    crate::help::H("cron disable", "", "Switch a job off (it stays in the list)", "patronus cron disable backup"),
];
