// area-order: 140
//! `patronus ipdb`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// DB-IP lite country + ASN databases for the traffic insight (the
    /// monthly update job runs `patronus ipdb update`)
    Ipdb {
        #[command(subcommand)]
        action: IpdbCommands,
    },
}

#[derive(Subcommand)]
pub enum IpdbCommands {
    /// Download the country and ASN databases when they are due
    Update {
        /// Download even if the current files are fresh
        #[arg(long)]
        force: bool,
    },
    /// Show the files, their age and the last result
    Status,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Ipdb { action } => match action {
            IpdbCommands::Update { force } => commands::ipdb::update(ctx.db, force).await?,
            IpdbCommands::Status => commands::ipdb::status(ctx.db).await?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("ipdb", crate::help::FW, "Keep the country and ASN databases up to date", "patronus ipdb status"),
    crate::help::H("ipdb update", "", "Download the databases when they are due", "patronus ipdb update --force"),
    crate::help::H("ipdb status", "", "Show the database files, their age and the last result", "patronus ipdb status"),
];
