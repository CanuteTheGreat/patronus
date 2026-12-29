// area-order: 120
//! `patronus applyd`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{applyd};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Root apply broker for patronus-web (runs one named applier on
    /// request over a unix socket; see patronus_network::applyd) and the
    /// periodic dynamic DNS refresh
    Applyd {
        /// Socket path [default: $PATRONUS_APPLYD_SOCKET or /run/patronus/applyd.sock]
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Group allowed to connect (patronus-web's group)
        #[arg(long, default_value = "patronus")]
        group: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Applyd { socket, group } => {
            applyd::run(ctx.db, socket, group).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("applyd", crate::help::SERVICES, "Run the helper that applies changes for the web UI", "patronus applyd"),
];
