// area-order: 300
//! `patronus edge`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{edge};

#[derive(Subcommand)]
pub enum Cmd {
    /// SD-WAN edge agent (join the overlay of a Patronus SD-WAN dashboard)
    Edge {
        #[command(subcommand)]
        action: EdgeCommands,
    },
}

#[derive(Subcommand)]
pub enum EdgeCommands {
    /// Run the agent (what the patronus-daemon@edge-agent service does)
    Run,
    /// One enroll/sync/measure/report round, then exit
    Sync,
    /// What the agent last did
    Status,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Edge { action } => {
            edge::handle_edge_command(action, ctx.db).await?;
        }
    }
    Ok(())
}
