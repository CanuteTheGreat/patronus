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

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("edge", crate::help::VPN, "Join an SD-WAN overlay as an edge router", "patronus edge status"),
    crate::help::H("edge run", "", "Run the edge agent (the service does this)", "patronus edge run"),
    crate::help::H("edge sync", "", "Enroll, sync, measure and report once", "patronus edge sync"),
    crate::help::H("edge status", "", "Show what the agent did last", "patronus edge status"),
];
