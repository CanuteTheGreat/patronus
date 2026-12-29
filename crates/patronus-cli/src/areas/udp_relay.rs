// area-order: 290
//! `patronus udp-relay`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// UDP broadcast relay (USE=udp-relay)
    UdpRelay {
        #[command(subcommand)]
        action: UdpRelayCommands,
    },
}

#[derive(Subcommand)]
pub enum UdpRelayCommands {
    /// Run the relay (what the patronus-daemon@udp-relay service does)
    Run {
        /// Generated relay configuration (JSON)
        #[arg(long)]
        conf: PathBuf,
        /// Where to write the counters (JSON), refreshed every 2 s
        #[arg(long)]
        stats: Option<PathBuf>,
    },
    /// Print the configuration the relay would run with, from the store
    Show,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::UdpRelay { action } => {
            commands::udprelay::run(action, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("udp-relay", crate::help::NET, "Relay UDP broadcasts between networks", "patronus udp-relay show"),
    crate::help::H("udp-relay run", "", "Run the relay (the service does this)", "patronus udp-relay run --conf /etc/patronus/udp-relay.json"),
    crate::help::H("udp-relay show", "", "Show the settings the relay would use", "patronus udp-relay show"),
];
