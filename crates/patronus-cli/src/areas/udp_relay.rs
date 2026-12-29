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
