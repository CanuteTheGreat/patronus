// area-order: 280
//! `patronus kea-ddns`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Kea DDNS (USE=kea-ddns)
    KeaDdns {
        #[command(subcommand)]
        action: KeaDdnsCommands,
    },
}

#[derive(Subcommand)]
pub enum KeaDdnsCommands {
    /// Run the RFC 2136 receiver (what the patronus-daemon@kea-ddns-sink service does)
    Run {
        /// Generated receiver configuration (JSON)
        #[arg(long)]
        conf: PathBuf,
        /// Where to write the counters and the registered names (JSON), refreshed every few seconds
        #[arg(long)]
        stats: Option<PathBuf>,
    },
    /// Print the Kea DDNS configuration the stored settings resolve to (the secret is hidden)
    Show,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::KeaDdns { action } => {
            commands::keaddns::run(action, ctx.db).await?;
        }
    }
    Ok(())
}
