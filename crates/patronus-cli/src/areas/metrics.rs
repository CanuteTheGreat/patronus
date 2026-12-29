// area-order: 410
//! `patronus metrics`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{metrics};

#[derive(Subcommand)]
pub enum Cmd {
    /// Show metrics and statistics
    Metrics {
        #[command(subcommand)]
        action: MetricsCommands,
    },
}

#[derive(Subcommand)]
pub enum MetricsCommands {
    /// Show traffic statistics
    Traffic,

    /// Show link health
    Health,

    /// Show bandwidth usage
    Bandwidth,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Metrics { action } => {
            metrics::handle_metrics_command(action, ctx.config).await?;
        }
    }
    Ok(())
}
