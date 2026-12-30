// area-order: 410
//! `patronus metrics`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{metrics};

#[derive(Subcommand)]
pub enum Cmd {
    /// Show traffic, link health and speed of interfaces
    Metrics {
        #[command(subcommand)]
        action: MetricsCommands,
    },
}

#[derive(Subcommand)]
pub enum MetricsCommands {
    /// Show how much each interface has sent and received
    Traffic,

    /// Show link state, speed and errors of each interface
    Health,

    /// Show the speed on each interface right now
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

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("metrics", crate::help::NET, "Show traffic, link health and speed of interfaces", "patronus metrics traffic"),
    crate::help::H("metrics traffic", "", "Show how much each interface has sent and received", "patronus metrics traffic"),
    crate::help::H("metrics health", "", "Show link state, speed and errors of each interface", "patronus metrics health"),
    crate::help::H("metrics bandwidth", "", "Show the speed on each interface right now", "patronus metrics bandwidth"),
];
