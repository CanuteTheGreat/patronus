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

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("metrics", crate::help::SAMPLES, "Show sample traffic figures (not live data)", "patronus metrics traffic"),
    crate::help::H("metrics traffic", "", "Show sample traffic figures (not live data)", "patronus metrics traffic"),
    crate::help::H("metrics health", "", "Show sample link health (not live data)", "patronus metrics health"),
    crate::help::H("metrics bandwidth", "", "Show sample bandwidth figures (not live data)", "patronus metrics bandwidth"),
];
