// area-order: 380
//! `patronus daemon`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{daemon};

#[derive(Subcommand)]
pub enum Cmd {
    /// Start the control plane daemon
    Daemon {
        /// Bind address
        #[arg(short, long, default_value = "0.0.0.0:8080")]
        bind: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Daemon { bind } => {
            daemon::handle_daemon(bind, ctx.config).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("daemon", crate::help::SAMPLES, "Print a sample control plane start banner", "patronus daemon --bind 0.0.0.0:8080"),
];
