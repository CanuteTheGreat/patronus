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
