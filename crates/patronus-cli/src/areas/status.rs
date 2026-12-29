// area-order: 370
//! `patronus status`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{status};

#[derive(Subcommand)]
pub enum Cmd {
    /// Show system status
    Status {
        /// Show detailed status
        #[arg(short, long)]
        detailed: bool,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Status { detailed } => {
            status::handle_status(detailed, ctx.db).await?;
        }
    }
    Ok(())
}
