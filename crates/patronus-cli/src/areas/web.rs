// area-order: 340
//! `patronus web`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{web};

#[derive(Subcommand)]
pub enum Cmd {
    /// Start the web management interface
    /// (what patronus-web.service's ExecStart actually invokes)
    Web {
        /// Bind address
        #[arg(short, long, default_value = "0.0.0.0:8080")]
        addr: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Web { addr } => {
            web::handle_web_command(addr, ctx.config, ctx.db).await?;
        }
    }
    Ok(())
}
