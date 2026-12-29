// area-order: 220
//! `patronus init`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use colored::Colorize;
use crate::Ctx;
use crate::commands::{init};

#[derive(Subcommand)]
pub enum Cmd {
    /// Initialize a new Patronus deployment
    Init {
        /// Deployment name
        #[arg(short, long)]
        name: String,

        /// Organization name
        #[arg(short, long)]
        org: Option<String>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Init { name, org } => {
            println!("{}", "Initializing Patronus SD-WAN...".bright_blue().bold());
            init::handle_init(name, org, ctx.config).await?;
        }
    }
    Ok(())
}
