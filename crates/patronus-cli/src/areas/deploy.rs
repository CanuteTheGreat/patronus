// area-order: 390
//! `patronus deploy`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{deploy};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Put a configuration export into force (like `config import`: replaces and applies, undone if it does not apply)
    Deploy {
        /// Configuration file
        file: PathBuf,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Deploy { file } => {
            deploy::handle_deploy(file, ctx.db.clone()).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("deploy", crate::help::OLD, "Old name of `patronus config deploy`", "patronus deploy export.json"),
];
