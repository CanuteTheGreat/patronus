// area-order: 400
//! `patronus validate`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{validate};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Check that a file is a Patronus configuration export that would import (writes nothing)
    Validate {
        /// Configuration file
        file: PathBuf,
    },
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Validate { file } => {
            validate::handle_validate(file).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("validate", crate::help::OLD, "Old name of `patronus config validate`", "patronus validate export.json"),
];
