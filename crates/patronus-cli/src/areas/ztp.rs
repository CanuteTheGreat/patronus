// area-order: 110
//! `patronus ztp`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Zero-touch provisioning: fetch the configuration named in the
    /// [provisioning] section of patronus.toml (url, optional
    /// passphrase_file for an encrypted bundle), import it and apply it.
    /// Runs once (a marker is kept in the store); --force repeats it.
    Ztp {
        /// Bootstrap file [default: $PATRONUS_BOOTSTRAP or /etc/patronus/patronus.toml]
        #[arg(long)]
        bootstrap: Option<PathBuf>,
        /// Provision again although it already happened
        #[arg(long)]
        force: bool,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Ztp { bootstrap, force } => {
            commands::ztp::run(ctx.db, bootstrap, force).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("ztp", crate::help::AUTO, "Fetch and apply the first configuration from a server", "patronus ztp\npatronus ztp --force"),
];
