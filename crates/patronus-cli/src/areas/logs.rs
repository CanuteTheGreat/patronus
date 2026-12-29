// area-order: 10
//! `patronus logs`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;

#[derive(Subcommand)]
pub enum Cmd {
    /// Read the previous boot's embedded system, service, and kernel log checkpoint.
    Logs {
        /// Read the previous boot instead of the live log.
        #[arg(long, required = true)]
        previous_boot: bool,
    },
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Logs { previous_boot: _ } => {
            use std::io::Write;
            let archive = patronus_core::boot_logs::previous_boot()
                .map_err(|error| anyhow::anyhow!("Previous boot log unavailable: {error}"))?;
            std::io::stdout().lock().write_all(&archive)?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("logs", crate::help::ROUTER, "Show the log of the previous boot", "patronus logs --previous-boot"),
];
