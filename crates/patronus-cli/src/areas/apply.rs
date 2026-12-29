// area-order: 20
//! `patronus apply`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{apply};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Apply the whole stored configuration to the system, in dependency
    /// order: sysctl -> interfaces/VLANs -> routes -> firewall/NAT ->
    /// services. Seeds the safe default ruleset on first boot. This is what
    /// the boot unit runs.
    Apply {
        /// Bootstrap file with [network] wan_interface/lan_interface
        /// [default: $PATRONUS_BOOTSTRAP or /etc/patronus/patronus.toml]
        #[arg(long)]
        bootstrap: Option<PathBuf>,

        /// Only these phases (sysctl, interfaces, routes, firewall, services)
        #[arg(long = "phase")]
        phases: Vec<String>,

        /// Print what would be applied (nft script, sysctls, ...) and change nothing
        #[arg(long)]
        dry_run: bool,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Apply {
            bootstrap,
            phases,
            dry_run,
        } => {
            apply::run(apply::ApplyOptions {
                db: ctx.db,
                bootstrap,
                phases: apply::parse_phases(&phases)?,
                dry_run,
            })
            .await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("apply", crate::help::ROUTER, "Apply the stored settings to this router", "patronus apply --dry-run\npatronus apply --phase firewall"),
];
