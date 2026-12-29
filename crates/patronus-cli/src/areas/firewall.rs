// area-order: 350
//! `patronus firewall`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{firewall};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Manage nftables firewall rules
    /// (what patronus-firewall.service's ExecStart/ExecStop actually invoke)
    Firewall {
        #[command(subcommand)]
        action: FirewallCommands,
    },
}

#[derive(Subcommand)]
pub enum FirewallCommands {
    /// Load every stored filter + NAT rule into nftables (atomically);
    /// same as `patronus apply --phase firewall`
    Apply {
        /// Bootstrap file (see `patronus apply --help`)
        #[arg(long)]
        bootstrap: Option<PathBuf>,

        /// Print the nft script instead of loading it
        #[arg(long)]
        dry_run: bool,
    },

    /// Flush all Patronus-managed nftables rules
    Flush,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Firewall { action } => {
            firewall::handle_firewall_command(action, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("firewall", crate::help::FW, "Load or clear the firewall rules", "patronus firewall apply --dry-run"),
    crate::help::H("firewall apply", "", "Load every stored filter and NAT rule", "patronus firewall apply --dry-run"),
    crate::help::H("firewall flush", "", "Remove all rules Patronus loaded", "patronus firewall flush"),
];
