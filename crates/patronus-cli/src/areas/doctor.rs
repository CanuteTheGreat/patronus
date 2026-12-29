// area-order: 30
//! `patronus doctor`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Check the setup: roles, links, addresses, dhcpcd.conf, DHCP server, DNS, firewall, web UI. PASS or FAIL per item with
    /// the exact fix; exits 1 when something fails.
    Doctor {
        /// Run the boot pass again (the same healing) before checking
        #[arg(long)]
        repair: bool,
        /// Write the support bundle (tar.gz under /root, secrets redacted) and print its path
        #[arg(long)]
        bundle: bool,
        /// Machine-readable result
        #[arg(long)]
        json: bool,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Doctor {
            repair,
            bundle,
            json,
        } => commands::doctor::run(ctx.db, repair, bundle, json).await?,
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("doctor", crate::help::ROUTER, "Check the setup and show the fix for each problem", "patronus doctor\npatronus doctor --bundle"),
];
