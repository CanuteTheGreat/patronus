// area-order: 40
//! `patronus nic-identity`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Device names pinned to the NICs' permanent MACs: the boot-time restore that gives a
    /// NIC on another PCI slot its name back, status, manual pin / unpin
    #[command(name = "nic-identity")]
    NicIdentity {
        #[command(subcommand)]
        action: NicIdentityCommands,
    },
}

#[derive(Subcommand)]
pub enum NicIdentityCommands {
    /// Give every pinned NIC its pinned name back and record new NICs. `--boot` (the boot
    /// unit, before the network is configured) may take links down to rename them
    Restore {
        /// Run as the boot unit does: may take links down to rename them
        #[arg(long)]
        boot: bool,
    },
    /// Pins, NICs present, the live check and the last boot report
    Status {
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Pin NAME to the NIC that carries it now
    Pin {
        /// Interface name to keep (for example enp0s2)
        name: String,
        /// Adopt a different NIC for a name that is already pinned (a replaced card)
        #[arg(long)]
        replace: bool,
    },
    /// Drop the pin of NAME
    Unpin {
        /// Interface name whose pin is dropped
        name: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::NicIdentity { action } => match action {
            NicIdentityCommands::Restore { boot } => {
                commands::nic_identity::restore(ctx.db, boot).await?
            }
            NicIdentityCommands::Status { json } => {
                commands::nic_identity::status(ctx.db, json).await?
            }
            NicIdentityCommands::Pin { name, replace } => {
                commands::nic_identity::pin(ctx.db, name, replace).await?
            }
            NicIdentityCommands::Unpin { name } => {
                commands::nic_identity::unpin(ctx.db, name).await?
            }
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("nic-identity", crate::help::NET, "Keep the names of network cards stable", "patronus nic-identity status"),
    crate::help::H("nic-identity restore", "", "Give pinned cards their names back", "patronus nic-identity restore"),
    crate::help::H("nic-identity status", "", "Show the pinned names and the cards present", "patronus nic-identity status --json"),
    crate::help::H("nic-identity pin", "", "Pin a name to the card that has it now", "patronus nic-identity pin enp0s2"),
    crate::help::H("nic-identity unpin", "", "Drop the pin of a name", "patronus nic-identity unpin enp0s2"),
];
