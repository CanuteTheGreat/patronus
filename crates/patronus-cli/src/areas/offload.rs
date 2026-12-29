// area-order: 50
//! `patronus offload`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// NIC offload tunables (checksum, TSO, GSO, GRO, LRO, VLAN offload; ethtool -K): what a card
    /// offers, set / unset a feature per interface, apply the stored settings
    Offload {
        #[command(subcommand)]
        action: OffloadCommands,
    },
}

#[derive(Subcommand)]
pub enum OffloadCommands {
    /// Features of every NIC (or DEVICE): state now, changeable or fixed, what is set
    Show {
        /// Only this device (default: every card)
        device: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Save and apply: INTERFACE is a device (enp0s3) or a role (@wan, @lan); FEATURE one of
    /// rx tx sg tso gso gro lro rxvlan txvlan rxhash; STATE on or off
    Set {
        /// Device (enp0s3) or role (@wan, @lan)
        interface: String,
        /// Feature: rx tx sg tso gso gro lro rxvlan txvlan
        feature: String,
        /// on or off
        state: String,
    },
    /// Stop managing a feature (the card keeps its present state until the next boot)
    Unset {
        /// Device (enp0s3) or role (@wan, @lan)
        interface: String,
        /// Feature to stop managing
        feature: String,
    },
    /// Make the kernel match the stored settings (the boot does this too)
    Apply,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Offload { action } => match action {
            OffloadCommands::Show { device, json } => {
                commands::offload::show(ctx.db, device, json).await?
            }
            OffloadCommands::Set {
                interface,
                feature,
                state,
            } => commands::offload::set(ctx.db, interface, feature, state).await?,
            OffloadCommands::Unset { interface, feature } => {
                commands::offload::unset(ctx.db, interface, feature).await?
            }
            OffloadCommands::Apply => commands::offload::apply(ctx.db).await?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("offload", crate::help::NET, "Tune the speed features of a network card", "patronus offload show"),
    crate::help::H("offload show", "", "Show what each card offers and what is set", "patronus offload show enp0s3"),
    crate::help::H("offload set", "", "Switch a card feature on or off", "patronus offload set @wan gro off"),
    crate::help::H("offload unset", "", "Stop managing a card feature", "patronus offload unset @wan gro"),
    crate::help::H("offload apply", "", "Make the cards match the stored settings", "patronus offload apply"),
];
