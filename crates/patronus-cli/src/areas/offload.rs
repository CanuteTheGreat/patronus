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
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Save and apply: INTERFACE is a device (enp0s3) or a role (@wan, @lan); FEATURE one of
    /// rx tx sg tso gso gro lro rxvlan txvlan rxhash; STATE on or off
    Set {
        interface: String,
        feature: String,
        state: String,
    },
    /// Stop managing a feature (the card keeps its present state until the next boot)
    Unset { interface: String, feature: String },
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
