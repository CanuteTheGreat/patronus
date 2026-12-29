// area-order: 310
// area-cfg: feature = "ha"
//! `patronus ha`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
#[allow(clippy::enum_variant_names)]
pub enum Cmd {
    /// HA WAN self-fencing controller (USE=ha)
    HaFence {
        #[command(subcommand)]
        action: commands::hafence::HaFenceCommands,
    },
    /// HA v2 WAN gate runtime (USE=ha, off unless ha.v2)
    HaGate {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// HA v2 lease sync service (USE=ha, off unless ha.v2)
    HaLink {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// HA v2 shared LAN identity pieces (USE=ha, off unless ha.v2)
    HaIdentity {
        #[command(subcommand)]
        action: commands::haidentity::HaIdentityCommands,
    },
    /// HA configuration sync and passive standby, headless (USE=ha)
    #[cfg(all(feature = "ha", feature = "web"))]
    HaSync {
        #[command(subcommand)]
        action: commands::hasync::HaSyncCommands,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::HaFence { action } => {
            commands::hafence::run(action)?;
        }
        Cmd::HaGate { args } => {
            commands::haidentity::run_gate(args)?;
        }
        Cmd::HaLink { args } => {
            commands::haidentity::run_link(args)?;
        }
        Cmd::HaIdentity { action } => {
            commands::haidentity::run(action)?;
        }
        #[cfg(all(feature = "ha", feature = "web"))]
        Cmd::HaSync { action } => {
            commands::hasync::run(action, ctx.db).await?;
        }
    }
    Ok(())
}
