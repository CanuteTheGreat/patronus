// area-order: 100
// area-cfg: feature = "wifi-ap"
//! `patronus wifi-chan`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Automatic Wi-Fi channel choice (USE=wifi-ap): the per-network service, a manual
    /// re-check, and the channel of every network with the reason
    #[command(name = "wifi-chan")]
    WifiChan {
        #[command(subcommand)]
        action: WifiChanCommands,
    },
}

#[derive(Subcommand)]
pub enum WifiChanCommands {
    /// The service of one network: nightly re-check and "re-check now" requests
    Run {
        /// Wi-Fi network name
        network: String,
    },
    /// One re-check now (samples, hysteresis, channel switch)
    Recheck {
        /// Wi-Fi network name
        network: String,
    },
    /// The channel of every network and the last decisions
    Status,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::WifiChan { action } => match action {
            WifiChanCommands::Run { network } => commands::wifi::chan_run(ctx.db, network).await?,
            WifiChanCommands::Recheck { network } => {
                commands::wifi::chan_recheck(ctx.db, network).await?
            }
            WifiChanCommands::Status => commands::wifi::chan_status(ctx.db).await?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("wifi-chan", crate::help::OLD, "Old name of `patronus wifi channel`", "patronus wifi-chan status"),
    crate::help::H("wifi-chan run", "", "Run the channel service of one network", "patronus wifi-chan run home"),
    crate::help::H("wifi-chan recheck", "", "Check the channel of one network now", "patronus wifi-chan recheck home"),
    crate::help::H("wifi-chan status", "", "Show the channel of every network", "patronus wifi-chan status"),
];
