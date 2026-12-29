// area-order: 80
// area-cfg: feature = "wifi-ap"
//! `patronus wifi-event`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Called by hostapd (through `hostapd_cli -a`) when a station joins with
    /// a Patronus key id: a pending Wi-Fi device learns its MAC (USE=wifi-ap)
    #[command(name = "wifi-event", hide = true)]
    WifiEvent {
        /// hostapd interface
        iface: String,
        /// station MAC
        mac: String,
        /// `dev-<id>`
        keyid: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::WifiEvent { iface, mac, keyid } => {
            commands::wifi::event(ctx.db, iface, mac, keyid).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("wifi-event", crate::help::SERVICES, "Handle a station that joined (hostapd calls this)", "patronus wifi-event wlan0 aa:bb:cc:dd:ee:ff KEYID"),
];
