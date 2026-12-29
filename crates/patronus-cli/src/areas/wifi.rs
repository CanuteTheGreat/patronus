// area-order: 205
// area-cfg: feature = "wifi-ap"
//! `patronus wifi`: the Wi-Fi commands in one place (registered by build.rs). `wifi ap` is
//! `ap-wifi`, `wifi channel` is `wifi-chan`; the old names keep working.

use clap::Subcommand;
use crate::Ctx;

#[derive(Subcommand)]
pub enum Cmd {
    /// Access points and the channel they use
    Wifi {
        #[command(subcommand)]
        action: WifiCmd,
    },
}

#[derive(Subcommand)]
pub enum WifiCmd {
    /// Show, export, plan and apply the access-point settings
    Ap {
        #[command(subcommand)]
        action: crate::areas::ap_wifi::ApWifiCommands,
    },
    /// Show the channel of every network and re-check it
    Channel {
        #[command(subcommand)]
        action: crate::areas::wifi_chan::WifiChanCommands,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Wifi { action } => match action {
            WifiCmd::Ap { action } => {
                crate::areas::ap_wifi::run(crate::areas::ap_wifi::Cmd::ApWifi { action }, ctx).await
            }
            WifiCmd::Channel { action } => {
                crate::areas::wifi_chan::run(
                    crate::areas::wifi_chan::Cmd::WifiChan { action },
                    ctx,
                )
                .await
            }
        },
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("wifi", crate::help::WIFI, "Show and change access points and channels", "patronus wifi channel status\npatronus wifi ap show"),
    crate::help::H("wifi ap", "", "Show, export, plan and apply access-point settings", "patronus wifi ap show"),
    crate::help::H("wifi ap show", "", "Show the settings and the state of the radios", "patronus wifi ap show"),
    crate::help::H("wifi ap export", "", "Write the settings as a YAML document", "patronus wifi ap export > ap.yaml"),
    crate::help::H("wifi ap plan", "", "Show what a document would change (writes nothing)", "patronus wifi ap plan ap.yaml"),
    crate::help::H("wifi ap apply", "", "Apply a document and check every network", "patronus wifi ap apply ap.yaml"),
    crate::help::H("wifi channel", "", "Show the channel of every network and re-check it", "patronus wifi channel status"),
    crate::help::H("wifi channel run", "", "Run the channel service of one network", "patronus wifi channel run home"),
    crate::help::H("wifi channel recheck", "", "Check the channel of one network now", "patronus wifi channel recheck home"),
    crate::help::H("wifi channel status", "", "Show the channel of every network", "patronus wifi channel status"),
];
