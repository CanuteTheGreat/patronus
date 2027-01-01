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
    /// The networks this router joins as a client (Wi-Fi as a WAN uplink)
    #[cfg(all(feature = "wifi-client", any(feature = "web", feature = "web-multicall")))]
    Uplink {
        #[command(subcommand)]
        action: UplinkCommands,
    },
    /// Show the devices that are connected now
    Clients {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(crate::commands::netout::FORMATS))]
        output: String,
    },
    /// Disconnect one device from one network (it may join again)
    Kick {
        /// The network's port name, as `patronus wifi clients` shows it
        #[arg(long)]
        interface: String,
        /// The device's MAC address
        #[arg(long)]
        mac: String,
    },
    /// Keep a device off a network, or off all of them
    Block {
        /// The device's MAC address
        mac: String,
        /// One network (its id), default all networks
        #[arg(long)]
        network: Option<String>,
        /// Let the device back in instead
        #[arg(long)]
        unblock: bool,
    },
    /// Show the passphrase of a network
    Reveal {
        /// The network's id (see `patronus wifi ap show`)
        id: String,
    },
}

/// `wifi uplink ...`: the Wi-Fi client uplinks of the Uplinks page.
#[cfg(all(feature = "wifi-client", any(feature = "web", feature = "web-multicall")))]
#[derive(Subcommand)]
pub enum UplinkCommands {
    /// List the uplinks with their state
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(crate::commands::netout::FORMATS))]
        output: String,
    },
    /// Add or change the uplink on a device and apply it
    Set {
        /// The wireless device, for example wlan0
        device: String,
        /// Name of the network to join
        #[arg(long)]
        ssid: String,
        /// open, wpa2 or wpa3 (default wpa2)
        #[arg(long)]
        security: Option<String>,
        /// File with the passphrase (on change, without it the stored one stays)
        #[arg(long)]
        psk_file: Option<std::path::PathBuf>,
        /// Join only this access point (MAC address)
        #[arg(long)]
        bssid: Option<String>,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Keep it but do not join
        #[arg(long, conflicts_with = "enabled")]
        disabled: bool,
        /// Join again
        #[arg(long)]
        enabled: bool,
    },
    /// Remove the uplink of a device (wpa_supplicant stops)
    Delete {
        /// The wireless device
        device: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Wifi { action } => match action {
            #[cfg(all(feature = "wifi-client", any(feature = "web", feature = "web-multicall")))]
            WifiCmd::Uplink { action } => crate::commands::opsweb::uplink::run(action, ctx.db.as_deref()).await,
            WifiCmd::Ap { action } => {
                crate::areas::ap_wifi::run(crate::areas::ap_wifi::Cmd::ApWifi { action }, ctx).await
            }
            WifiCmd::Clients { output } => crate::commands::apwifi::clients(&output).await,
            WifiCmd::Kick { interface, mac } => crate::commands::apwifi::kick(&interface, &mac).await,
            WifiCmd::Block { mac, network, unblock } => {
                crate::commands::apwifi::block(&mac, network.as_deref(), unblock).await
            }
            WifiCmd::Reveal { id } => crate::commands::apwifi::reveal(&id).await,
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
    crate::help::H("wifi clients", "", "Show the devices connected to the networks", "patronus wifi clients"),
    crate::help::H("wifi uplink", "", "Join another Wi-Fi network as a WAN uplink", "patronus wifi uplink list"),
    crate::help::H("wifi uplink list", "", "List the uplinks with their state", "patronus wifi uplink list -o json"),
    crate::help::H("wifi uplink set", "", "Add or change the uplink on a device", "patronus wifi uplink set wlan1 --ssid Backup --psk-file /root/backup.psk"),
    crate::help::H("wifi uplink delete", "", "Remove the uplink of a device", "patronus wifi uplink delete wlan1"),
    crate::help::H("wifi kick", "", "Disconnect one device from a network", "patronus wifi kick --interface wlan0 --mac aa:bb:cc:dd:ee:ff"),
    crate::help::H("wifi block", "", "Keep a device off the networks", "patronus wifi block aa:bb:cc:dd:ee:ff\npatronus wifi block aa:bb:cc:dd:ee:ff --unblock"),
    crate::help::H("wifi reveal", "", "Show the passphrase of a network", "patronus wifi reveal home"),
    crate::help::H("wifi channel", "", "Show the channel of every network and re-check it", "patronus wifi channel status"),
    crate::help::H("wifi channel run", "", "Run the channel service of one network", "patronus wifi channel run home"),
    crate::help::H("wifi channel recheck", "", "Check the channel of one network now", "patronus wifi channel recheck home"),
    crate::help::H("wifi channel status", "", "Show the channel of every network", "patronus wifi channel status"),
];
