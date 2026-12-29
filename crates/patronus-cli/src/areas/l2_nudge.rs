// area-order: 90
// area-cfg: feature = "wifi-ap"
//! `patronus l2-nudge`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Called by `ap-event` when a station is authorised on this access point: tells it where the gateway is (a unicast
    /// ARP reply / neighbour advertisement, to that station only) so a roam does not stall on its 1 s ARP retry
    #[command(name = "l2-nudge", hide = true)]
    L2Nudge {
        /// bridge the station is behind (br-lan)
        #[arg(long)]
        iface: String,
        /// the station's MAC
        #[arg(long)]
        station: String,
        /// the station's IPv4 address, when known
        #[arg(long)]
        station_ip: Option<std::net::Ipv4Addr>,
        /// IPv4 address of the gateway
        #[arg(long)]
        gw_ip: Option<std::net::Ipv4Addr>,
        /// MAC address of the gateway
        #[arg(long)]
        gw_mac: Option<String>,
        /// the router's link-local IPv6 address
        #[arg(long)]
        router6: Option<std::net::Ipv6Addr>,
        /// MAC address of the IPv6 router
        #[arg(long)]
        router6_mac: Option<String>,
    },
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::L2Nudge {
            iface,
            station,
            station_ip,
            gw_ip,
            gw_mac,
            router6,
            router6_mac,
        } => {
            let gw = gw_ip.zip(gw_mac.as_deref());
            let r6 = router6.zip(router6_mac.as_deref());
            commands::l2nudge::run(&iface, &station, station_ip, gw, r6)?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("l2-nudge", crate::help::SERVICES, "Tell a new station where the gateway is (hostapd)", "patronus l2-nudge --iface wlan0 --station aa:bb:cc:dd:ee:ff"),
];
