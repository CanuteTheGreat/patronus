// area-order: 130
//! `patronus relay`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Inbound access through a relay host when a WAN has no public address
    /// (CGNAT backup line): settings, the relay host's config, live status
    /// (docs/INBOUND-RELAY.md)
    Relay {
        #[command(subcommand)]
        action: RelayCommands,
    },
}

#[derive(Subcommand)]
pub enum RelayCommands {
    /// Print the relay settings
    Show,
    /// Change relay settings (only the given ones)
    Set {
        /// WireGuard interface carrying the relay tunnel (empty = relay off)
        #[arg(long)]
        interface: Option<String>,
        /// The relay's public address(es) clients use (IPv4 and/or IPv6)
        #[arg(long)]
        public_address: Option<String>,
        /// fallback (DDNS publishes the relay only while no WAN has a public IPv4) or always
        #[arg(long)]
        mode: Option<String>,
        /// Public ports of the relay forwarded to the router, e.g. "udp/51820, tcp/443"
        #[arg(long)]
        forwards: Option<String>,
        /// Relay host: its public interface (empty = any)
        #[arg(long)]
        host_wan_interface: Option<String>,
        /// Relay host: name of the WireGuard interface it creates
        #[arg(long)]
        host_tunnel_interface: Option<String>,
    },
    /// Print the relay host's wg-quick configuration (no private key in it)
    HostConfig,
    /// Tunnel state, WAN addresses and what dynamic DNS publishes
    Status,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Relay { action } => match action {
            RelayCommands::Show => commands::relay::show(ctx.db).await?,
            RelayCommands::Set {
                interface,
                public_address,
                mode,
                forwards,
                host_wan_interface,
                host_tunnel_interface,
            } => {
                commands::relay::set(
                    ctx.db,
                    interface,
                    public_address,
                    mode,
                    forwards,
                    host_wan_interface,
                    host_tunnel_interface,
                )
                .await?
            }
            RelayCommands::HostConfig => commands::relay::host_config(ctx.db).await?,
            RelayCommands::Status => commands::relay::status(ctx.db).await?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("relay", crate::help::VPN, "Reach this router through a relay host (no public IP)", "patronus relay status"),
    crate::help::H("relay show", "", "Show the relay settings", "patronus relay show"),
    crate::help::H("relay set", "", "Change relay settings", "patronus relay set --mode wireguard --interface wg-relay"),
    crate::help::H("relay host-config", "", "Print the configuration for the relay host", "patronus relay host-config"),
    crate::help::H("relay status", "", "Show the tunnel, the WAN addresses and dynamic DNS", "patronus relay status"),
];
