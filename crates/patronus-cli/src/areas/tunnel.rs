// area-order: 240
//! `patronus tunnel`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{tunnel};

#[derive(Subcommand)]
pub enum Cmd {
    /// Manage tunnels
    Tunnel {
        #[command(subcommand)]
        action: TunnelCommands,
    },
}

#[derive(Subcommand)]
pub enum TunnelCommands {
    /// Create a new tunnel
    Create {
        /// Tunnel name
        name: String,

        /// Source site
        #[arg(short, long)]
        source: String,

        /// Destination site
        #[arg(short, long)]
        destination: String,

        /// Tunnel protocol (wireguard, ipsec, gre)
        #[arg(short, long, default_value = "wireguard")]
        protocol: String,
    },

    /// List all tunnels
    List,

    /// Show tunnel details
    Show {
        /// Tunnel name or ID
        tunnel: String,
    },

    /// Start a tunnel
    Start {
        /// Tunnel name or ID
        tunnel: String,
    },

    /// Stop a tunnel
    Stop {
        /// Tunnel name or ID
        tunnel: String,
    },

    /// Delete a tunnel
    Delete {
        /// Tunnel name or ID
        tunnel: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Tunnel { action } => {
            tunnel::handle_tunnel_command(action, ctx.config).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("tunnel", crate::help::SAMPLES, "Removed: use the web page VPN > WireGuard", "patronus tunnel list"),
    crate::help::H("tunnel create", "", "Removed: use the web page VPN > WireGuard", "patronus tunnel create t1 --source hq --destination branch"),
    crate::help::H("tunnel list", "", "Removed: use the web page VPN > WireGuard", "patronus tunnel list"),
    crate::help::H("tunnel show", "", "Removed: use the web page VPN > WireGuard", "patronus tunnel show t1"),
    crate::help::H("tunnel start", "", "Removed: use the web page VPN > WireGuard", "patronus tunnel start t1"),
    crate::help::H("tunnel stop", "", "Removed: use the web page VPN > WireGuard", "patronus tunnel stop t1"),
    crate::help::H("tunnel delete", "", "Removed: use the web page VPN > WireGuard", "patronus tunnel delete t1"),
];
