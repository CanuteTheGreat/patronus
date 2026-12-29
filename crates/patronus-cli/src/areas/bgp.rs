// area-order: 330
//! `patronus bgp`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{bgp};

#[derive(Subcommand)]
pub enum Cmd {
    /// BGP routing management
    Bgp {
        #[command(subcommand)]
        action: BgpCommands,
    },
}

#[derive(Subcommand)]
pub enum BgpCommands {
    /// Configure BGP peer
    Peer {
        /// Peer IP address
        #[arg(short, long)]
        address: String,

        /// Peer AS number
        #[arg(short = 's', long)]
        asn: u32,

        /// Our AS number (default: the stored one, else 65001)
        #[arg(long)]
        local_asn: Option<u32>,

        /// Router ID (an IPv4 address); required the first time
        #[arg(long)]
        router_id: Option<String>,
    },

    /// Show BGP status
    Status,

    /// Show BGP routes
    Routes,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Bgp { action } => {
            bgp::handle_bgp_command(action, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("bgp", crate::help::NET, "Set up BGP peers and show their routes", "patronus bgp status"),
    crate::help::H("bgp peer", "", "Add or change a BGP peer", "patronus bgp peer --address 192.0.2.1 --asn 65001"),
    crate::help::H("bgp status", "", "Show the state of the BGP sessions", "patronus bgp status"),
    crate::help::H("bgp routes", "", "Show the routes learned by BGP", "patronus bgp routes"),
];
