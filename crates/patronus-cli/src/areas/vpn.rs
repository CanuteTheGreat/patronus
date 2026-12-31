// area-order: 150
// area-cfg: feature = "vpn-wireguard"
//! `patronus vpn`: command definitions and dispatch (registered by build.rs).

use crate::commands::{self, output::Output};
use crate::Ctx;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// VPN tunnels: WireGuard tunnels, peers and client configs (VPN page)
    Vpn {
        #[command(subcommand)]
        action: VpnCommands,
    },
}

#[derive(Subcommand)]
pub enum VpnCommands {
    /// WireGuard tunnels and their peers
    Wireguard {
        #[command(subcommand)]
        action: WireguardCommands,
    },
}

#[derive(Subcommand)]
pub enum WireguardCommands {
    /// WireGuard tunnels: list, add, change, delete
    Tunnel {
        #[command(subcommand)]
        action: TunnelCommands,
    },
    /// WireGuard peers (phones, laptops, other sites): list, add, change, delete
    Peer {
        #[command(subcommand)]
        action: PeerCommands,
    },
    /// The client config of a peer that Patronus made the keys for
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
}

#[derive(Subcommand)]
pub enum TunnelCommands {
    /// List the WireGuard tunnels (the private key is never shown)
    List {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = Output::Text)]
        output: Output,
    },
    /// Add a WireGuard tunnel with a new key pair, and apply it
    Add {
        /// Interface name, for example wg0 [default: the first free wgN]
        name: Option<String>,
        /// Listen port, 1-65535 [default: the first free port from 51820]
        #[arg(long, value_name = "PORT")]
        listen_port: Option<u16>,
        /// Tunnel addresses, for example "10.99.0.1/24, fd00:99::1/64"
        #[arg(long, value_name = "ADDRESSES")]
        addresses: Option<String>,
        /// Public endpoint for client configs, for example vpn.example.org
        #[arg(long, value_name = "HOST")]
        endpoint: Option<String>,
        /// DNS server(s) the clients use, for example 10.99.0.1
        #[arg(long, value_name = "ADDRESSES")]
        client_dns: Option<String>,
        /// What clients send through the tunnel [default: 0.0.0.0/0, ::/0]
        #[arg(long, visible_alias = "client-routes", value_name = "NETWORKS")]
        client_allowed_ips: Option<String>,
        /// MTU, 1280-9000 [default: 1420]
        #[arg(long, value_name = "BYTES")]
        mtu: Option<u32>,
        /// A note about the tunnel
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Add it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Change a WireGuard tunnel: only the options you give are changed, and it is applied
    Edit {
        /// Interface name (see `patronus vpn wireguard tunnel list`)
        name: String,
        /// Give the tunnel another interface name
        #[arg(long, value_name = "NAME")]
        new_name: Option<String>,
        /// Listen port, 1-65535
        #[arg(long, value_name = "PORT")]
        listen_port: Option<u16>,
        /// Tunnel addresses, for example "10.99.0.1/24, fd00:99::1/64" ("" = none)
        #[arg(long, value_name = "ADDRESSES")]
        addresses: Option<String>,
        /// Public endpoint for client configs, for example vpn.example.org ("" = none)
        #[arg(long, value_name = "HOST")]
        endpoint: Option<String>,
        /// DNS server(s) the clients use, for example 10.99.0.1 ("" = none)
        #[arg(long, value_name = "ADDRESSES")]
        client_dns: Option<String>,
        /// What clients send through the tunnel
        #[arg(long, visible_alias = "client-routes", value_name = "NETWORKS")]
        client_allowed_ips: Option<String>,
        /// MTU, 1280-9000 (0 = the default 1420)
        #[arg(long, value_name = "BYTES")]
        mtu: Option<u32>,
        /// A note about the tunnel
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Switch the tunnel on
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Switch the tunnel off
        #[arg(long)]
        disable: bool,
        /// Make a new key pair for the tunnel (every peer needs the new public key)
        #[arg(long)]
        new_key: bool,
    },
    /// Delete a WireGuard tunnel and its peers, and apply that
    Delete {
        /// Interface name (see `patronus vpn wireguard tunnel list`)
        name: String,
    },
}

#[derive(Subcommand)]
pub enum PeerCommands {
    /// List the WireGuard peers (keys are never shown)
    List {
        /// Only the peers of this tunnel
        #[arg(long, value_name = "NAME")]
        tunnel: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = Output::Text)]
        output: Output,
    },
    /// Add a peer to a tunnel, and apply it
    Add {
        /// Peer name, for example laptop
        name: String,
        /// Tunnel [default: the first tunnel]
        #[arg(long, value_name = "NAME")]
        tunnel: Option<String>,
        /// The peer's public key [default: Patronus makes the peer's key pair]
        #[arg(long, value_name = "KEY")]
        public_key: Option<String>,
        /// Allowed IPs, for example 10.99.0.2/32 [default: the next free address]
        #[arg(long, value_name = "NETWORKS")]
        allowed_ips: Option<String>,
        /// Endpoint of a site-to-site peer, for example 198.51.100.2:51820
        #[arg(long, value_name = "HOST:PORT")]
        endpoint: Option<String>,
        /// Keepalive in seconds, 0-65535 (0 = off)
        #[arg(long, visible_alias = "keepalive", value_name = "SECONDS")]
        persistent_keepalive: Option<u16>,
        /// Make a pre-shared key for the peer
        #[arg(long)]
        preshared_key: bool,
        /// A note about the peer
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Add it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Change a peer: only the options you give are changed, and it is applied
    Edit {
        /// Peer id (see `patronus vpn wireguard peer list`)
        id: i64,
        /// New name of the peer
        #[arg(long)]
        name: Option<String>,
        /// Move the peer to another tunnel
        #[arg(long, value_name = "NAME")]
        tunnel: Option<String>,
        /// The peer's public key
        #[arg(long, value_name = "KEY")]
        public_key: Option<String>,
        /// Allowed IPs, for example 10.99.0.2/32
        #[arg(long, value_name = "NETWORKS")]
        allowed_ips: Option<String>,
        /// Endpoint of a site-to-site peer, for example 198.51.100.2:51820 ("" = none)
        #[arg(long, value_name = "HOST:PORT")]
        endpoint: Option<String>,
        /// Keepalive in seconds, 0-65535 (0 = off)
        #[arg(long, visible_alias = "keepalive", value_name = "SECONDS")]
        persistent_keepalive: Option<u16>,
        /// Make a pre-shared key for the peer
        #[arg(long, conflicts_with = "no_preshared_key")]
        preshared_key: bool,
        /// Remove the peer's pre-shared key
        #[arg(long)]
        no_preshared_key: bool,
        /// A note about the peer
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Switch the peer on
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Switch the peer off
        #[arg(long)]
        disable: bool,
    },
    /// Delete a peer, and apply that
    Delete {
        /// Peer id (see `patronus vpn wireguard peer list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum ConfigCommands {
    /// Print the client config of a peer (it holds the peer's private key: keep it safe)
    Show {
        /// Peer id (see `patronus vpn wireguard peer list`)
        peer: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    commands::vpn::run(cmd, ctx.db).await
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("vpn", crate::help::VPN, "Set up VPN tunnels and their peers", "patronus vpn wireguard tunnel list"),
    crate::help::H("vpn wireguard", "", "Set up WireGuard tunnels and peers", "patronus vpn wireguard peer list"),
    crate::help::H("vpn wireguard tunnel", "", "List, add, change and delete WireGuard tunnels", "patronus vpn wireguard tunnel list"),
    crate::help::H("vpn wireguard tunnel list", "", "List the WireGuard tunnels", "patronus vpn wireguard tunnel list -o json"),
    crate::help::H("vpn wireguard tunnel add", "", "Add a WireGuard tunnel", "patronus vpn wireguard tunnel add wg0 --addresses 10.99.0.1/24 --endpoint vpn.example.org"),
    crate::help::H("vpn wireguard tunnel edit", "", "Change a WireGuard tunnel", "patronus vpn wireguard tunnel edit wg0 --endpoint vpn2.example.org\npatronus vpn wireguard tunnel edit wg0 --disable"),
    crate::help::H("vpn wireguard tunnel delete", "", "Delete a WireGuard tunnel and its peers", "patronus vpn wireguard tunnel delete wg0"),
    crate::help::H("vpn wireguard peer", "", "List, add, change and delete WireGuard peers", "patronus vpn wireguard peer list"),
    crate::help::H("vpn wireguard peer list", "", "List the WireGuard peers", "patronus vpn wireguard peer list --tunnel wg0 -o json"),
    crate::help::H("vpn wireguard peer add", "", "Add a WireGuard peer", "patronus vpn wireguard peer add laptop --tunnel wg0"),
    crate::help::H("vpn wireguard peer edit", "", "Change a WireGuard peer", "patronus vpn wireguard peer edit 3 --allowed-ips 10.99.0.9/32\npatronus vpn wireguard peer edit 3 --disable"),
    crate::help::H("vpn wireguard peer delete", "", "Delete a WireGuard peer", "patronus vpn wireguard peer delete 3"),
    crate::help::H("vpn wireguard config", "", "Show the client config of a WireGuard peer", "patronus vpn wireguard config show 3"),
    crate::help::H("vpn wireguard config show", "", "Show the client config of a WireGuard peer", "patronus vpn wireguard config show 3"),
];
