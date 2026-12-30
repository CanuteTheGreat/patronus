// area-order: 421
// area-cfg: feature = "dhcp-server"
//! `patronus dhcp`: command definitions and dispatch (registered by build.rs).
//! The web page "DHCP Server" does the same through `patronus_network::lan_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::{ArgAction, Subcommand};
use patronus_network::dhcp;

#[derive(Subcommand)]
pub enum Cmd {
    /// DHCP server: address pools, fixed addresses, leases and the daemon
    Dhcp {
        #[command(subcommand)]
        action: DhcpCommands,
    },
}

#[derive(Subcommand)]
pub enum DhcpCommands {
    /// IPv4 pools: the address ranges the server hands out
    Pool {
        #[command(subcommand)]
        action: PoolCommands,
    },
    /// Static mappings: a fixed address for one device (by MAC)
    Static {
        #[command(subcommand)]
        action: StaticCommands,
    },
    /// The DHCP daemon and the RA daemon
    Settings {
        #[command(subcommand)]
        action: SettingsCommands,
    },
    /// List the current leases
    Leases {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
}

#[derive(Subcommand)]
pub enum PoolCommands {
    /// List the IPv4 pools (each with its static mappings in json)
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add an IPv4 pool on a network and apply it
    Add {
        /// @lan, @optN or a device name
        #[arg(long, default_value = dhcp::DEFAULT_INTERFACE)]
        interface: String,
        /// First address of the range
        #[arg(long)]
        range_start: String,
        /// Last address of the range
        #[arg(long)]
        range_end: String,
        /// Lease time in seconds (120 to 31536000)
        #[arg(long, default_value_t = dhcp::DEFAULT_LEASE_TIME)]
        lease_time: u32,
        /// Gateway handed to clients [default: the router]
        #[arg(long)]
        gateway: Option<String>,
        /// DNS servers, comma separated [default: the router]
        #[arg(long)]
        dns_servers: Option<String>,
        /// Domain name handed to clients
        #[arg(long)]
        domain: Option<String>,
        /// NTP servers, comma separated [default: the router if NTP is on]
        #[arg(long)]
        ntp_servers: Option<String>,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Hand out addresses from this pool (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        enabled: bool,
    },
    /// Delete a pool and its static mappings, and apply
    Delete {
        /// Pool id (see `patronus dhcp pool list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum StaticCommands {
    /// List the static mappings
    List {
        /// Only this pool (see `patronus dhcp pool list`)
        #[arg(long)]
        pool: Option<i64>,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a static mapping to a pool and apply it
    Add {
        /// Pool id (see `patronus dhcp pool list`)
        #[arg(long)]
        pool: i64,
        /// MAC address of the device
        #[arg(long)]
        mac: String,
        /// IPv4 address to give it
        #[arg(long)]
        ip: String,
        /// Hostname of the device
        #[arg(long)]
        hostname: Option<String>,
        /// Lease time in seconds, 0 = infinite [default: the pool's]
        #[arg(long)]
        lease_time: Option<u32>,
        /// Publish hostname.local-domain in DNS even while the device is offline
        #[arg(long)]
        dns_record: bool,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a static mapping and apply
    Delete {
        /// Mapping id (see `patronus dhcp static list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum SettingsCommands {
    /// Show the DHCP daemon and the RA daemon
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Choose the DHCP daemon and the RA daemon, and apply
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["backend", "ra_backend"])))]
    Set {
        /// DHCP daemon: auto picks Kea if installed
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(dhcp::BACKENDS))]
        backend: Option<String>,
        /// RA daemon (router advertisements)
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(dhcp::RA_BACKENDS))]
        ra_backend: Option<String>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Dhcp { action } => commands::dhcp::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("dhcp", crate::help::NET, "Hand out addresses to the devices on your networks", "patronus dhcp pool list\npatronus dhcp leases"),
    crate::help::H("dhcp pool", "", "Work with the IPv4 address pools", "patronus dhcp pool list"),
    crate::help::H("dhcp pool list", "", "List the IPv4 pools", "patronus dhcp pool list -o json"),
    crate::help::H("dhcp pool add", "", "Add an IPv4 pool", "patronus dhcp pool add --range-start 192.168.1.100 --range-end 192.168.1.199"),
    crate::help::H("dhcp pool delete", "", "Delete an IPv4 pool", "patronus dhcp pool delete 1"),
    crate::help::H("dhcp static", "", "Work with fixed addresses for single devices", "patronus dhcp static list"),
    crate::help::H("dhcp static list", "", "List the static mappings", "patronus dhcp static list --pool 1"),
    crate::help::H("dhcp static add", "", "Give a device a fixed address", "patronus dhcp static add --pool 1 --mac aa:bb:cc:dd:ee:ff --ip 192.168.1.50 --hostname printer"),
    crate::help::H("dhcp static delete", "", "Delete a static mapping", "patronus dhcp static delete 3"),
    crate::help::H("dhcp settings", "", "Show or choose the DHCP and RA daemons", "patronus dhcp settings show"),
    crate::help::H("dhcp settings show", "", "Show the DHCP daemon and the RA daemon", "patronus dhcp settings show -o json"),
    crate::help::H("dhcp settings set", "", "Choose the DHCP daemon and the RA daemon", "patronus dhcp settings set --backend kea"),
    crate::help::H("dhcp leases", "", "List the current leases", "patronus dhcp leases -o json"),
];
