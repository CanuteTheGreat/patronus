// area-order: 421
// area-cfg: feature = "dhcp-server"
//! `patronus dhcp`: command definitions and dispatch (registered by build.rs).
//! The web page "DHCP Server" does the same through `patronus_network::lan_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::{ArgAction, Subcommand};
use patronus_network::{dhcp, dhcp6, ra};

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
    /// IPv6 address pools (DHCPv6): the addresses the server hands out over IPv6
    V6 {
        #[command(subcommand)]
        action: V6Commands,
    },
    /// Router advertisements: how devices get an IPv6 prefix and default route
    Ra {
        #[command(subcommand)]
        action: RaCommands,
    },
    /// DHCP relays: forward requests from a network to a DHCP server elsewhere
    Relay {
        #[command(subcommand)]
        action: RelayCommands,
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
    /// Change an IPv4 pool and apply it
    ///
    /// Only the options you give change. An empty value ("") clears a text option.
    Edit {
        /// Pool id (see `patronus dhcp pool list`)
        id: i64,
        /// @lan, @optN or a device name
        #[arg(long)]
        interface: Option<String>,
        /// First address of the range
        #[arg(long)]
        range_start: Option<String>,
        /// Last address of the range
        #[arg(long)]
        range_end: Option<String>,
        /// Lease time in seconds (120 to 31536000)
        #[arg(long)]
        lease_time: Option<u32>,
        /// Gateway handed to clients ("" = the router)
        #[arg(long)]
        gateway: Option<String>,
        /// DNS servers, comma separated ("" = the router)
        #[arg(long)]
        dns_servers: Option<String>,
        /// Domain name handed to clients ("" = none)
        #[arg(long)]
        domain: Option<String>,
        /// NTP servers, comma separated ("" = the router if NTP is on)
        #[arg(long)]
        ntp_servers: Option<String>,
        /// Free text shown in the list ("" = none)
        #[arg(long)]
        description: Option<String>,
        /// Hand out addresses from this pool (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: Option<bool>,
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
    /// Change a static mapping and apply it
    ///
    /// Only the options you give change. An empty value ("") clears a text option.
    Edit {
        /// Mapping id (see `patronus dhcp static list`)
        id: i64,
        /// MAC address of the device
        #[arg(long)]
        mac: Option<String>,
        /// IPv4 address to give it
        #[arg(long)]
        ip: Option<String>,
        /// Hostname of the device ("" = none)
        #[arg(long)]
        hostname: Option<String>,
        /// Lease time in seconds, 0 = infinite
        #[arg(long, conflicts_with = "pool_lease_time")]
        lease_time: Option<u32>,
        /// Use the pool's lease time again
        #[arg(long)]
        pool_lease_time: bool,
        /// Publish hostname.local-domain in DNS even while the device is offline (true or false)
        #[arg(long, action = ArgAction::Set)]
        dns_record: Option<bool>,
        /// Free text shown in the list ("" = none)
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
pub enum V6Commands {
    /// List the IPv6 pools
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add an IPv6 pool on a network and apply it
    Add {
        /// @lan, @optN or a device name
        #[arg(long, default_value = dhcp::DEFAULT_INTERFACE)]
        interface: String,
        /// First address of the range (::1000 follows a delegated prefix)
        #[arg(long)]
        range_start: String,
        /// Last address of the range
        #[arg(long)]
        range_end: String,
        /// Prefix length (48 to 128)
        #[arg(long, default_value_t = dhcp6::DEFAULT_PREFIX_LEN)]
        prefix_len: u8,
        /// Lease time in seconds (120 to 31536000)
        #[arg(long, default_value_t = dhcp::DEFAULT_LEASE_TIME)]
        lease_time: u32,
        /// DNS servers, comma separated [default: the router]
        #[arg(long)]
        dns_servers: Option<String>,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Hand out addresses from this pool (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        enabled: bool,
    },
    /// Change an IPv6 pool and apply it
    ///
    /// Only the options you give change. An empty value ("") clears a text option.
    Edit {
        /// Pool id (see `patronus dhcp v6 list`)
        id: i64,
        /// @lan, @optN or a device name
        #[arg(long)]
        interface: Option<String>,
        /// First address of the range
        #[arg(long)]
        range_start: Option<String>,
        /// Last address of the range
        #[arg(long)]
        range_end: Option<String>,
        /// Prefix length (48 to 128)
        #[arg(long)]
        prefix_len: Option<u8>,
        /// Lease time in seconds (120 to 31536000)
        #[arg(long)]
        lease_time: Option<u32>,
        /// DNS servers, comma separated ("" = the router)
        #[arg(long)]
        dns_servers: Option<String>,
        /// Free text shown in the list ("" = none)
        #[arg(long)]
        description: Option<String>,
        /// Hand out addresses from this pool (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: Option<bool>,
    },
    /// Delete an IPv6 pool and apply
    Delete {
        /// Pool id (see `patronus dhcp v6 list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum RaCommands {
    /// List the router advertisements
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Start router advertisements on a network and apply
    Add {
        /// @lan, @optN or a device name
        #[arg(long, default_value = dhcp::DEFAULT_INTERFACE)]
        interface: String,
        /// How devices get their address: slaac (they pick it), stateless, managed (DHCPv6 only) or assisted
        #[arg(long, default_value = ra::DEFAULT_MODE, value_parser = clap::builder::PossibleValuesParser::new(ra::MODES))]
        mode: String,
        /// Prefix to announce, a /64 [default: every /64 on the network]
        #[arg(long)]
        prefix: Option<String>,
        /// IPv6 DNS servers, comma separated [default: the router]
        #[arg(long)]
        dns_servers: Option<String>,
        /// Shortest seconds between advertisements (at least 3)
        #[arg(long, default_value_t = ra::DEFAULT_MIN_INTERVAL)]
        min_interval: u32,
        /// Longest seconds between advertisements (4 to 1800)
        #[arg(long, default_value_t = ra::DEFAULT_MAX_INTERVAL)]
        max_interval: u32,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Send advertisements (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        enabled: bool,
    },
    /// Change router advertisements and apply
    ///
    /// Only the options you give change. An empty value ("") clears a text option.
    Edit {
        /// Id (see `patronus dhcp ra list`)
        id: i64,
        /// @lan, @optN or a device name
        #[arg(long)]
        interface: Option<String>,
        /// slaac, stateless, managed or assisted
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(ra::MODES))]
        mode: Option<String>,
        /// Prefix to announce, a /64 ("" = every /64 on the network)
        #[arg(long)]
        prefix: Option<String>,
        /// IPv6 DNS servers, comma separated ("" = the router)
        #[arg(long)]
        dns_servers: Option<String>,
        /// Shortest seconds between advertisements (at least 3)
        #[arg(long)]
        min_interval: Option<u32>,
        /// Longest seconds between advertisements (4 to 1800)
        #[arg(long)]
        max_interval: Option<u32>,
        /// Free text shown in the list ("" = none)
        #[arg(long)]
        description: Option<String>,
        /// Send advertisements (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: Option<bool>,
    },
    /// Stop router advertisements on a network and apply
    Delete {
        /// Id (see `patronus dhcp ra list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum RelayCommands {
    /// List the DHCP relays
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Forward the DHCP requests of a network to a DHCP server elsewhere, and apply
    Add {
        /// @lan, @optN or a device name (it cannot also have a local pool)
        #[arg(long, default_value = dhcp::DEFAULT_INTERFACE)]
        interface: String,
        /// Address of the DHCP server, several separated by commas
        #[arg(long)]
        servers: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Forward requests (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        enabled: bool,
    },
    /// Delete a DHCP relay and apply
    Delete {
        /// Relay id (see `patronus dhcp relay list`)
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
    crate::help::H("dhcp pool edit", "", "Change an IPv4 pool", "patronus dhcp pool edit 1 --lease-time 7200 --gateway 192.168.1.2"),
    crate::help::H("dhcp pool delete", "", "Delete an IPv4 pool", "patronus dhcp pool delete 1"),
    crate::help::H("dhcp static", "", "Work with fixed addresses for single devices", "patronus dhcp static list"),
    crate::help::H("dhcp static list", "", "List the static mappings", "patronus dhcp static list --pool 1"),
    crate::help::H("dhcp static add", "", "Give a device a fixed address", "patronus dhcp static add --pool 1 --mac aa:bb:cc:dd:ee:ff --ip 192.168.1.50 --hostname printer"),
    crate::help::H("dhcp static edit", "", "Change a static mapping", "patronus dhcp static edit 3 --ip 192.168.1.51 --hostname printer2"),
    crate::help::H("dhcp static delete", "", "Delete a static mapping", "patronus dhcp static delete 3"),
    crate::help::H("dhcp v6", "", "Work with the IPv6 address pools", "patronus dhcp v6 list"),
    crate::help::H("dhcp v6 list", "", "List the IPv6 pools", "patronus dhcp v6 list -o json"),
    crate::help::H("dhcp v6 add", "", "Add an IPv6 pool", "patronus dhcp v6 add --range-start fd00::100 --range-end fd00::1ff"),
    crate::help::H("dhcp v6 edit", "", "Change an IPv6 pool", "patronus dhcp v6 edit 1 --lease-time 7200"),
    crate::help::H("dhcp v6 delete", "", "Delete an IPv6 pool", "patronus dhcp v6 delete 1"),
    crate::help::H("dhcp ra", "", "Work with router advertisements (IPv6 prefix and route)", "patronus dhcp ra list"),
    crate::help::H("dhcp ra list", "", "List the router advertisements", "patronus dhcp ra list -o json"),
    crate::help::H("dhcp ra add", "", "Start router advertisements on a network", "patronus dhcp ra add --mode slaac"),
    crate::help::H("dhcp ra edit", "", "Change router advertisements", "patronus dhcp ra edit 1 --mode assisted"),
    crate::help::H("dhcp ra delete", "", "Stop router advertisements on a network", "patronus dhcp ra delete 1"),
    crate::help::H("dhcp relay", "", "Work with DHCP relays (forward requests to another server)", "patronus dhcp relay list"),
    crate::help::H("dhcp relay list", "", "List the DHCP relays", "patronus dhcp relay list -o json"),
    crate::help::H("dhcp relay add", "", "Forward a network's DHCP requests to another server", "patronus dhcp relay add --interface @opt1 --servers 10.9.9.9"),
    crate::help::H("dhcp relay delete", "", "Delete a DHCP relay", "patronus dhcp relay delete 1"),
    crate::help::H("dhcp settings", "", "Show or choose the DHCP and RA daemons", "patronus dhcp settings show"),
    crate::help::H("dhcp settings show", "", "Show the DHCP daemon and the RA daemon", "patronus dhcp settings show -o json"),
    crate::help::H("dhcp settings set", "", "Choose the DHCP daemon and the RA daemon", "patronus dhcp settings set --backend kea"),
    crate::help::H("dhcp leases", "", "List the current leases", "patronus dhcp leases -o json"),
];
