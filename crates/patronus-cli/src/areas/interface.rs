// area-order: 45
//! `patronus interface`: command definitions and dispatch (registered by build.rs).

use clap::builder::PossibleValuesParser;
use clap::{Args, Subcommand};
use crate::Ctx;
use crate::commands::{fwrules, interface};
use patronus_network::netconf;

/// The allowed values of an option: the list the web page and the store use (one source).
fn one_of(list: &'static [&'static str]) -> PossibleValuesParser {
    PossibleValuesParser::new(list.iter().copied())
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Show and change the network ports: role, addresses, on or off
    Interface {
        #[command(subcommand)]
        action: InterfaceCommands,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum InterfaceCommands {
    /// List the network ports with their role, state and addresses
    List {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Change the role, addresses or other settings of a port: only the options you give change
    Set(InterfaceSet),
    /// Switch a port on (it is applied at once)
    Up(InterfaceSwitch),
    /// Switch a port off (it is applied at once)
    Down(InterfaceSwitch),
}

/// Options of `interface set`: the fields of the port form of the Interfaces page.
#[derive(Args)]
pub struct InterfaceSet {
    /// Port name, as in `patronus interface list`
    pub name: String,
    /// Used for: wan, lan, mgmt, opt1, opt2 ... (none = just a port)
    #[arg(long)]
    pub role: Option<String>,
    /// How it gets its IPv4 address: unmanaged = Patronus does not touch it, static = fixed, dhcp = automatic
    #[arg(long, value_parser = one_of(netconf::V4_MODES))]
    pub ipv4_mode: Option<String>,
    /// Fixed IPv4 address with prefix, such as 192.168.1.1/24 (repeat for more; replaces the old ones)
    #[arg(long, value_name = "CIDR")]
    pub ipv4: Vec<String>,
    /// IPv4 gateway for a fixed address (empty = none)
    #[arg(long, value_name = "ADDRESS")]
    pub gateway4: Option<String>,
    /// How it gets its IPv6 address: unmanaged, none, static, slaac or dhcp6 (automatic DHCPv6)
    #[arg(long, value_parser = one_of(netconf::V6_MODES))]
    pub ipv6_mode: Option<String>,
    /// Fixed IPv6 address with prefix (repeat for more; replaces the old ones)
    #[arg(long, value_name = "CIDR")]
    pub ipv6: Vec<String>,
    /// IPv6 gateway for a fixed address (empty = none)
    #[arg(long, value_name = "ADDRESS")]
    pub gateway6: Option<String>,
    /// DHCPv6 WAN: a port that gets a slice of the delegated prefix (repeat for more; replaces the old ones)
    #[arg(long, value_name = "PORT")]
    pub pd_downstream: Vec<String>,
    /// MTU in bytes (0 = the default)
    #[arg(long)]
    pub mtu: Option<u32>,
    /// MAC address to use (empty = the card's own)
    #[arg(long)]
    pub mac: Option<String>,
    /// A note on what the port is for (empty = none)
    #[arg(long)]
    pub description: Option<String>,
    /// Route metric of the DHCP default route, lower is preferred (0 = the default)
    #[arg(long)]
    pub metric: Option<u32>,
    /// Replies leave by the uplink the request came in on: on or off
    #[arg(long, value_parser = one_of(&["on", "off"]))]
    pub reply_to: Option<String>,
    /// DHCPv6 client DUID to use, hex bytes such as 00:04:aa:bb (empty = the default)
    #[arg(long, value_name = "DUID")]
    pub dhcp6_duid: Option<String>,
    /// DHCPv6 IAID to use (the replaced router's, to keep its prefix)
    #[arg(long, value_name = "NUMBER")]
    pub dhcp6_iaid: Option<u32>,
    /// This is a replacement card: record the card on this name now
    #[arg(long)]
    pub repin: bool,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct InterfaceSwitch {
    /// Port name, as in `patronus interface list`
    pub name: String,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Interface { action } => interface::run(action, ctx.db).await?,
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("interface", crate::help::NET, "Show and change the network ports", "patronus interface list\npatronus interface set eth1 --role lan --ipv4-mode static --ipv4 192.168.1.1/24"),
    crate::help::H("interface list", "", "Show the network ports with role, state and addresses", "patronus interface list\npatronus interface list -o json"),
    crate::help::H("interface set", "", "Change the role or addresses of a network port", "patronus interface set eth0 --role wan --ipv4-mode dhcp"),
    crate::help::H("interface up", "", "Switch a network port on", "patronus interface up eth2"),
    crate::help::H("interface down", "", "Switch a network port off", "patronus interface down eth2"),
];
