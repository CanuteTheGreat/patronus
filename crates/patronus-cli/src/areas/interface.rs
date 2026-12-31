// area-order: 45
//! `patronus interface`: command definitions and dispatch (registered by build.rs).

use clap::builder::PossibleValuesParser;
use clap::{Args, Subcommand};
use crate::Ctx;
use crate::commands::{fwrules, interface};
use patronus_network::{netconf, overlay, system_dhcpcd};
use std::path::PathBuf;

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
    /// Add or remove a VLAN: a tagged network on top of a port
    Vlan {
        #[command(subcommand)]
        action: VlanCommands,
    },
    /// Add or remove a bond: several cables used as one faster, safer link
    Bond {
        #[command(subcommand)]
        action: BondCommands,
    },
    /// Add or remove a bridge: ports and VLANs joined into one network segment
    Bridge {
        #[command(subcommand)]
        action: BridgeCommands,
    },
    /// Add or remove a tunnel link (GRE, GRE-TAP or VXLAN) to another router
    Overlay {
        #[command(subcommand)]
        action: OverlayCommands,
    },
    /// Set up or remove a PPPoE line: a DSL or fibre line that needs a user name and password
    Pppoe {
        #[command(subcommand)]
        action: PppoeCommands,
    },
    /// Choose the program that gets addresses by DHCP: auto (the build's choice), dhcpcd or udhcpc
    #[command(name = "dhcp-client")]
    DhcpClient(DhcpClientSet),
    /// Choose what happens to the installer's own DHCP client: release its ports to Patronus or leave it
    #[command(name = "installer-network")]
    InstallerNetwork(InstallerNetworkSet),
}

#[derive(Subcommand)]
pub enum VlanCommands {
    /// Add a VLAN on a port (or change the one with the same name)
    Add(VlanAdd),
    /// Remove a VLAN
    Remove(VirtualRemove),
}

#[derive(Subcommand)]
pub enum BondCommands {
    /// Add a bond of ports (or change the one with the same name)
    Add(BondAdd),
    /// Remove a bond
    Remove(VirtualRemove),
}

#[derive(Subcommand)]
pub enum BridgeCommands {
    /// Add a bridge (or change the one with the same name)
    Add(BridgeAdd),
    /// Remove a bridge
    Remove(VirtualRemove),
}

#[derive(Subcommand)]
pub enum OverlayCommands {
    /// Add a tunnel link (or change the one with the same name)
    Add(OverlayAdd),
    /// Remove a tunnel link
    Remove(VirtualRemove),
}

#[derive(Subcommand)]
pub enum PppoeCommands {
    /// Set up a PPPoE line (or change the one with the same name)
    Set(PppoeSet),
    /// Remove a PPPoE line
    Remove(VirtualRemove),
}

/// Remove a VLAN, bond, bridge, tunnel or PPPoE line.
#[derive(Args)]
pub struct VirtualRemove {
    /// Name, as in `patronus interface list`
    pub name: String,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

/// Options of `interface vlan add`: the fields of the Add VLAN form.
#[derive(Args)]
pub struct VlanAdd {
    /// Parent port the VLAN sits on, as in `patronus interface list`
    pub parent: String,
    /// VLAN number, 1 to 4094
    #[arg(long, value_name = "NUMBER", value_parser = clap::value_parser!(u16).range(netconf::VLAN_ID_MIN as i64..=netconf::VLAN_ID_MAX as i64))]
    pub vlan_id: u16,
    /// Type: 802.1q (normal) or 802.1ad (QinQ)
    #[arg(long = "type", id = "protocol", value_parser = one_of(netconf::VLAN_PROTOCOLS), default_value = netconf::DEFAULT_VLAN_PROTOCOL)]
    pub protocol: String,
    /// Name of the new port (empty = PARENT.NUMBER)
    #[arg(long)]
    pub name: Option<String>,
    /// A note on what it is for
    #[arg(long)]
    pub description: Option<String>,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

/// Options of `interface bond add`.
#[derive(Args)]
pub struct BondAdd {
    /// Name of the bond, such as bond0
    pub name: String,
    /// A port in the bond (repeat for more, at least one)
    #[arg(long = "port", value_name = "PORT", required = true)]
    pub ports: Vec<String>,
    /// How the cables share the work (802.3ad needs a switch that supports LACP)
    #[arg(long, value_parser = one_of(netconf::BOND_MODES), default_value = netconf::DEFAULT_BOND_MODE)]
    pub mode: String,
    /// Preferred port (one of the ports in the bond)
    #[arg(long, value_name = "PORT")]
    pub primary: Option<String>,
    /// Link check every this many milliseconds
    #[arg(long, value_name = "MS", default_value_t = netconf::DEFAULT_MIIMON, value_parser = clap::value_parser!(u32).range(0..=netconf::MAX_MIIMON as i64))]
    pub miimon: u32,
    /// LACP rate (802.3ad only): slow or fast
    #[arg(long, value_parser = one_of(netconf::LACP_RATES))]
    pub lacp_rate: Option<String>,
    /// Hash policy that picks the cable for a connection (802.3ad and balance-xor)
    #[arg(long, value_parser = one_of(netconf::XMIT_HASH_POLICIES))]
    pub hash_policy: Option<String>,
    /// A note on what it is for
    #[arg(long)]
    pub description: Option<String>,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

/// Options of `interface bridge add`.
#[derive(Args)]
pub struct BridgeAdd {
    /// Name of the bridge, such as br0
    pub name: String,
    /// A port or VLAN in the bridge (repeat for more)
    #[arg(long = "port", value_name = "PORT")]
    pub ports: Vec<String>,
    /// Spanning tree: prevents loops if you plug two cables into the same switch
    #[arg(long)]
    pub stp: bool,
    /// A note on what it is for
    #[arg(long)]
    pub description: Option<String>,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

/// Options of `interface overlay add`.
#[derive(Args)]
pub struct OverlayAdd {
    /// Name of the tunnel link, such as gre0
    pub name: String,
    /// Kind of tunnel
    #[arg(long, value_parser = one_of(overlay::KINDS))]
    pub kind: String,
    /// Address of the other end
    #[arg(long, value_name = "ADDRESS")]
    pub remote: String,
    /// Address of this end (empty = the one the route to the other end uses)
    #[arg(long, value_name = "ADDRESS")]
    pub local: Option<String>,
    /// GRE key, or the VXLAN network number (needed for vxlan)
    #[arg(long, value_name = "NUMBER")]
    pub key: Option<u32>,
    /// A note on what it is for
    #[arg(long)]
    pub description: Option<String>,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

/// Options of `interface pppoe set`. The password is never an argument.
#[derive(Args)]
pub struct PppoeSet {
    /// Name of the PPPoE link, such as ppp0
    pub name: String,
    /// Port the line is plugged into, as in `patronus interface list`
    #[arg(long = "port", value_name = "PORT")]
    pub parent: String,
    /// User name from your provider
    #[arg(long)]
    pub username: String,
    /// Read the password from this file (first line); without it the password comes from
    /// standard input or a prompt, and a link that already exists keeps its password
    #[arg(long, value_name = "FILE")]
    pub password_file: Option<PathBuf>,
    /// Service name the provider asks for (empty = none)
    #[arg(long)]
    pub service_name: Option<String>,
    /// MTU in bytes
    #[arg(long, default_value_t = netconf::DEFAULT_PPPOE_MTU, value_parser = clap::value_parser!(u32).range(netconf::PPPOE_MTU_MIN as i64..=netconf::PPPOE_MTU_MAX as i64))]
    pub mtu: u32,
    /// Use it as the way to the internet: on or off
    #[arg(long, value_parser = one_of(&["on", "off"]), default_value = "on")]
    pub default_route: String,
    /// Use the provider's DNS servers: on or off
    #[arg(long, value_parser = one_of(&["on", "off"]), default_value = "on")]
    pub use_peer_dns: String,
    /// Also IPv6
    #[arg(long)]
    pub ipv6: bool,
    /// A note on what it is for
    #[arg(long)]
    pub description: Option<String>,
    /// Apply even if it may cut off the session you are using
    #[arg(long)]
    pub force: bool,
}

/// `interface dhcp-client`: `auto` is the empty setting of the page ("Automatic").
#[derive(Args)]
pub struct DhcpClientSet {
    /// auto, dhcpcd or udhcpc
    #[arg(value_parser = one_of(DHCP_CLIENT_CHOICES))]
    pub client: String,
}

/// `auto` plus the clients the store accepts (the page's "Automatic" is the empty value).
pub const DHCP_CLIENT_CHOICES: &[&str] = &["auto", "dhcpcd", "udhcpc"];

/// `interface installer-network`.
#[derive(Args)]
pub struct InstallerNetworkSet {
    /// release = keep the installer's DHCP client off the ports Patronus sets up; leave = do not touch it
    #[arg(value_parser = one_of(system_dhcpcd::MODES))]
    pub mode: String,
    /// Config file of the installer's DHCP client (empty = the default)
    #[arg(long, value_name = "FILE", default_value = "")]
    pub conf: String,
    /// Run directory of the installer's DHCP client (empty = the default)
    #[arg(long, value_name = "DIR", default_value = "")]
    pub run_dir: String,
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
    crate::help::H("interface vlan", "", "Add or remove a VLAN on a port", "patronus interface vlan add eth1 --vlan-id 20"),
    crate::help::H("interface vlan add", "", "Add a VLAN on a port", "patronus interface vlan add eth1 --vlan-id 20\npatronus interface vlan add eth1 --vlan-id 30 --name guests --description \"Guest WLAN\""),
    crate::help::H("interface vlan remove", "", "Remove a VLAN", "patronus interface vlan remove eth1.20"),
    crate::help::H("interface bond", "", "Add or remove a bond of several ports", "patronus interface bond add bond0 --port eth1 --port eth2"),
    crate::help::H("interface bond add", "", "Add a bond that joins ports into one link", "patronus interface bond add bond0 --port eth1 --port eth2 --mode 802.3ad"),
    crate::help::H("interface bond remove", "", "Remove a bond", "patronus interface bond remove bond0"),
    crate::help::H("interface bridge", "", "Add or remove a bridge", "patronus interface bridge add br0 --port eth1 --port eth2"),
    crate::help::H("interface bridge add", "", "Add a bridge that joins ports into one network", "patronus interface bridge add br0 --port eth1 --port eth2 --stp"),
    crate::help::H("interface bridge remove", "", "Remove a bridge", "patronus interface bridge remove br0"),
    crate::help::H("interface overlay", "", "Add or remove a tunnel link to another router", "patronus interface overlay add gre0 --kind gre --remote 203.0.113.9"),
    crate::help::H("interface overlay add", "", "Add a tunnel link to another router", "patronus interface overlay add vx0 --kind vxlan --remote 203.0.113.9 --key 100"),
    crate::help::H("interface overlay remove", "", "Remove a tunnel link", "patronus interface overlay remove gre0"),
    crate::help::H("interface pppoe", "", "Set up or remove a PPPoE line", "patronus interface pppoe set ppp0 --port eth0 --username me@isp --password-file /root/pppoe.pw"),
    crate::help::H("interface pppoe set", "", "Set up a PPPoE line (DSL or fibre)", "patronus interface pppoe set ppp0 --port eth0 --username me@isp --password-file /root/pppoe.pw"),
    crate::help::H("interface pppoe remove", "", "Remove a PPPoE line", "patronus interface pppoe remove ppp0"),
    crate::help::H("interface dhcp-client", "", "Choose the program that gets addresses by DHCP", "patronus interface dhcp-client dhcpcd\npatronus interface dhcp-client auto"),
    crate::help::H("interface installer-network", "", "Choose what happens to the installer's DHCP client", "patronus interface installer-network release\npatronus interface installer-network leave"),
];
