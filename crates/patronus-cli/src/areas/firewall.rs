// area-order: 350
//! `patronus firewall`: command definitions and dispatch (registered by build.rs).

use crate::commands::{firewall, fwrules};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::{Args, Subcommand};
use patronus_firewall::rule_admin as ra;
use std::path::PathBuf;

/// The allowed values of an option: the list the web page and the store use (one source).
fn one_of(list: &'static [&'static str]) -> PossibleValuesParser {
    PossibleValuesParser::new(list.iter().copied())
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Load, clear and edit the firewall rules, port forwards and NAT
    /// (`apply` and `flush` are what patronus-firewall.service runs)
    Firewall {
        #[command(subcommand)]
        action: FirewallCommands,
    },
}

#[derive(Subcommand)]
pub enum FirewallCommands {
    /// Load every stored filter + NAT rule into nftables (atomically);
    /// same as `patronus apply --phase firewall`
    Apply {
        /// Bootstrap file (see `patronus apply --help`)
        #[arg(long)]
        bootstrap: Option<PathBuf>,

        /// Print the nft script instead of loading it
        #[arg(long)]
        dry_run: bool,
    },

    /// Flush all Patronus-managed nftables rules
    Flush,

    /// List, add, change, move and delete firewall rules (the Firewall page, Rules)
    Rule {
        #[command(subcommand)]
        action: RuleCommands,
    },

    /// List, add and delete port forwards and NAT rules (the Firewall page, NAT)
    Nat {
        #[command(subcommand)]
        action: NatCommands,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum RuleCommands {
    /// List the rules in the order they are checked
    List {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Add a rule: it is stored and loaded at once
    Add(RuleAdd),
    /// Change a rule: only the options you give are changed
    Edit(RuleEdit),
    /// Delete a rule
    Delete {
        /// Rule id (see `patronus firewall rule list`)
        id: u32,
    },
    /// Move a rule up, down, to the top or to the bottom, or just above another rule
    Move {
        /// Rule id (see `patronus firewall rule list`)
        id: u32,
        /// Where to
        #[arg(value_parser = one_of(ra::MOVES), required_unless_present = "above")]
        to: Option<String>,
        /// Put the rule just above this rule instead
        #[arg(long, value_name = "ID", conflicts_with = "to")]
        above: Option<u32>,
    },
    /// Allow some traffic by adding an accept rule just above the rule that decides now
    #[command(name = "allow-above")]
    AllowAbove(RuleAllowAbove),
    /// Show how many times each rule matched traffic, and when it last did
    Hits {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
}

/// Options of `firewall rule add`: the fields of the Add a rule form, with the same defaults.
#[derive(Args)]
pub struct RuleAdd {
    /// What is this rule for? (the name shown in the list)
    #[arg(long, required = true)]
    pub name: String,
    /// What should happen: accept = allow, drop = block silently, reject = tell the sender
    #[arg(long, required = true, value_parser = one_of(ra::ACTIONS))]
    pub action: String,
    /// Which traffic: to the router (input), through it (forward) or from it (output)
    #[arg(long, value_parser = one_of(ra::CHAINS), default_value = ra::DEFAULT_CHAIN)]
    pub chain: String,
    /// Where the traffic comes from: any, @wan, @lan, @optN, @mgmt, a port name or @group:NAME (comma list)
    #[arg(long, default_value = ra::ANY)]
    pub interface: String,
    /// Forward chain: where the traffic goes out
    #[arg(long, value_name = "INTERFACE")]
    pub interface_out: Option<String>,
    /// Which side of the packet --interface names: in, out or any
    #[arg(long, value_parser = one_of(ra::DIRECTIONS))]
    pub direction: Option<String>,
    /// Protocol of the traffic
    #[arg(long, value_parser = one_of(ra::PROTOCOLS), default_value = ra::ANY)]
    pub protocol: String,
    /// From: any, an address, a network such as 192.168.10.0/24, or an alias starting with $
    #[arg(long, default_value = ra::ANY)]
    pub source: String,
    /// To: any, an address, a network, or an alias starting with $
    #[arg(long, default_value = ra::ANY)]
    pub destination: String,
    /// Port: one port, a range 8000-8010, a list 22,443, or a port alias starting with $
    #[arg(long, default_value = ra::ANY)]
    pub port: String,
    /// A longer note on what the rule is for
    #[arg(long, default_value = "")]
    pub description: String,
    /// Add the rule switched off
    #[arg(long)]
    pub disabled: bool,
    /// Write a line to the live log when this matches
    #[arg(long)]
    pub log: bool,
    /// Name of a schedule: the rule works only while it is active
    #[arg(long)]
    pub schedule: Option<String>,
    /// IP family: ipv4, ipv6 or any (default: from the addresses)
    #[arg(long, value_parser = one_of(ra::IP_VERSIONS))]
    pub ip_version: Option<String>,
    /// ICMP rules: ping, ping-reply or any
    #[arg(long, value_parser = one_of(ra::ICMP_TYPES))]
    pub icmp_type: Option<String>,
    /// Send matching traffic through this gateway or group (accept rules only)
    #[arg(long)]
    pub gateway: Option<String>,
    /// Put the rule just above this rule (default: at the end)
    #[arg(long, value_name = "ID")]
    pub before: Option<u32>,
    /// The rule deletes itself after this long: seconds, or 30m, 2h, 1d (the web service removes it)
    #[arg(long, value_name = "TIME")]
    pub expires_in: Option<String>,
}

/// Options of `firewall rule edit`: the ones you give replace the stored value.
#[derive(Args)]
pub struct RuleEdit {
    /// Rule id (see `patronus firewall rule list`)
    pub id: u32,
    /// New name
    #[arg(long)]
    pub name: Option<String>,
    /// accept = allow, drop = block silently, reject = tell the sender
    #[arg(long, value_parser = one_of(ra::ACTIONS))]
    pub action: Option<String>,
    /// input (to the router), forward (through it) or output (from it)
    #[arg(long, value_parser = one_of(ra::CHAINS))]
    pub chain: Option<String>,
    /// Where the traffic comes from: any, @wan, @lan, @optN, @mgmt, a port name or @group:NAME (comma list)
    #[arg(long)]
    pub interface: Option<String>,
    /// Forward chain: where the traffic goes out (any = every port)
    #[arg(long, value_name = "INTERFACE")]
    pub interface_out: Option<String>,
    /// Which side of the packet --interface names: in, out or any
    #[arg(long, value_parser = one_of(ra::DIRECTIONS))]
    pub direction: Option<String>,
    /// Protocol of the traffic
    #[arg(long, value_parser = one_of(ra::PROTOCOLS))]
    pub protocol: Option<String>,
    /// From: any, an address, a network, or an alias starting with $
    #[arg(long)]
    pub source: Option<String>,
    /// To: any, an address, a network, or an alias starting with $
    #[arg(long)]
    pub destination: Option<String>,
    /// Port: one port, a range 8000-8010, a list 22,443, or a port alias starting with $
    #[arg(long)]
    pub port: Option<String>,
    /// A longer note on what the rule is for
    #[arg(long)]
    pub description: Option<String>,
    /// Switch the rule on
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,
    /// Switch the rule off
    #[arg(long)]
    pub disable: bool,
    /// Write a line to the live log when this matches
    #[arg(long, conflicts_with = "no_log")]
    pub log: bool,
    /// Stop writing a line to the live log
    #[arg(long)]
    pub no_log: bool,
    /// Name of a schedule (always = no schedule)
    #[arg(long)]
    pub schedule: Option<String>,
    /// IP family: ipv4, ipv6 or any
    #[arg(long, value_parser = one_of(ra::IP_VERSIONS))]
    pub ip_version: Option<String>,
    /// ICMP rules: ping, ping-reply or any
    #[arg(long, value_parser = one_of(ra::ICMP_TYPES))]
    pub icmp_type: Option<String>,
    /// Send matching traffic through this gateway or group (empty = the default route)
    #[arg(long)]
    pub gateway: Option<String>,
    /// The rule deletes itself after this long: seconds, or 30m, 2h, 1d (the web service removes it)
    #[arg(long, value_name = "TIME", conflicts_with = "no_expiry")]
    pub expires_in: Option<String>,
    /// Keep the rule: remove its timer
    #[arg(long)]
    pub no_expiry: bool,
}

/// Options of `firewall rule allow-above`.
#[derive(Args)]
pub struct RuleAllowAbove {
    /// The rule the new one goes just above (see `patronus firewall rule list`)
    pub above: u32,
    /// Name of the new rule (default: Allow SOURCE to DESTINATION)
    #[arg(long)]
    pub name: Option<String>,
    /// From: any, an address, a network, or an alias starting with $
    #[arg(long)]
    pub source: Option<String>,
    /// To: any, an address, a network, or an alias starting with $
    #[arg(long)]
    pub destination: Option<String>,
    /// Protocol of the traffic
    #[arg(long, value_parser = one_of(ra::PROTOCOLS))]
    pub protocol: Option<String>,
    /// Port: one port, a range 8000-8010, a list 22,443, or a port alias starting with $
    #[arg(long)]
    pub port: Option<String>,
    /// input, forward or output (default: the chain of the rule above)
    #[arg(long, value_parser = one_of(ra::CHAINS))]
    pub chain: Option<String>,
    /// Where the traffic comes from (default: the one of the rule above)
    #[arg(long)]
    pub interface: Option<String>,
    /// The rule deletes itself after this long: seconds, or 30m, 2h, 1d
    #[arg(long, value_name = "TIME")]
    pub expires_in: Option<String>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum NatCommands {
    /// List the port forwards and NAT rules
    List {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Add a port forward or a NAT rule: it is stored and loaded at once
    Add(NatAdd),
    /// Change a port forward or a NAT rule: only the options you give are changed
    Edit(NatEdit),
    /// Delete a port forward or a NAT rule
    Delete {
        /// NAT rule id (see `patronus firewall nat list`)
        id: u32,
    },
    /// Show or set how outbound NAT works
    Outbound {
        #[command(subcommand)]
        action: OutboundCommands,
    },
}

/// Options of `firewall nat add`: the fields of the Add NAT rule form.
#[derive(Args)]
pub struct NatAdd {
    /// Kind: DNAT is a port forward
    #[arg(long = "type", value_name = "TYPE", required = true, value_parser = one_of(ra::NAT_TYPES))]
    pub rule_type: String,
    /// Port forward: the inside address[:port] it goes to. SNAT: the address. 1:1: the inside address
    #[arg(long)]
    pub target: Option<String>,
    /// Port forward and 1:1: the port the traffic comes in on. Outbound: the port the traffic leaves by: any, @wan, @lan or a port name
    #[arg(long, default_value = ra::ANY)]
    pub interface: String,
    /// Name of the rule (default: the description)
    #[arg(long)]
    pub name: Option<String>,
    /// A longer note on what the rule is for
    #[arg(long, default_value = "")]
    pub description: String,
    /// From: any, an address or a network
    #[arg(long, default_value = ra::ANY)]
    pub source: String,
    /// Port forward: the outside address to match (any = every address on the port)
    #[arg(long, default_value = ra::ANY)]
    pub destination: String,
    /// Protocol of a port forward
    #[arg(long, value_parser = one_of(ra::NAT_PROTOCOLS))]
    pub protocol: Option<String>,
    /// Port forward: the outside port or range, such as 8022 or 8000-8010
    #[arg(long, value_name = "PORT")]
    pub external_port: Option<String>,
    /// 1:1 NAT: the outside address
    #[arg(long, value_name = "ADDRESS")]
    pub external_address: Option<String>,
    /// Port forward: let inside clients use the outside address too
    #[arg(long)]
    pub reflection: bool,
    /// Add the rule switched off
    #[arg(long)]
    pub disabled: bool,
}

/// Options of `firewall nat edit`: the ones you give replace the stored value.
#[derive(Args)]
pub struct NatEdit {
    /// NAT rule id (see `patronus firewall nat list`)
    pub id: u32,
    /// New name of the rule
    #[arg(long)]
    pub name: Option<String>,
    /// Port forward: the inside address[:port] it goes to. SNAT: the address. 1:1: the inside address
    #[arg(long)]
    pub target: Option<String>,
    /// Port forward and 1:1: the port the traffic comes in on. Outbound: the port the traffic leaves by: any, @wan, @lan or a port name
    #[arg(long)]
    pub interface: Option<String>,
    /// A longer note on what the rule is for
    #[arg(long)]
    pub description: Option<String>,
    /// From: any, an address or a network
    #[arg(long)]
    pub source: Option<String>,
    /// Port forward: the outside address to match (any = every address on the port)
    #[arg(long)]
    pub destination: Option<String>,
    /// Protocol of a port forward
    #[arg(long, value_parser = one_of(ra::NAT_PROTOCOLS))]
    pub protocol: Option<String>,
    /// Port forward: the outside port or range, such as 8022 or 8000-8010
    #[arg(long, value_name = "PORT")]
    pub external_port: Option<String>,
    /// 1:1 NAT: the outside address
    #[arg(long, value_name = "ADDRESS")]
    pub external_address: Option<String>,
    /// Port forward: let inside clients use the outside address too
    #[arg(long, conflicts_with = "no_reflection")]
    pub reflection: bool,
    /// Port forward: do not let inside clients use the outside address
    #[arg(long)]
    pub no_reflection: bool,
    /// Switch the rule on
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,
    /// Switch the rule off
    #[arg(long)]
    pub disable: bool,
}

#[derive(Subcommand)]
pub enum OutboundCommands {
    /// Show the outbound NAT mode and the ports it covers
    Show {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Set the outbound NAT mode
    Set {
        /// automatic, hybrid (rules you add plus automatic), manual or disabled
        #[arg(value_parser = one_of(ra::OUTBOUND_MODES))]
        mode: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Firewall { action } => {
            firewall::handle_firewall_command(action, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("firewall", crate::help::FW, "Show and change firewall rules, port forwards and NAT", "patronus firewall rule list\npatronus firewall nat list"),
    crate::help::H("firewall apply", "", "Load every stored filter and NAT rule", "patronus firewall apply --dry-run"),
    crate::help::H("firewall flush", "", "Remove all rules Patronus loaded", "patronus firewall flush"),
    crate::help::H("firewall rule", "", "Show and change the firewall rules", "patronus firewall rule list"),
    crate::help::H("firewall rule list", "", "Show the firewall rules in the order they are checked", "patronus firewall rule list\npatronus firewall rule list -o json"),
    crate::help::H("firewall rule add", "", "Add a firewall rule", "patronus firewall rule add --name \"Kids can reach the printer\" --action accept --chain forward --interface @lan --protocol tcp --port 631 --destination 192.168.10.20"),
    crate::help::H("firewall rule edit", "", "Change a firewall rule", "patronus firewall rule edit 12 --port 8080\npatronus firewall rule edit 12 --disable"),
    crate::help::H("firewall rule delete", "", "Delete a firewall rule", "patronus firewall rule delete 12"),
    crate::help::H("firewall rule move", "", "Move a firewall rule in the list", "patronus firewall rule move 12 top\npatronus firewall rule move 12 --above 5"),
    crate::help::H("firewall rule allow-above", "", "Allow traffic with a new rule above the one that blocks it", "patronus firewall rule allow-above 7 --source 192.168.10.20 --expires-in 2h"),
    crate::help::H("firewall rule hits", "", "Show how many times each rule matched traffic", "patronus firewall rule hits\npatronus firewall rule hits -o json"),
    crate::help::H("firewall nat", "", "Show and change port forwards and NAT", "patronus firewall nat list"),
    crate::help::H("firewall nat list", "", "Show the port forwards and NAT rules", "patronus firewall nat list\npatronus firewall nat list -o json"),
    crate::help::H("firewall nat add", "", "Add a port forward or a NAT rule", "patronus firewall nat add --type DNAT --interface @wan --protocol tcp --external-port 8022 --target 192.168.10.5:22"),
    crate::help::H("firewall nat edit", "", "Change a port forward or a NAT rule", "patronus firewall nat edit 3 --target 192.168.10.6:22\npatronus firewall nat edit 3 --disable"),
    crate::help::H("firewall nat delete", "", "Delete a port forward or a NAT rule", "patronus firewall nat delete 3"),
    crate::help::H("firewall nat outbound", "", "Show or set how outbound NAT works", "patronus firewall nat outbound show"),
    crate::help::H("firewall nat outbound show", "", "Show the outbound NAT mode and the ports it covers", "patronus firewall nat outbound show\npatronus firewall nat outbound show -o json"),
    crate::help::H("firewall nat outbound set", "", "Set the outbound NAT mode", "patronus firewall nat outbound set hybrid"),
];
