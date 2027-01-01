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

    /// Named lists of addresses, ports or countries that rules can use (the Firewall page, Lists)
    Alias {
        #[command(subcommand)]
        action: AliasCommands,
    },

    /// Time windows that switch rules on and off (the Firewall page, Schedules)
    Schedule {
        #[command(subcommand)]
        action: ScheduleCommands,
    },

    /// Named sets of network ports that rules can use as one (the Firewall page, Interface groups)
    Group {
        #[command(subcommand)]
        action: GroupCommands,
    },

    /// Block private and unallocated source addresses that arrive from the internet
    #[command(name = "wan-guard")]
    WanGuard {
        #[command(subcommand)]
        action: WanGuardCommands,
    },

    /// Show or change the protections against flooding and unwanted packets
    Hardening {
        #[command(subcommand)]
        action: HardeningCommands,
    },

    /// Country lookup database and the lists made from countries
    Geoip {
        #[command(subcommand)]
        action: GeoipCommands,
    },

    /// Lists of known-bad addresses the router downloads and blocks (the Firewall page, Threat feeds)
    Threat {
        #[command(subcommand)]
        action: ThreatCommands,
    },

    /// Show or set: with a management network, SSH and the web page answer only there
    #[command(name = "mgmt-only")]
    MgmtOnly {
        #[command(subcommand)]
        action: MgmtOnlyCommands,
    },
}

#[derive(Subcommand)]
pub enum AliasCommands {
    /// List the lists
    List {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Show one list with everything in it
    Show {
        /// Name of the list
        name: String,
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Add a list: it is stored and loaded at once
    Add(AliasAdd),
    /// Change a list: only the options you give are changed; the type cannot change
    Edit(AliasAdd),
    /// Delete a list (refused while a rule uses it)
    Delete {
        /// Name of the list
        name: String,
    },
    /// Fetch the lists that come from a URL, a country or host names now
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Refresh {
        /// Lists to refresh (default: all of them)
        names: Vec<String>,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(crate::commands::netout::FORMATS))]
        output: String,
    },
}

/// Options of `firewall alias add` and `edit`: the fields of the list form.
#[derive(Args)]
pub struct AliasAdd {
    /// Name of the list: a letter, then letters, digits or _ (at most 31)
    pub name: String,
    /// What it holds: addresses, ports, addresses or ports from a web list, or countries
    #[arg(long = "type", value_parser = one_of(patronus_firewall::list_admin::ALIAS_TYPES), default_value = "host")]
    pub alias_type: String,
    /// What is in the list: addresses, networks, ports or country codes (comma list; repeat the option to add more)
    #[arg(long, value_delimiter = ',')]
    pub entries: Vec<String>,
    /// Web list types: the address the list is downloaded from
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,
    /// Web list types: download again after this many hours
    #[arg(long, value_name = "HOURS")]
    pub refresh_hours: Option<f64>,
    /// What is this list for?
    #[arg(long)]
    pub description: Option<String>,
}

#[derive(Subcommand)]
pub enum ScheduleCommands {
    /// List the schedules and whether each one is on now
    List {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Add a schedule
    Add(ScheduleAdd),
    /// Replace a schedule (give every option again)
    Edit(ScheduleAdd),
    /// Delete a schedule
    Delete {
        /// Name of the schedule
        name: String,
    },
}

#[derive(Args)]
pub struct ScheduleAdd {
    /// Name of the schedule: a letter, then letters, digits or _ (at most 31)
    pub name: String,
    /// Days it is on (comma list)
    #[arg(long, required = true, value_delimiter = ',', value_parser = one_of(patronus_firewall::list_admin::SCHEDULE_DAYS))]
    pub days: Vec<String>,
    /// Time of day it starts, HH:MM
    #[arg(long, required = true)]
    pub start: String,
    /// Time of day it ends, HH:MM (an end before the start runs past midnight)
    #[arg(long, required = true)]
    pub end: String,
    /// What is this schedule for?
    #[arg(long)]
    pub description: Option<String>,
}

#[derive(Subcommand)]
pub enum GroupCommands {
    /// List the groups with the ports they mean now and the rules that use them
    List {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Add a group
    Add(GroupAdd),
    /// Replace the members of a group
    Edit(GroupAdd),
    /// Delete a group (refused while a rule uses it)
    Delete {
        /// Name of the group
        name: String,
    },
}

#[derive(Args)]
pub struct GroupAdd {
    /// Name of the group
    pub name: String,
    /// Members: port names or roles such as @lan, @opt1 (comma list)
    #[arg(long, required = true, value_delimiter = ',')]
    pub members: Vec<String>,
    /// What is this group for?
    #[arg(long)]
    pub description: Option<String>,
}

#[derive(Subcommand)]
pub enum WanGuardCommands {
    /// Show what is blocked
    Show,
    /// Change what is blocked: only the options you give are changed
    Set {
        /// Block private addresses (10.x, 192.168.x and the like) arriving from the internet: on or off
        #[arg(long, value_parser = one_of(&["on", "off"]))]
        block_private: Option<String>,
        /// Block addresses nobody may use on the internet: on or off
        #[arg(long, value_parser = one_of(&["on", "off"]))]
        block_bogons: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum HardeningCommands {
    /// Show the settings
    Show,
    /// Change the settings: only the options you give are changed
    Set {
        /// What to do with unwanted traffic from the internet: drop = say nothing, reject = tell the sender
        #[arg(long, value_parser = one_of(patronus_firewall::feed_admin::INBOUND_ACTIONS))]
        inbound_action: Option<String>,
        /// Limit new connections that arrive too fast (SYN flood protection): on or off
        #[arg(long, value_parser = one_of(&["on", "off"]))]
        synflood: Option<String>,
        /// How many new connections per time, such as 25/second or 100/minute
        #[arg(long, value_name = "N/UNIT")]
        synflood_rate: Option<String>,
        /// How many may come at once before the rate applies
        #[arg(long, value_name = "N")]
        synflood_burst: Option<u32>,
        /// Ports whose packets are shortened to fit: @wan, @optN or port names (comma list); empty turns it off
        #[arg(long, value_name = "PORTS")]
        mss_clamp: Option<String>,
        /// Drop packets that carry IPv4 options: on or off
        #[arg(long, value_parser = one_of(&["on", "off"]))]
        drop_ipv4_options: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum GeoipCommands {
    /// Show the country database and the lists made from countries
    Show {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Change where the database comes from and how often it is renewed
    Set {
        /// Address to download the database from; empty = the built-in choice
        #[arg(long, value_name = "URL", default_value = "")]
        db_url: String,
        /// Renew the database after this many days
        #[arg(long, value_name = "DAYS", default_value_t = 30)]
        refresh_days: u64,
    },
    /// Which country is an address in?
    Lookup {
        /// The address
        ip: String,
    },
}

#[derive(Subcommand)]
pub enum ThreatCommands {
    /// Show the feeds, what is blocked and the budget
    List {
        /// Format of the answer
        #[arg(short, long, value_parser = one_of(fwrules::OUTPUT_FORMATS), default_value = fwrules::OUTPUT_TABLE)]
        output: String,
    },
    /// Turn a feed on or off, or change it; a new id makes a feed of your own (it needs --url)
    Set {
        /// Short id of the feed (see `patronus firewall threat list`): lower-case letters, digits and _
        id: String,
        /// Use the feed: on or off
        #[arg(long, value_parser = one_of(&["on", "off"]))]
        enabled: Option<String>,
        /// Address of the list
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Which traffic to block: in, out or both
        #[arg(long, value_parser = one_of(patronus_firewall::feed_admin::THREAT_DIRECTIONS))]
        direction: Option<String>,
        /// Download again after this many hours
        #[arg(long, value_name = "HOURS")]
        refresh_hours: Option<f64>,
        /// Keep at most this many entries of the list
        #[arg(long, value_name = "N")]
        max_entries: Option<u64>,
        /// What is this feed for?
        #[arg(long)]
        description: Option<String>,
    },
    /// Remove a feed you configured
    Delete {
        /// Short id of the feed
        id: String,
    },
    /// Set the most entries all feeds together may hold
    Budget {
        /// Number of entries, 1000 to 1000000
        max_total: u64,
    },
}

#[derive(Subcommand)]
pub enum MgmtOnlyCommands {
    /// Show if SSH and the web page answer only on the management network
    Show,
    /// Switch it on or off
    Set {
        /// on or off
        #[arg(value_parser = one_of(&["on", "off"]))]
        state: String,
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
    crate::help::H("firewall alias", "", "Show and change the named lists rules can use", "patronus firewall alias list"),
    crate::help::H("firewall alias list", "", "Show the lists", "patronus firewall alias list\npatronus firewall alias list -o json"),
    crate::help::H("firewall alias show", "", "Show one list with everything in it", "patronus firewall alias show printers"),
    crate::help::H("firewall alias refresh", "", "Fetch the lists that come from a URL or host names now", "patronus firewall alias refresh\npatronus firewall alias refresh blocked"),
    crate::help::H("firewall alias add", "", "Add a list of addresses, ports or countries", "patronus firewall alias add printers --entries 192.168.10.20,192.168.10.21\npatronus firewall alias add blocked --type geoip --entries CN,RU"),
    crate::help::H("firewall alias edit", "", "Change a list", "patronus firewall alias edit printers --entries 192.168.10.20"),
    crate::help::H("firewall alias delete", "", "Delete a list", "patronus firewall alias delete printers"),
    crate::help::H("firewall schedule", "", "Show and change the time windows for rules", "patronus firewall schedule list"),
    crate::help::H("firewall schedule list", "", "Show the schedules and whether each is on now", "patronus firewall schedule list"),
    crate::help::H("firewall schedule add", "", "Add a schedule", "patronus firewall schedule add workdays --days mon,tue,wed,thu,fri --start 08:00 --end 18:00"),
    crate::help::H("firewall schedule edit", "", "Replace a schedule", "patronus firewall schedule edit workdays --days mon,tue --start 09:00 --end 17:00"),
    crate::help::H("firewall schedule delete", "", "Delete a schedule", "patronus firewall schedule delete workdays"),
    crate::help::H("firewall group", "", "Show and change the groups of network ports", "patronus firewall group list"),
    crate::help::H("firewall group list", "", "Show the groups", "patronus firewall group list"),
    crate::help::H("firewall group add", "", "Add a group of network ports", "patronus firewall group add inside --members @lan,@opt1"),
    crate::help::H("firewall group edit", "", "Replace the members of a group", "patronus firewall group edit inside --members @lan"),
    crate::help::H("firewall group delete", "", "Delete a group", "patronus firewall group delete inside"),
    crate::help::H("firewall wan-guard", "", "Show or set blocking of private and unallocated sources", "patronus firewall wan-guard show"),
    crate::help::H("firewall wan-guard show", "", "Show what is blocked on the internet side", "patronus firewall wan-guard show"),
    crate::help::H("firewall wan-guard set", "", "Choose what is blocked on the internet side", "patronus firewall wan-guard set --block-private on --block-bogons on"),
    crate::help::H("firewall hardening", "", "Show or set protections against flooding", "patronus firewall hardening show"),
    crate::help::H("firewall hardening show", "", "Show the hardening settings", "patronus firewall hardening show"),
    crate::help::H("firewall hardening set", "", "Change the hardening settings", "patronus firewall hardening set --synflood on --synflood-rate 25/second"),
    crate::help::H("firewall geoip", "", "Country database and lists made from countries", "patronus firewall geoip show"),
    crate::help::H("firewall geoip show", "", "Show the country database and its lists", "patronus firewall geoip show"),
    crate::help::H("firewall geoip set", "", "Choose where the country database comes from", "patronus firewall geoip set --refresh-days 14"),
    crate::help::H("firewall geoip lookup", "", "Find out which country an address is in", "patronus firewall geoip lookup 8.8.8.8"),
    crate::help::H("firewall threat", "", "Lists of known-bad addresses to block", "patronus firewall threat list"),
    crate::help::H("firewall threat list", "", "Show the threat feeds", "patronus firewall threat list"),
    crate::help::H("firewall threat set", "", "Turn a threat feed on or off or change it", "patronus firewall threat set feodo --enabled on"),
    crate::help::H("firewall threat delete", "", "Remove a threat feed you configured", "patronus firewall threat delete my_feed"),
    crate::help::H("firewall threat budget", "", "Limit the entries all threat feeds may hold", "patronus firewall threat budget 400000"),
    crate::help::H("firewall mgmt-only", "", "Show or set management-network-only access", "patronus firewall mgmt-only show"),
    crate::help::H("firewall mgmt-only show", "", "Show if SSH and the web page answer only on the management network", "patronus firewall mgmt-only show"),
    crate::help::H("firewall mgmt-only set", "", "Switch management-network-only access on or off", "patronus firewall mgmt-only set off"),
    crate::help::H("firewall nat", "", "Show and change port forwards and NAT", "patronus firewall nat list"),
    crate::help::H("firewall nat list", "", "Show the port forwards and NAT rules", "patronus firewall nat list\npatronus firewall nat list -o json"),
    crate::help::H("firewall nat add", "", "Add a port forward or a NAT rule", "patronus firewall nat add --type DNAT --interface @wan --protocol tcp --external-port 8022 --target 192.168.10.5:22"),
    crate::help::H("firewall nat edit", "", "Change a port forward or a NAT rule", "patronus firewall nat edit 3 --target 192.168.10.6:22\npatronus firewall nat edit 3 --disable"),
    crate::help::H("firewall nat delete", "", "Delete a port forward or a NAT rule", "patronus firewall nat delete 3"),
    crate::help::H("firewall nat outbound", "", "Show or set how outbound NAT works", "patronus firewall nat outbound show"),
    crate::help::H("firewall nat outbound show", "", "Show the outbound NAT mode and the ports it covers", "patronus firewall nat outbound show\npatronus firewall nat outbound show -o json"),
    crate::help::H("firewall nat outbound set", "", "Set the outbound NAT mode", "patronus firewall nat outbound set hybrid"),
];
