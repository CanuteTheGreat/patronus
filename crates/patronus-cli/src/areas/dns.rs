// area-order: 422
// area-cfg: feature = "dns-server"
//! `patronus dns`: command definitions and dispatch (registered by build.rs).
//! The web page "DNS & filtering" does the same through `patronus_network::lan_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::{ArgAction, Subcommand};
use patronus_network::{dns, dnsfilter};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Names: how this router answers DNS questions, and the lists that block names
    Dns {
        #[command(subcommand)]
        action: DnsCommands,
    },
}

#[derive(Subcommand)]
pub enum DnsCommands {
    /// Show the DNS settings, your own names and the blocked names
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Change the DNS settings and apply them (only the options you give change)
    Set(SetArgs),
    /// Names you point at an address of your own (host overrides)
    Host {
        #[command(subcommand)]
        action: HostCommands,
    },
    /// Domains answered by another DNS server (domain overrides)
    Domain {
        #[command(subcommand)]
        action: DomainCommands,
    },
    /// Names that are never answered (your own block list)
    Block {
        #[command(subcommand)]
        action: BlockCommands,
    },
    /// Block names with ready-made lists (ads, malware, phishing)
    Filter {
        #[command(subcommand)]
        action: FilterCommands,
    },
    /// Per-group name filtering: which list applies to which device
    #[cfg(feature = "segmentation")]
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
}

#[derive(clap::Args)]
pub struct SetArgs {
    /// How names are answered: auto, resolver (asks the root servers), forwarder (asks the upstream servers) or disabled
    #[arg(long, value_parser = PossibleValuesParser::new(dns::MODES))]
    pub mode: Option<String>,
    /// Upstream DNS servers, comma separated addresses
    #[arg(long, value_name = "ADDRESSES")]
    pub upstreams: Option<String>,
    /// Check answers with DNSSEC (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub dnssec: Option<bool>,
    /// Ask the upstream servers over TLS (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub upstream_tls: Option<bool>,
    /// The name in the upstream servers' TLS certificate, e.g. dns.quad9.net
    #[arg(long, value_name = "NAME")]
    pub upstream_tls_name: Option<String>,
    /// Answer on these networks: @lan, @optN or device names, comma separated
    #[arg(long)]
    pub interfaces: Option<String>,
    /// Your own domain; "" turns it off
    #[arg(long)]
    pub local_domain: Option<String>,
    /// Names kept in the cache (0 turns the cache off)
    #[arg(long)]
    pub cache_size: Option<u32>,
    /// Log every question (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub log_queries: Option<bool>,
    /// What a blocked name answers with
    #[arg(long, value_parser = PossibleValuesParser::new(dns::BLOCK_MODES))]
    pub block_mode: Option<String>,
    /// Block lists to download, comma separated URLs
    #[arg(long, value_name = "URLS")]
    pub blocklist_urls: Option<String>,
    /// Strip answers from the Internet that point into your network (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub rebind_protection: Option<bool>,
    /// Domains that may point into your network, comma separated
    #[arg(long)]
    pub rebind_exceptions: Option<String>,
}

#[derive(Subcommand)]
pub enum HostCommands {
    /// Answer a name with an address of your own
    Add {
        /// Host name (the part before the first dot)
        #[arg(long)]
        hostname: String,
        /// Domain of the name
        #[arg(long)]
        domain: String,
        /// IPv4 or IPv6 address to answer with
        #[arg(long)]
        address: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Stop answering a name of your own
    Delete {
        /// Id (see `patronus dns show`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum DomainCommands {
    /// Send the questions for a domain to another DNS server
    Add {
        /// Domain, e.g. corp.example
        domain: String,
        /// The server: ADDRESS or ADDRESS@PORT
        #[arg(long)]
        server: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Stop sending a domain to another server
    Delete {
        /// Id (see `patronus dns show`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum BlockCommands {
    /// Never answer a name
    Add {
        /// Domain to block
        domain: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Answer a blocked name again
    Delete {
        /// Id (see `patronus dns show`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum FilterCommands {
    /// Show the block lists, the allow list and how many names were blocked
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// The block lists you subscribed to
    List {
        #[command(subcommand)]
        action: FilterListCommands,
    },
    /// Names that are never blocked, whatever the lists say
    Allow {
        #[command(subcommand)]
        action: FilterAllowCommands,
    },
    /// Download the lists now and apply them
    Refresh {
        /// Only this list (see `patronus dns filter show`) [default: all]
        id: Option<i64>,
    },
    /// Change how often the lists are downloaded and how big they may get
    Settings {
        /// Hours between downloads (1 to 168)
        #[arg(long)]
        refresh_hours: Option<i64>,
        /// Most names loaded in all (0 = what the memory allows)
        #[arg(long)]
        max_domains: Option<i64>,
    },
    /// The questions that were answered or blocked
    Log {
        #[command(subcommand)]
        action: FilterLogCommands,
    },
}

#[derive(clap::Args)]
pub struct ListArgs {
    /// Name of the list [default: the catalog's]
    #[arg(long)]
    pub name: Option<String>,
    /// Address to download the list from
    #[arg(long)]
    pub url: Option<String>,
    /// How the list is written
    #[arg(long, value_parser = PossibleValuesParser::new(dnsfilter::FORMATS))]
    pub format: Option<String>,
    /// A listed name also blocks its subdomains (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub subdomains: Option<bool>,
    /// Use the list (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub enabled: Option<bool>,
    /// What a blocked name answers with (empty = the DNS setting)
    #[arg(long, value_parser = PossibleValuesParser::new(dnsfilter::RPZ_ACTIONS))]
    pub action: Option<String>,
    /// Read the list's access key from the first line of this file
    #[arg(long, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum FilterListCommands {
    /// Subscribe to a list from the catalog, or to your own address
    Add {
        /// Catalog entry (see `patronus dns filter show -o json`, key "catalog")
        #[arg(long)]
        catalog: Option<String>,
        #[command(flatten)]
        args: ListArgs,
    },
    /// Change a list
    Set {
        /// Id (see `patronus dns filter show`)
        id: i64,
        #[command(flatten)]
        args: ListArgs,
    },
    /// Unsubscribe from a list
    Delete {
        /// Id (see `patronus dns filter show`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum FilterAllowCommands {
    /// Never block a name
    Add {
        /// What PATTERN is
        #[arg(long, value_parser = PossibleValuesParser::new(dnsfilter::ALLOW_KINDS))]
        kind: String,
        /// The name, the pattern with * or the regular expression
        pattern: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Block a name by the lists again
    Delete {
        /// Id (see `patronus dns filter show`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum FilterLogCommands {
    /// Show the recent questions
    Show {
        /// Only names that contain this text
        #[arg(long)]
        search: Option<String>,
        /// Only blocked questions (true) or only answered ones (false)
        #[arg(long, action = ArgAction::Set)]
        blocked: Option<bool>,
        /// Only questions from this address
        #[arg(long)]
        client: Option<String>,
        /// Most rows shown
        #[arg(long)]
        limit: Option<i64>,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Delete the recorded questions
    Clear,
}

#[cfg(feature = "segmentation")]
#[derive(Subcommand)]
pub enum PolicyCommands {
    /// Show the policies and the device each one answers
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Ask what a name resolves to for a device, and why
    Test {
        /// The name to look up
        name: String,
        /// Device id
        #[arg(long)]
        device: Option<i64>,
        /// Address of the device
        #[arg(long)]
        ip: Option<String>,
        /// Policy id
        #[arg(long)]
        policy: Option<i64>,
        /// Record type
        #[arg(long = "type", default_value = "A")]
        qtype: String,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Choose the policy of every device that has none
    Default {
        /// Policy id (see `patronus dns policy show`)
        policy_id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Dns { action } => commands::dns::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("dns", crate::help::NET, "Answer names for your networks and block unwanted ones", "patronus dns show\npatronus dns filter show"),
    crate::help::H("dns show", "", "Show the DNS settings, your own names and blocked names", "patronus dns show -o json"),
    crate::help::H("dns set", "", "Change the DNS settings", "patronus dns set --mode forwarder --upstreams 9.9.9.9,149.112.112.112"),
    crate::help::H("dns host", "", "Answer names with an address of your own", "patronus dns host add --hostname nas --domain home.lan --address 192.168.1.20"),
    crate::help::H("dns host add", "", "Answer a name with an address of your own", "patronus dns host add --hostname nas --domain home.lan --address 192.168.1.20"),
    crate::help::H("dns host delete", "", "Stop answering a name of your own", "patronus dns host delete 3"),
    crate::help::H("dns domain", "", "Send a domain to another DNS server", "patronus dns domain add corp.example --server 10.0.0.53"),
    crate::help::H("dns domain add", "", "Send the questions for a domain to another server", "patronus dns domain add corp.example --server 10.0.0.53@5353"),
    crate::help::H("dns domain delete", "", "Stop sending a domain to another server", "patronus dns domain delete 2"),
    crate::help::H("dns block", "", "Never answer chosen names", "patronus dns block add ads.example"),
    crate::help::H("dns block add", "", "Never answer a name", "patronus dns block add ads.example --description ads"),
    crate::help::H("dns block delete", "", "Answer a blocked name again", "patronus dns block delete 4"),
    crate::help::H("dns filter", "", "Block names with ready-made lists", "patronus dns filter show"),
    crate::help::H("dns filter show", "", "Show the block lists, allow list and blocked counts", "patronus dns filter show -o json"),
    crate::help::H("dns filter list", "", "Subscribe to or change block lists", "patronus dns filter show"),
    crate::help::H("dns filter list add", "", "Subscribe to a block list", "patronus dns filter list add --catalog stevenblack"),
    crate::help::H("dns filter list set", "", "Change a block list", "patronus dns filter list set 1 --enabled false"),
    crate::help::H("dns filter list delete", "", "Unsubscribe from a block list", "patronus dns filter list delete 1"),
    crate::help::H("dns filter allow", "", "Names that are never blocked", "patronus dns filter allow add --kind domain example.com"),
    crate::help::H("dns filter allow add", "", "Never block a name", "patronus dns filter allow add --kind domain tracker-free.example"),
    crate::help::H("dns filter allow delete", "", "Block a name by the lists again", "patronus dns filter allow delete 2"),
    crate::help::H("dns filter refresh", "", "Download the block lists now", "patronus dns filter refresh"),
    crate::help::H("dns filter settings", "", "Set how often block lists are downloaded", "patronus dns filter settings --refresh-hours 12"),
    crate::help::H("dns filter log", "", "Look at the questions that were blocked", "patronus dns filter log show --blocked true"),
    crate::help::H("dns filter log show", "", "Show the recent questions and what happened to them", "patronus dns filter log show --blocked true --limit 20"),
    crate::help::H("dns filter log clear", "", "Delete the recorded questions", "patronus dns filter log clear"),
    #[cfg(feature = "segmentation")]
    crate::help::H("dns policy", "", "Choose which block lists apply to which devices", "patronus dns policy show"),
    #[cfg(feature = "segmentation")]
    crate::help::H("dns policy show", "", "Show the policies and the device each one answers", "patronus dns policy show -o json"),
    #[cfg(feature = "segmentation")]
    crate::help::H("dns policy test", "", "Ask what a name resolves to for a device", "patronus dns policy test ads.example --ip 192.168.1.50"),
    #[cfg(feature = "segmentation")]
    crate::help::H("dns policy default", "", "Choose the policy of devices that have none", "patronus dns policy default 1"),
];
