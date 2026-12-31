// area-order: 423
//! `patronus gateway`: command definitions and dispatch (registered by build.rs).
//! The web page "Routing" (Gateways, Default gateway) does the same through `patronus_network::routes_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::{ArgAction, Subcommand};
use patronus_network::routes;

#[derive(Subcommand)]
pub enum Cmd {
    /// Gateways: the routers that lead to other networks, and the default one
    Gateway {
        #[command(subcommand)]
        action: GatewayCommands,
    },
}

#[derive(Subcommand)]
pub enum GatewayCommands {
    /// List the gateways with their state
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a gateway and apply it
    Add {
        /// Name, for example WAN_GW (letters, digits, - and _)
        name: String,
        /// @wan, @lan, @optN or a device name
        #[arg(long)]
        interface: String,
        /// Address family
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(routes::FAMILIES))]
        family: Option<String>,
        /// Gateway address [default: dynamic, learned from the interface]
        #[arg(long)]
        address: Option<String>,
        /// Monitor IP [default: the gateway]
        #[arg(long)]
        monitor_ip: Option<String>,
        /// More monitor IPs, comma separated
        #[arg(long)]
        monitor_ips: Option<String>,
        /// How many monitor IPs must answer
        #[arg(long, default_value_t = routes::DEFAULT_MONITOR_RELIABILITY)]
        reliability: u32,
        /// Seconds between probe rounds
        #[arg(long, default_value_t = routes::DEFAULT_MONITOR_INTERVAL)]
        interval: u32,
        /// Failed rounds before the gateway counts as down
        #[arg(long, default_value_t = routes::DEFAULT_MONITOR_DOWN)]
        down: u32,
        /// Good rounds before a down gateway counts as up
        #[arg(long, default_value_t = routes::DEFAULT_MONITOR_UP)]
        up: u32,
        /// Watch the gateway (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        monitor: bool,
        /// Loss threshold in percent
        #[arg(long, default_value_t = routes::DEFAULT_LOSS_THRESHOLD)]
        loss_threshold: u32,
        /// Latency threshold in milliseconds
        #[arg(long, default_value_t = routes::DEFAULT_LATENCY_THRESHOLD)]
        latency_threshold: u32,
        /// Seconds a recovered gateway must stay healthy (0 = at once)
        #[arg(long, default_value_t = 0)]
        failback_delay: u32,
        /// Seconds to move traffic back to a recovered gateway (0 = at once)
        #[arg(long, default_value_t = 0)]
        failback_ramp: u32,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Change a gateway and apply it
    ///
    /// Only the options you give change. An empty value ("") clears address
    /// (dynamic), monitor IPs or description.
    Edit {
        /// Gateway name (see `patronus gateway list`)
        name: String,
        /// @wan, @lan, @optN or a device name
        #[arg(long)]
        interface: Option<String>,
        /// Address family
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(routes::FAMILIES))]
        family: Option<String>,
        /// Gateway address ("" = dynamic, learned from the interface)
        #[arg(long)]
        address: Option<String>,
        /// Monitor IP ("" = the gateway)
        #[arg(long)]
        monitor_ip: Option<String>,
        /// More monitor IPs, comma separated ("" = none)
        #[arg(long)]
        monitor_ips: Option<String>,
        /// How many monitor IPs must answer
        #[arg(long)]
        reliability: Option<u32>,
        /// Seconds between probe rounds
        #[arg(long)]
        interval: Option<u32>,
        /// Failed rounds before the gateway counts as down
        #[arg(long)]
        down: Option<u32>,
        /// Good rounds before a down gateway counts as up
        #[arg(long)]
        up: Option<u32>,
        /// Watch the gateway (true or false)
        #[arg(long, action = ArgAction::Set)]
        monitor: Option<bool>,
        /// Loss threshold in percent
        #[arg(long)]
        loss_threshold: Option<u32>,
        /// Latency threshold in milliseconds
        #[arg(long)]
        latency_threshold: Option<u32>,
        /// Seconds a recovered gateway must stay healthy (0 = at once)
        #[arg(long)]
        failback_delay: Option<u32>,
        /// Seconds to move traffic back to a recovered gateway (0 = at once)
        #[arg(long)]
        failback_ramp: Option<u32>,
        /// Free text shown in the list ("" = none)
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a gateway and apply
    Delete {
        /// Gateway name (see `patronus gateway list`)
        name: String,
    },
    /// The default gateway for IPv4 and IPv6
    Default {
        #[command(subcommand)]
        action: DefaultCommands,
    },
}

#[derive(Subcommand)]
pub enum DefaultCommands {
    /// Show the default gateway for IPv4 and IPv6
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Choose the default gateway and apply
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["ipv4", "ipv6"])))]
    Set {
        /// Gateway or group name for IPv4, or `automatic`
        #[arg(long)]
        ipv4: Option<String>,
        /// Gateway or group name for IPv6, or `automatic`
        #[arg(long)]
        ipv6: Option<String>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Gateway { action } => commands::routing::gateway(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("gateway", crate::help::NET, "Choose the routers that lead to other networks", "patronus gateway list\npatronus gateway default show"),
    crate::help::H("gateway list", "", "List the gateways with their state", "patronus gateway list -o json"),
    crate::help::H("gateway add", "", "Add a gateway", "patronus gateway add WAN_GW --interface @wan --monitor-ip 9.9.9.9"),
    crate::help::H("gateway edit", "", "Change a gateway", "patronus gateway edit WAN_GW --monitor-ip 1.1.1.1 --interval 5"),
    crate::help::H("gateway delete", "", "Delete a gateway", "patronus gateway delete WAN_GW"),
    crate::help::H("gateway default", "", "Show or choose the default gateway", "patronus gateway default show"),
    crate::help::H("gateway default show", "", "Show the default gateway for IPv4 and IPv6", "patronus gateway default show -o json"),
    crate::help::H("gateway default set", "", "Choose the default gateway", "patronus gateway default set --ipv4 WAN_GW"),
];
