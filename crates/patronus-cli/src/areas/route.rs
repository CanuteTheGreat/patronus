// area-order: 422
//! `patronus route`: command definitions and dispatch (registered by build.rs).
//! The web page "Routing" (Static routes) does the same through `patronus_network::routes_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::{ArgAction, Subcommand};
use patronus_network::routes;

#[derive(Subcommand)]
pub enum Cmd {
    /// Static routes: networks that are reached through a gateway or an interface
    Route {
        #[command(subcommand)]
        action: RouteCommands,
    },
}

#[derive(Subcommand)]
pub enum RouteCommands {
    /// List the static routes
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show the routing table the system uses now (what the Routing page lists)
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Table {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a static route and apply it
    Add {
        /// Network, for example 10.20.0.0/16
        destination: String,
        /// IP address or name of a gateway (see `patronus gateway list`)
        #[arg(long)]
        gateway: Option<String>,
        /// @lan, @optN or a device name
        #[arg(long)]
        interface: Option<String>,
        /// Route metric (0 to 1000000)
        #[arg(long)]
        metric: Option<u32>,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Use the route (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        enabled: bool,
    },
    /// Change a static route and apply it
    ///
    /// Only the options you give change. An empty value ("") clears gateway,
    /// interface or description.
    Edit {
        /// Route id (see `patronus route list`)
        id: i64,
        /// Network, for example 10.20.0.0/16
        #[arg(long)]
        destination: Option<String>,
        /// IP address or name of a gateway ("" = none)
        #[arg(long)]
        gateway: Option<String>,
        /// @lan, @optN or a device name ("" = none)
        #[arg(long)]
        interface: Option<String>,
        /// Route metric (0 to 1000000)
        #[arg(long, conflicts_with = "no_metric")]
        metric: Option<u32>,
        /// Remove the metric
        #[arg(long)]
        no_metric: bool,
        /// Free text shown in the list ("" = none)
        #[arg(long)]
        description: Option<String>,
        /// Use the route (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: Option<bool>,
    },
    /// Delete a static route and apply
    Delete {
        /// Route id (see `patronus route list`)
        id: i64,
    },
    /// Gateway groups: failover and load balancing over several gateways
    Group {
        #[command(subcommand)]
        action: GroupCommands,
    },
}

#[derive(Subcommand)]
pub enum GroupCommands {
    /// List the gateway groups with the state of their members
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a gateway group and apply it
    Add {
        /// Name, for example WAN_FAILOVER (letters, digits, - and _)
        name: String,
        /// Members as GATEWAY:TIER[:WEIGHT], comma separated (tier 1-5, weight 1-100)
        #[arg(long)]
        members: String,
        /// What makes a member unusable
        #[arg(long, default_value = routes::DEFAULT_TRIGGER, value_parser = clap::builder::PossibleValuesParser::new(routes::TRIGGERS))]
        trigger: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Change a gateway group and apply it
    ///
    /// Only the options you give change. An empty description ("") clears it.
    Edit {
        /// Group name (see `patronus route group list`)
        name: String,
        /// Members as GATEWAY:TIER[:WEIGHT], comma separated
        #[arg(long)]
        members: Option<String>,
        /// What makes a member unusable
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(routes::TRIGGERS))]
        trigger: Option<String>,
        /// Free text shown in the list ("" = none)
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a gateway group and apply (the gateways stay)
    Delete {
        /// Group name (see `patronus route group list`)
        name: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        #[cfg(any(feature = "web", feature = "web-multicall"))]
        Cmd::Route { action: RouteCommands::Table { output } } => {
            commands::opsweb::route_table(ctx.db.as_deref(), &output).await
        }
        Cmd::Route { action } => commands::routing::route(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("route", crate::help::NET, "Send traffic for other networks through a gateway", "patronus route list\npatronus route add 10.20.0.0/16 --gateway 192.168.1.2"),
    crate::help::H("route list", "", "List the static routes", "patronus route list -o json"),
    crate::help::H("route table", "", "Show the routing table the system uses now", "patronus route table -o json"),
    crate::help::H("route add", "", "Add a static route", "patronus route add 10.20.0.0/16 --gateway 192.168.1.2 --metric 10"),
    crate::help::H("route edit", "", "Change a static route", "patronus route edit 2 --gateway 192.168.1.3 --metric 20"),
    crate::help::H("route group", "", "Work with gateway groups (failover, load balancing)", "patronus route group list"),
    crate::help::H("route group list", "", "List the gateway groups", "patronus route group list -o json"),
    crate::help::H("route group add", "", "Add a gateway group", "patronus route group add WAN_FAILOVER --members WAN_GW:1,BACKUP_GW:2"),
    crate::help::H("route group edit", "", "Change a gateway group", "patronus route group edit WAN_FAILOVER --trigger loss"),
    crate::help::H("route group delete", "", "Delete a gateway group", "patronus route group delete WAN_FAILOVER"),
    crate::help::H("route delete", "", "Delete a static route", "patronus route delete 2"),
];
