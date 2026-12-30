// area-order: 422
//! `patronus route`: command definitions and dispatch (registered by build.rs).
//! The web page "Routing" (Static routes) does the same through `patronus_network::routes_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::{ArgAction, Subcommand};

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
    /// Delete a static route and apply
    Delete {
        /// Route id (see `patronus route list`)
        id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Route { action } => commands::routing::route(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("route", crate::help::NET, "Send traffic for other networks through a gateway", "patronus route list\npatronus route add 10.20.0.0/16 --gateway 192.168.1.2"),
    crate::help::H("route list", "", "List the static routes", "patronus route list -o json"),
    crate::help::H("route add", "", "Add a static route", "patronus route add 10.20.0.0/16 --gateway 192.168.1.2 --metric 10"),
    crate::help::H("route delete", "", "Delete a static route", "patronus route delete 2"),
];
