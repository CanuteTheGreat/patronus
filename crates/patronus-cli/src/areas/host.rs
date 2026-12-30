// area-order: 230
//! `patronus host`: command definitions and dispatch (registered by build.rs).

use crate::commands::{self, output::Output};
use crate::Ctx;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// Host name, DNS domain and time zone of this router (System page, General)
    Host {
        #[command(subcommand)]
        action: HostCommands,
    },
}

#[derive(Subcommand)]
pub enum HostCommands {
    /// Show the host name, DNS domain and time zone that are set
    Show {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = Output::Text)]
        output: Output,
    },
    /// Set the host name, DNS domain and/or time zone, and apply them
    Set {
        /// Host name: one label of letters, digits and '-' (no dots)
        #[arg(long, visible_alias = "hostname", value_name = "NAME")]
        name: Option<String>,
        /// DNS domain, for example example.org (empty = none)
        #[arg(long, value_name = "DOMAIN")]
        domain: Option<String>,
        /// Time zone: a zoneinfo name such as Europe/Berlin or UTC
        #[arg(long, value_name = "TZ")]
        timezone: Option<String>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Host { action } => match action {
            HostCommands::Show { output } => commands::host::show(ctx.db.as_deref(), output).await?,
            HostCommands::Set {
                name,
                domain,
                timezone,
            } => commands::host::set(ctx.db.as_deref(), name, domain, timezone).await?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("host", crate::help::ROUTER, "Show or set the host name and time zone", "patronus host show"),
    crate::help::H("host show", "", "Show the host name, DNS domain and time zone", "patronus host show -o json"),
    crate::help::H("host set", "", "Set the host name, DNS domain and time zone", "patronus host set --name gw1 --timezone Europe/Berlin"),
];
