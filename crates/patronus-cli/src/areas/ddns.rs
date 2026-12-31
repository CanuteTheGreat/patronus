// area-order: 423
// area-cfg: feature = "dns-server"
//! `patronus ddns`: command definitions and dispatch (registered by build.rs).
//! The web page "DNS & filtering" (dynamic DNS) does the same through `patronus_network::lan_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::{ArgAction, Subcommand};
use patronus_network::ddns;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Dynamic DNS: keep a public name pointing at this router's address
    Ddns {
        #[command(subcommand)]
        action: DdnsCommands,
    },
}

#[derive(clap::Args)]
pub struct Secret {
    /// Read the password or token from the first line of this file
    #[arg(long, value_name = "FILE", conflicts_with = "password_stdin")]
    pub password_file: Option<PathBuf>,
    /// Read the password or token from one line of stdin
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Subcommand)]
pub enum DdnsCommands {
    /// List the dynamic DNS entries and what they last did
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a dynamic DNS entry and apply it
    Add {
        /// Who updates the name
        #[arg(long, value_parser = PossibleValuesParser::new(ddns::PROVIDERS))]
        provider: String,
        /// The name to keep up to date, e.g. home.example.com
        #[arg(long)]
        hostname: String,
        /// The network whose address is published: @wan, @optN or a device name
        #[arg(long, default_value = ddns::DEFAULT_INTERFACE)]
        interface: String,
        /// Account name at the provider
        #[arg(long)]
        username: Option<String>,
        /// Server or update address (the zone id for cloudflare, the URL for custom)
        #[arg(long)]
        server: Option<String>,
        /// Which addresses are published
        #[arg(long, default_value = ddns::DEFAULT_FAMILY, value_parser = PossibleValuesParser::new(ddns::FAMILIES))]
        family: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Add it switched off
        #[arg(long)]
        disabled: bool,
        #[command(flatten)]
        secret: Secret,
    },
    /// Change a dynamic DNS entry and apply it (only the options you give change)
    Set {
        /// Entry id (see `patronus ddns list`)
        id: i64,
        /// Who updates the name
        #[arg(long, value_parser = PossibleValuesParser::new(ddns::PROVIDERS))]
        provider: Option<String>,
        /// The name to keep up to date
        #[arg(long)]
        hostname: Option<String>,
        /// The network whose address is published
        #[arg(long)]
        interface: Option<String>,
        /// Account name at the provider
        #[arg(long)]
        username: Option<String>,
        /// Server or update address
        #[arg(long)]
        server: Option<String>,
        /// Which addresses are published
        #[arg(long, value_parser = PossibleValuesParser::new(ddns::FAMILIES))]
        family: Option<String>,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Switch the entry on or off (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: Option<bool>,
        #[command(flatten)]
        secret: Secret,
    },
    /// Delete a dynamic DNS entry
    Delete {
        /// Entry id (see `patronus ddns list`)
        id: i64,
    },
    /// Send the current address to every provider now
    Update,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Ddns { action } => commands::ddns::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("ddns", crate::help::NET, "Keep a public name pointing at this router", "patronus ddns list\npatronus ddns update"),
    crate::help::H("ddns list", "", "List the dynamic DNS entries and their last result", "patronus ddns list -o json"),
    crate::help::H("ddns add", "", "Keep a public name up to date with this address", "echo 'my-token' | patronus ddns add --provider duckdns --hostname home.duckdns.org --password-stdin"),
    crate::help::H("ddns set", "", "Change a dynamic DNS entry", "patronus ddns set 1 --enabled false"),
    crate::help::H("ddns delete", "", "Delete a dynamic DNS entry", "patronus ddns delete 1"),
    crate::help::H("ddns update", "", "Send the current address to every provider now", "patronus ddns update"),
];
