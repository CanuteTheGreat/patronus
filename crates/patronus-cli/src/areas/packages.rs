// area-order: 192
// area-cfg: all(feature = "plugins", any(feature = "web", feature = "web-multicall"))
//! `patronus packages`: the optional programs you can add to this router (the Packages page) from a shell
//! (registered by build.rs). The work is `patronus_network::packages`, the code the page's routes call.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// Optional programs of this router: see, install, update, remove, repair (the Packages page)
    Packages {
        #[command(subcommand)]
        action: PackagesCommands,
    },
}

#[derive(Subcommand)]
pub enum PackagesCommands {
    /// List the optional programs, whether they are installed, and the latest jobs
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Install a program (runs in the background; see `packages job`)
    Install {
        /// Name, as `packages list` shows it
        id: String,
        /// Wait until the job ends and show how it went
        #[arg(long)]
        wait: bool,
    },
    /// Update a program to the newest version
    Update {
        /// Name, as `packages list` shows it
        id: String,
        /// Wait until the job ends and show how it went
        #[arg(long)]
        wait: bool,
    },
    /// Remove a program
    Remove {
        /// Name, as `packages list` shows it
        id: String,
        /// Wait until the job ends and show how it went
        #[arg(long)]
        wait: bool,
    },
    /// Repair the package system (fetch the package tree again)
    Repair {
        /// Wait until the job ends and show how it went
        #[arg(long)]
        wait: bool,
    },
    /// Look at a job: how far it is and what it said
    Job {
        #[command(subcommand)]
        action: JobCommands,
    },
}

#[derive(Subcommand)]
pub enum JobCommands {
    /// Show the state of a job
    Show {
        /// Number of the job
        id: i64,
    },
    /// Show the output of a job
    Log {
        /// Number of the job
        id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Packages { action } => commands::packages::run(action, ctx.db.as_deref()).await,
    }
}

pub const HELP: &[crate::help::H] = &[
    crate::help::H("packages", crate::help::UPD, "Install, update and remove optional programs", "patronus packages list"),
    crate::help::H("packages list", "", "List the optional programs and the latest jobs", "patronus packages list"),
    crate::help::H("packages install", "", "Install an optional program", "patronus packages install suricata --wait"),
    crate::help::H("packages update", "", "Update an optional program", "patronus packages update suricata"),
    crate::help::H("packages remove", "", "Remove an optional program", "patronus packages remove suricata"),
    crate::help::H("packages repair", "", "Repair the package system", "patronus packages repair --wait"),
    crate::help::H("packages job", "", "Look at a running or finished job", "patronus packages job show 3"),
    crate::help::H("packages job show", "", "Show the state of a job", "patronus packages job show 3"),
    crate::help::H("packages job log", "", "Show the output of a job", "patronus packages job log 3"),
];
