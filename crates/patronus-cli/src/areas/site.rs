// area-order: 230
//! `patronus site`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{site};

#[derive(Subcommand)]
pub enum Cmd {
    /// Manage sites
    Site {
        #[command(subcommand)]
        action: SiteCommands,
    },
}

#[derive(Subcommand)]
pub enum SiteCommands {
    /// Create a new site
    Create {
        /// Site name
        name: String,

        /// Site location
        #[arg(short, long)]
        location: String,

        /// Site IP address
        #[arg(short, long)]
        address: String,
    },

    /// List all sites
    List,

    /// Show site details
    Show {
        /// Site name or ID
        site: String,
    },

    /// Delete a site
    Delete {
        /// Site name or ID
        site: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Site { action } => {
            site::handle_site_command(action, ctx.config).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("site", crate::help::SAMPLES, "Edit sites in the sample settings file", "patronus site list"),
    crate::help::H("site create", "", "Add a site to the sample settings file", "patronus site create hq --location Berlin --address 192.0.2.1"),
    crate::help::H("site list", "", "List the sites of the sample settings file", "patronus site list"),
    crate::help::H("site show", "", "Show one site of the sample settings file", "patronus site show hq"),
    crate::help::H("site delete", "", "Remove a site from the sample settings file", "patronus site delete hq"),
];
