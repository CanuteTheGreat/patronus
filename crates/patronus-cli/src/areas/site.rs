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
