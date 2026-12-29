// area-order: 250
//! `patronus policy`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{policy};

#[derive(Subcommand)]
pub enum Cmd {
    /// Manage routing policies
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
}

#[derive(Subcommand)]
pub enum PolicyCommands {
    /// Create a routing policy
    Create {
        /// Policy name
        name: String,

        /// Source subnet
        #[arg(short, long)]
        source: String,

        /// Destination subnet
        #[arg(short, long)]
        destination: String,

        /// Action (allow, deny, route)
        #[arg(short, long)]
        action: String,

        /// Priority (lower = higher priority)
        #[arg(short, long, default_value = "100")]
        priority: u32,
    },

    /// List all policies
    List,

    /// Show policy details
    Show {
        /// Policy name or ID
        policy: String,
    },

    /// Delete a policy
    Delete {
        /// Policy name or ID
        policy: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Policy { action } => {
            policy::handle_policy_command(action, ctx.config).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("policy", crate::help::SAMPLES, "Edit routing policies in the sample settings file", "patronus policy list"),
    crate::help::H("policy create", "", "Add a policy to the sample settings file", "patronus policy create p1 --source lan --destination wan --action allow"),
    crate::help::H("policy list", "", "List the policies of the sample settings file", "patronus policy list"),
    crate::help::H("policy show", "", "Show one policy (sample output)", "patronus policy show p1"),
    crate::help::H("policy delete", "", "Delete a policy (sample output)", "patronus policy delete p1"),
];
