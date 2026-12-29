// area-order: 200
// area-cfg: feature = "wifi-ap"
//! `patronus ap-wifi`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Access-point Wi-Fi of a router-tier unit (/etc/patronus/ap.env) as a declarative document:
    /// export it, plan a change, apply it (radios restart and are verified, rolled back on failure)
    #[command(name = "ap-wifi")]
    ApWifi {
        #[command(subcommand)]
        action: ApWifiCommands,
    },
}

#[derive(Subcommand)]
pub enum ApWifiCommands {
    /// Settings (no passphrases), live radio state (channel, width) and BSS states as JSON
    Show,
    /// The settings as a declarative YAML document (no passphrases; --json for JSON)
    Export {
        /// Print JSON instead of YAML
        #[arg(long)]
        json: bool,
    },
    /// Validate a document and show what applying it would change (nothing is written)
    Plan {
        /// YAML or JSON document (`-` = stdin)
        file: std::path::PathBuf,
    },
    /// Apply a document: write ap.env, restart the radios, verify every network (rolled back on failure)
    Apply {
        /// YAML or JSON document (`-` = stdin)
        file: std::path::PathBuf,
    },
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::ApWifi { action } => match action {
            ApWifiCommands::Show => commands::apwifi::show()?,
            ApWifiCommands::Export { json } => commands::apwifi::export(json)?,
            ApWifiCommands::Plan { file } => commands::apwifi::plan(file)?,
            ApWifiCommands::Apply { file } => commands::apwifi::apply(file)?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("ap-wifi", crate::help::OLD, "Old name of `patronus wifi ap`", "patronus ap-wifi show"),
    crate::help::H("ap-wifi show", "", "Show the settings and the state of the radios", "patronus ap-wifi show"),
    crate::help::H("ap-wifi export", "", "Write the settings as a YAML document", "patronus ap-wifi export > ap.yaml"),
    crate::help::H("ap-wifi plan", "", "Show what a document would change (writes nothing)", "patronus ap-wifi plan ap.yaml"),
    crate::help::H("ap-wifi apply", "", "Apply a document and check every network", "patronus ap-wifi apply ap.yaml"),
];
