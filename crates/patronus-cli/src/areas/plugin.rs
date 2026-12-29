// area-order: 190
// area-cfg: feature = "plugins"
//! `patronus plugin`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Signed plugins: make keys and bundles, check a bundle (USE=plugins)
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },
}

#[derive(Subcommand)]
pub enum PluginCommands {
    /// Make an ed25519 signing key pair (<out>.key private, <out>.pub public)
    Keygen {
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Pack a plugin directory (plugin.json + files/) into a signed bundle
    Pack {
        dir: std::path::PathBuf,
        #[arg(long)]
        key: std::path::PathBuf,
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Check a bundle against a public key file
    Verify {
        bundle: std::path::PathBuf,
        #[arg(long = "pub")]
        public: std::path::PathBuf,
    },
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Plugin { action } => match action {
            PluginCommands::Keygen { out } => commands::plugin::keygen(&out)?,
            PluginCommands::Pack { dir, key, out } => commands::plugin::pack(&dir, &key, &out)?,
            PluginCommands::Verify { bundle, public } => {
                commands::plugin::verify(&bundle, &public)?
            }
        },
    }
    Ok(())
}
