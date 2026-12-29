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
        /// Path prefix of the key pair (PREFIX.key and PREFIX.pub)
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Pack a plugin directory (plugin.json + files/) into a signed bundle
    Pack {
        /// Plugin directory (plugin.json and files/)
        dir: std::path::PathBuf,
        /// Private signing key file
        #[arg(long)]
        key: std::path::PathBuf,
        /// Bundle file to write
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Check a bundle against a public key file
    Verify {
        /// Bundle file to check
        bundle: std::path::PathBuf,
        /// Public key file to check it against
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

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("plugin", crate::help::AUTO, "Make and check signed plugins", "patronus plugin verify bundle.pbundle --pub key.pub"),
    crate::help::H("plugin keygen", "", "Make a signing key pair", "patronus plugin keygen --out mykey"),
    crate::help::H("plugin pack", "", "Pack a plugin folder into a signed bundle", "patronus plugin pack ./myplugin --key mykey.key --out my.pbundle"),
    crate::help::H("plugin verify", "", "Check a bundle against a public key", "patronus plugin verify my.pbundle --pub mykey.pub"),
];
