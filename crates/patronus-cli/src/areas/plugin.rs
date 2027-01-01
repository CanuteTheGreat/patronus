// area-order: 190
// area-cfg: feature = "plugins"
//! `patronus plugin`: command definitions and dispatch (registered by build.rs).

use crate::commands::{self};
use crate::Ctx;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// Signed plugins: install and manage them, make keys and bundles (USE=plugins)
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },
}

#[derive(Subcommand)]
pub enum PluginCommands {
    /// List the installed plugins and the keys you trust
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(commands::netout::FORMATS))]
        output: String,
    },
    /// Install (or update) a plugin from a signed bundle file
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Install {
        /// The bundle file (made by `plugin pack`)
        bundle: std::path::PathBuf,
    },
    /// Switch an installed plugin on
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Enable {
        /// Name of the plugin
        name: String,
    },
    /// Switch an installed plugin off
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Disable {
        /// Name of the plugin
        name: String,
    },
    /// Remove an installed plugin
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Remove {
        /// Name of the plugin
        name: String,
    },
    /// Show and change the settings of a plugin
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Settings {
        #[command(subcommand)]
        action: SettingsCommands,
    },
    /// The public keys whose signed bundles this router accepts
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    Key {
        #[command(subcommand)]
        action: KeyCommands,
    },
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

#[cfg(any(feature = "web", feature = "web-multicall"))]
#[derive(Subcommand)]
pub enum SettingsCommands {
    /// Show the settings of a plugin (secrets are never shown)
    Show {
        /// Name of the plugin
        name: String,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(commands::netout::FORMATS))]
        output: String,
    },
    /// Change settings of a plugin (all or nothing; the plugin restarts when they changed)
    Set {
        /// Name of the plugin
        name: String,
        /// KEY=VALUE (repeatable; a list is comma separated)
        #[arg(long = "set", value_name = "KEY=VALUE")]
        set: Vec<String>,
        /// KEY=FILE: read the value from the first line of the file (for secrets; repeatable)
        #[arg(long = "set-file", value_name = "KEY=FILE")]
        set_file: Vec<String>,
        /// Put a setting back to its default (repeatable)
        #[arg(long = "clear", value_name = "KEY")]
        clear: Vec<String>,
    },
}

#[cfg(any(feature = "web", feature = "web-multicall"))]
#[derive(Subcommand)]
pub enum KeyCommands {
    /// Trust a public key
    Add {
        /// A name for the key
        label: String,
        /// The public key file (made by `plugin keygen`)
        #[arg(long = "pub", value_name = "FILE")]
        public: std::path::PathBuf,
    },
    /// Stop trusting a key
    Delete {
        /// Key id, as `plugin list` shows it
        id: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Plugin { action } => match action {
            #[cfg(any(feature = "web", feature = "web-multicall"))]
            PluginCommands::List { .. }
            | PluginCommands::Install { .. }
            | PluginCommands::Enable { .. }
            | PluginCommands::Disable { .. }
            | PluginCommands::Remove { .. }
            | PluginCommands::Settings { .. }
            | PluginCommands::Key { .. } => {
                commands::pluginctl::run(action, ctx.db.as_deref()).await?
            }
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
    crate::help::H("plugin", crate::help::AUTO, "Install, manage and make signed plugins", "patronus plugin verify bundle.pbundle --pub key.pub"),
    crate::help::H("plugin keygen", "", "Make a signing key pair", "patronus plugin keygen --out mykey"),
    crate::help::H("plugin pack", "", "Pack a plugin folder into a signed bundle", "patronus plugin pack ./myplugin --key mykey.key --out my.pbundle"),
    crate::help::H("plugin verify", "", "Check a bundle against a public key", "patronus plugin verify my.pbundle --pub mykey.pub"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin list", "", "List the installed plugins and trusted keys", "patronus plugin list"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin install", "", "Install a plugin from a signed bundle", "patronus plugin install my.pbundle"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin enable", "", "Switch a plugin on", "patronus plugin enable my-plugin"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin disable", "", "Switch a plugin off", "patronus plugin disable my-plugin"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin remove", "", "Remove a plugin", "patronus plugin remove my-plugin"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin settings", "", "Show and change the settings of a plugin", "patronus plugin settings show my-plugin"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin settings show", "", "Show the settings of a plugin", "patronus plugin settings show my-plugin"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin settings set", "", "Change settings of a plugin", "patronus plugin settings set my-plugin --set port=8080 --set-file token=/root/token"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin key", "", "Show and change the keys you trust", "patronus plugin key add mykey --pub mykey.pub"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin key add", "", "Trust a public key", "patronus plugin key add mykey --pub mykey.pub"),
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    crate::help::H("plugin key delete", "", "Stop trusting a key", "patronus plugin key delete 1a2b3c4d"),
];
