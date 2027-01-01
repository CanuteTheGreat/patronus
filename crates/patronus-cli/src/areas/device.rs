// area-order: 232
//! `patronus device`: the Device page (LEDs, scheduled restart, SSH keys, this unit's address) from a
//! shell (registered by build.rs). The work is `patronus_network::sysops`, the code the page uses.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// This unit's own settings: LEDs, scheduled restart, SSH keys and address (the Device page;
    /// on a small router or access point)
    Device {
        #[command(subcommand)]
        action: DeviceCommands,
    },
}

#[derive(Subcommand)]
pub enum DeviceCommands {
    /// The status lights of the unit
    Leds {
        #[command(subcommand)]
        action: LedsCommands,
    },
    /// Restart the unit by itself at a fixed time
    #[command(name = "restart-schedule")]
    RestartSchedule {
        #[command(subcommand)]
        action: RestartCommands,
    },
    /// The keys that may sign in over SSH
    #[command(name = "ssh-key")]
    SshKey {
        #[command(subcommand)]
        action: SshKeyCommands,
    },
    /// The address this unit has on your network
    Address {
        #[command(subcommand)]
        action: AddressCommands,
    },
}

#[derive(Subcommand)]
pub enum LedsCommands {
    /// Show whether the lights are on
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Switch the lights on or off
    Set {
        /// on or off
        #[arg(value_parser = PossibleValuesParser::new(["on", "off"]))]
        state: String,
    },
}

#[derive(Subcommand)]
pub enum RestartCommands {
    /// Show when the unit restarts
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Change when the unit restarts
    Set {
        /// off, daily or weekly
        #[arg(value_parser = PossibleValuesParser::new(patronus_network::apdev::RESTART_MODES))]
        mode: String,
        /// Time of day, HH:MM (24 hours); default 04:30
        #[arg(long)]
        time: Option<String>,
        /// Weekly: the day
        #[arg(long, value_parser = PossibleValuesParser::new(patronus_network::apdev::DAYS))]
        day: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum SshKeyCommands {
    /// List the keys
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Allow a key to sign in as an account
    Add {
        /// The account, such as root
        user: String,
        /// The public key: the whole line of the .pub file, in quotes
        #[arg(long, value_name = "LINE", conflicts_with = "key_file", required_unless_present = "key_file")]
        key: Option<String>,
        /// A file with the public key
        #[arg(long, value_name = "FILE")]
        key_file: Option<std::path::PathBuf>,
    },
    /// Take a key away
    Delete {
        /// The account
        user: String,
        /// The key's fingerprint (see `patronus device ssh-key list`)
        fingerprint: String,
    },
}

#[derive(Subcommand)]
pub enum AddressCommands {
    /// Show how the unit gets its address, and whether a change waits for confirmation
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Change the address; the old one comes back unless you confirm from the new one in time
    Set {
        /// dhcp = the network gives it, static = you choose it
        #[arg(value_parser = PossibleValuesParser::new(patronus_network::apdev::ADDRESS_MODES))]
        mode: String,
        /// Static: the address with its prefix, such as 192.168.1.5/24
        #[arg(long)]
        address: Option<String>,
        /// Static: the gateway
        #[arg(long)]
        gateway: Option<String>,
        /// Static: DNS servers (comma list, at most three); default the gateway
        #[arg(long, default_value = "")]
        dns: String,
        /// Seconds to confirm in (30 to 600)
        #[arg(long, default_value_t = 120, value_name = "SECONDS")]
        confirm_within: u64,
    },
    /// Keep the new address (only after reaching the unit by it)
    Confirm {
        /// The address you reached the unit by
        #[arg(long)]
        host: String,
    },
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Device { action } => commands::device::run(action).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("device", crate::help::ROUTER, "Show and change the unit's lights, restart, SSH keys and address", "patronus device leds show"),
    crate::help::H("device leds", "", "Show or switch the status lights", "patronus device leds show"),
    crate::help::H("device leds show", "", "Show whether the lights are on", "patronus device leds show"),
    crate::help::H("device leds set", "", "Switch the lights on or off", "patronus device leds set off"),
    crate::help::H("device restart-schedule", "", "Show or set the automatic restart", "patronus device restart-schedule show"),
    crate::help::H("device restart-schedule show", "", "Show when the unit restarts by itself", "patronus device restart-schedule show"),
    crate::help::H("device restart-schedule set", "", "Set when the unit restarts by itself", "patronus device restart-schedule set weekly --day sun --time 04:30"),
    crate::help::H("device ssh-key", "", "Show and change the keys that may sign in", "patronus device ssh-key list"),
    crate::help::H("device ssh-key list", "", "List the keys that may sign in", "patronus device ssh-key list"),
    crate::help::H("device ssh-key add", "", "Allow a key to sign in", "patronus device ssh-key add root --key-file id_ed25519.pub"),
    crate::help::H("device ssh-key delete", "", "Take a key away", "patronus device ssh-key delete root SHA256:abc"),
    crate::help::H("device address", "", "Show or change the unit's address", "patronus device address show"),
    crate::help::H("device address show", "", "Show how the unit gets its address", "patronus device address show"),
    crate::help::H("device address set", "", "Change the unit's address, with a way back", "patronus device address set static --address 192.168.1.5/24 --gateway 192.168.1.1"),
    crate::help::H("device address confirm", "", "Keep the new address", "patronus device address confirm --host 192.168.1.5"),
];
