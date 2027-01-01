// area-order: 234
//! `patronus firmware`: the firmware part of the System page (uploaded image, install, boot rollback)
//! from a shell (registered by build.rs). The work is `patronus_network::sysops` and `bootguard`, the
//! code the page uses.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// The system image of a small router or access point: check an image, install it, and
    /// the automatic way back when a new image does not come up (System page, Firmware)
    Firmware {
        #[command(subcommand)]
        action: FirmwareCommands,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum FirmwareCommands {
    /// Show the running image, an uploaded one and the state of the boot rollback
    Status {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Store an image file and check it (board, checksums, sizes); nothing is installed
    Upload {
        /// The image file
        file: std::path::PathBuf,
    },
    /// Install the checked image (settings are kept) and restart the unit
    Install {
        /// Yes, restart the unit now to install it
        #[arg(long)]
        restart: bool,
        /// Go ahead although this unit is part of an HA pair
        #[arg(long)]
        force: bool,
    },
    /// Throw away the uploaded and any staged image
    Discard,
    /// Go back to the previous image: the unit restarts now
    Rollback {
        /// Yes, restart the unit now
        #[arg(long)]
        restart: bool,
    },
    /// Keep the image that runs on trial
    Confirm,
    /// The rules for going back by itself when a new image does not come up
    #[command(name = "boot-guard")]
    BootGuard {
        #[command(subcommand)]
        action: GuardCommands,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum GuardCommands {
    /// Show the rules
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Change the rules: only the options you give are changed
    Set {
        /// Use the boot rollback: on or off
        #[arg(long, value_parser = PossibleValuesParser::new(["on", "off"]))]
        enabled: Option<String>,
        /// A new image must pass the checks to stay: on or off
        #[arg(long, value_parser = PossibleValuesParser::new(["on", "off"]))]
        require: Option<String>,
        /// Tries before going back (1 to 9)
        #[arg(long)]
        attempts: Option<i64>,
        /// Seconds a new image has to prove itself (60 to 3600)
        #[arg(long, value_name = "SECONDS")]
        window_s: Option<i64>,
        /// Seconds between two checks (2 to 60)
        #[arg(long, value_name = "SECONDS")]
        interval_s: Option<i64>,
        /// Checks in a row that must pass (1 to 20)
        #[arg(long)]
        pass_rounds: Option<i64>,
        /// What is checked: network, ssh, web, hostapd (comma list)
        #[arg(long, value_delimiter = ',', value_parser = PossibleValuesParser::new(patronus_network::bootguard::CHECKS))]
        checks: Option<Vec<String>>,
        /// Address to ping as the network check: gateway, none or an IP address
        #[arg(long)]
        net_ping: Option<String>,
        /// What to do about the access point software: auto, require or off
        #[arg(long, value_parser = PossibleValuesParser::new(patronus_network::bootguard::HOSTAPD_MODES))]
        hostapd: Option<String>,
        /// Let the hardware watchdog restart a unit that hangs: on or off
        #[arg(long, value_parser = PossibleValuesParser::new(["on", "off"]))]
        watchdog: Option<String>,
        /// Seconds before the watchdog restarts the unit (5 to 32)
        #[arg(long, value_name = "SECONDS")]
        watchdog_timeout_s: Option<i64>,
        /// Seconds to wait before restarting after a failed check (10 to 600)
        #[arg(long, value_name = "SECONDS")]
        reboot_grace_s: Option<i64>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Firmware { action } => commands::firmware::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("firmware", crate::help::ROUTER, "Check and install a system image, and the way back", "patronus firmware status"),
    crate::help::H("firmware status", "", "Show the running image and the boot rollback", "patronus firmware status"),
    crate::help::H("firmware upload", "", "Store an image file and check it", "patronus firmware upload image.tar"),
    crate::help::H("firmware install", "", "Install the checked image and restart", "patronus firmware install --restart"),
    crate::help::H("firmware discard", "", "Throw away the uploaded image", "patronus firmware discard"),
    crate::help::H("firmware rollback", "", "Go back to the previous image", "patronus firmware rollback --restart"),
    crate::help::H("firmware confirm", "", "Keep the image that runs on trial", "patronus firmware confirm"),
    crate::help::H("firmware boot-guard", "", "The rules for going back by itself", "patronus firmware boot-guard show"),
    crate::help::H("firmware boot-guard show", "", "Show the rules for going back by itself", "patronus firmware boot-guard show"),
    crate::help::H("firmware boot-guard set", "", "Change the rules for going back by itself", "patronus firmware boot-guard set --attempts 3 --checks network,web"),
];
