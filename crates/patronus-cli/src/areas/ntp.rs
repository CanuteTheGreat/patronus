// area-order: 424
// area-cfg: feature = "ntp-server"
//! `patronus ntp`: command definitions and dispatch (registered by build.rs).
//! The web page "Time (NTP)" does the same through `patronus_network::lan_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::{ArgAction, Subcommand};
use patronus_network::ntp;

/// One of the speeds the web page offers.
fn baud(s: &str) -> Result<u32, String> {
    s.parse::<u32>()
        .ok()
        .filter(|b| ntp::GPS_BAUDS.contains(b))
        .ok_or_else(|| {
            let all: Vec<String> = ntp::GPS_BAUDS.iter().map(|b| b.to_string()).collect();
            format!("{s:?} is not a speed; use one of {}", all.join(", "))
        })
}

#[derive(Subcommand)]
pub enum Cmd {
    /// The clock: where this router gets the time, and who it serves it to
    Ntp {
        #[command(subcommand)]
        action: NtpCommands,
    },
}

#[derive(Subcommand)]
pub enum NtpCommands {
    /// Show the time settings and whether the time service runs
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Change the time settings and apply them (only the options you give change)
    Set {
        /// Serve the time to the devices on your networks (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: Option<bool>,
        /// Where this router gets the time: names or addresses, comma separated
        #[arg(long)]
        servers: Option<String>,
        /// Networks that may ask for the time: @lan, @optN or device names, comma separated
        #[arg(long)]
        interfaces: Option<String>,
        /// Who may ask: the networks above (interfaces) or only the allow list (explicit)
        #[arg(long, value_name = "MODE", value_parser = PossibleValuesParser::new(ntp::ACL_MODES))]
        access_mode: Option<String>,
        /// Addresses or networks always allowed, comma separated
        #[arg(long)]
        allow: Option<String>,
        /// Addresses or networks never served, comma separated
        #[arg(long)]
        deny: Option<String>,
        /// Slow down clients that ask too often (true or false)
        #[arg(long, action = ArgAction::Set)]
        ratelimit: Option<bool>,
        /// Use a GPS receiver as a clock (true or false)
        #[arg(long, action = ArgAction::Set)]
        gps_enabled: Option<bool>,
        /// Serial device of the GPS receiver, e.g. /dev/ttyUSB0
        #[arg(long)]
        gps_device: Option<String>,
        /// Speed of the serial line
        #[arg(long, value_parser = baud)]
        gps_baud: Option<u32>,
        /// Pulse-per-second device, e.g. /dev/pps0 ("" = none)
        #[arg(long)]
        gps_pps_device: Option<String>,
        /// Seconds added to the GPS time (-1 to 1)
        #[arg(long, allow_hyphen_values = true)]
        gps_offset: Option<f64>,
        /// Trust the GPS clock over network servers (true or false)
        #[arg(long, action = ArgAction::Set)]
        gps_prefer: Option<bool>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Ntp { action } => commands::ntp::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("ntp", crate::help::NET, "Set where this router gets the time and who it serves", "patronus ntp show\npatronus ntp set --servers pool.ntp.org"),
    crate::help::H("ntp show", "", "Show the time settings and whether the service runs", "patronus ntp show -o json"),
    crate::help::H("ntp set", "", "Change the time settings", "patronus ntp set --enabled true --servers 0.pool.ntp.org,1.pool.ntp.org"),
];
