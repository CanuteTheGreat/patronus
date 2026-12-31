// area-order: 425
// area-cfg: feature = "qos"
//! `patronus qos`: command definitions and dispatch (registered by build.rs).
//! The web page "Traffic shaping" does the same through `patronus_network::lan_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::{ArgAction, Subcommand};
use patronus_network::shaping;

#[derive(Subcommand)]
pub enum Cmd {
    /// Traffic shaping: keep a busy line responsive or cap its speed
    Qos {
        #[command(subcommand)]
        action: QosCommands,
    },
}

#[derive(Subcommand)]
pub enum QosCommands {
    /// List the shapers and whether they are active
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Shape the traffic leaving a network and apply it
    Add {
        /// The network or device to shape: @wan, @lan, @optN or a device name
        #[arg(long)]
        interface: String,
        /// cake (fair and low delay), fq_codel (low delay, no cap) or limit (a fixed speed)
        #[arg(long, value_parser = PossibleValuesParser::new(shaping::MODES))]
        mode: String,
        /// Speed in kbit/s (64 to 100000000); not for fq_codel
        #[arg(long)]
        rate_kbit: Option<u32>,
        /// Add it switched off
        #[arg(long)]
        disabled: bool,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Change a shaper and apply it (only the options you give change)
    Set {
        /// Shaper id (see `patronus qos list`)
        id: i64,
        /// The network or device to shape
        #[arg(long)]
        interface: Option<String>,
        /// cake, fq_codel or limit
        #[arg(long, value_parser = PossibleValuesParser::new(shaping::MODES))]
        mode: Option<String>,
        /// Speed in kbit/s (64 to 100000000)
        #[arg(long)]
        rate_kbit: Option<u32>,
        /// Switch the shaper on or off (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: Option<bool>,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a shaper and take its shaping off the line
    Delete {
        /// Shaper id (see `patronus qos list`)
        id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Qos { action } => commands::qos::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("qos", crate::help::NET, "Shape traffic so a busy line stays responsive", "patronus qos list\npatronus qos add --interface @wan --mode cake --rate-kbit 90000"),
    crate::help::H("qos list", "", "List the shapers and whether they are active", "patronus qos list -o json"),
    crate::help::H("qos add", "", "Shape the traffic leaving a network", "patronus qos add --interface @wan --mode cake --rate-kbit 90000"),
    crate::help::H("qos set", "", "Change a shaper", "patronus qos set 1 --rate-kbit 50000"),
    crate::help::H("qos delete", "", "Delete a shaper", "patronus qos delete 1"),
];
