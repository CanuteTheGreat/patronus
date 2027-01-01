// area-order: 36
//! `patronus service`: the service pages of the web UI (IGMP proxy, L2TP, mDNS, NAT64, NetFlow,
//! OpenVPN, web proxy, syslog, UPnP, VRF, Wake-on-LAN, intrusion detection), registered by build.rs.
//! The web does the same through `/api/svc/<slug>` and `patronus_network::lan_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::Subcommand;

/// Every service name is accepted here; the ones this build lacks are answered by the command itself.
fn slug_parser() -> clap::builder::ValueParser {
    clap::builder::ValueParser::new(commands::service::parse_slug)
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Extra services of the router (for example IGMP proxy, VPN server, web proxy, syslog,
    /// Wake-on-LAN): the same pages as in the web UI under Services. A small router image has only
    /// some of them; `patronus service list` shows the ones this device has
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
}

#[derive(Subcommand)]
pub enum ServiceCommands {
    /// List the services and whether each is on
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Say what a service does and which settings it takes
    Info {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show the settings and rows of a service
    Show {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show whether a service is on and what it reports
    Status {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Switch a service on and apply it
    On {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
    },
    /// Switch a service off and apply it
    Off {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
    },
    /// Change settings of a service and apply them
    Set {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// Settings as KEY=VALUE (the keys and allowed values: `patronus service info SERVICE`);
        /// a secret is written KEY=- and read from stdin
        #[arg(required = true, value_name = "KEY=VALUE")]
        values: Vec<String>,
    },
    /// Add a row to a table of a service (a collector, a user, a host ...)
    Add {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// The table (see `patronus service info SERVICE`)
        table: String,
        /// The row as KEY=VALUE (a secret is written KEY=- and read from stdin)
        #[arg(required = true, value_name = "KEY=VALUE")]
        values: Vec<String>,
    },
    /// Change a row of a table of a service
    Change {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// The table (see `patronus service info SERVICE`)
        table: String,
        /// The row number (see `patronus service show SERVICE`)
        id: i64,
        /// The new values as KEY=VALUE (a secret is written KEY=- and read from stdin)
        #[arg(required = true, value_name = "KEY=VALUE")]
        values: Vec<String>,
    },
    /// Remove a row from a table of a service
    Remove {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// The table (see `patronus service info SERVICE`)
        table: String,
        /// The row number (see `patronus service show SERVICE`)
        id: i64,
    },
    /// Press a button of a service (wake a machine, send a test message)
    Action {
        /// The service (see `patronus service list`)
        #[arg(value_parser = slug_parser())]
        slug: String,
        /// The button (see `patronus service info SERVICE`)
        name: String,
        /// What the button needs, as KEY=VALUE (for example id=1)
        #[arg(value_name = "KEY=VALUE")]
        values: Vec<String>,
    },
    /// Show the alerts of intrusion detection, newest first (the alert list of the page)
    #[command(name = "ids-alerts")]
    IdsAlerts {
        /// Only the last so long: 30m, 24h or 7d
        #[arg(long, value_name = "SPAN", conflicts_with = "from")]
        window: Option<String>,
        /// Only from this time (a date and time such as 2027-01-05T08:00, or RFC 3339)
        #[arg(long)]
        from: Option<String>,
        /// Only until this time
        #[arg(long)]
        to: Option<String>,
        /// Only alerts from this address or network
        #[arg(long)]
        src: Option<String>,
        /// Only alerts to this address or network
        #[arg(long)]
        dst: Option<String>,
        /// Only this rule number
        #[arg(long)]
        sid: Option<i64>,
        /// Only alerts whose rule name or category holds this text
        #[arg(long)]
        q: Option<String>,
        /// Only traffic that was allowed or blocked
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(["allowed", "blocked"]))]
        action: Option<String>,
        /// How many to show (1 to 1000)
        #[arg(long, default_value_t = 100)]
        limit: i64,
        /// Skip this many
        #[arg(long, default_value_t = 0)]
        offset: i64,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Write the file a VPN user loads into the OpenVPN app (it holds the user's private key)
    #[command(name = "openvpn-export")]
    OpenvpnExport {
        /// The user's name (see `patronus service show openvpn`)
        name: String,
        /// File to write, made readable by its owner only
        #[arg(long, value_name = "FILE")]
        file: std::path::PathBuf,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Service { action } => commands::service::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("service", crate::help::NET, "Set up IGMP, NAT64, UPnP, syslog and similar services", "patronus service list\npatronus service show igmp"),
    crate::help::H("service list", "", "List the services and whether each is on", "patronus service list -o json"),
    crate::help::H("service info", "", "Say what a service does and what it takes", "patronus service info nat64"),
    crate::help::H("service show", "", "Show the settings and rows of a service", "patronus service show syslog -o json"),
    crate::help::H("service status", "", "Show whether a service is on and what it reports", "patronus service status upnp"),
    crate::help::H("service on", "", "Switch a service on", "patronus service on igmp"),
    crate::help::H("service off", "", "Switch a service off", "patronus service off igmp"),
    crate::help::H("service set", "", "Change the settings of a service", "patronus service set netflow collector=10.0.0.9 port=2055 version=9"),
    crate::help::H("service add", "", "Add a row to a table of a service", "patronus service add syslog targets host=10.0.0.9 port=514"),
    crate::help::H("service change", "", "Change a row of a table of a service", "patronus service change syslog targets 1 enabled=no"),
    crate::help::H("service remove", "", "Remove a row from a table of a service", "patronus service remove syslog targets 1"),
    crate::help::H("service ids-alerts", "", "Show the alerts of intrusion detection", "patronus service ids-alerts --window 24h --action blocked"),
    crate::help::H("service openvpn-export", "", "Write the file a VPN user loads into the OpenVPN app", "patronus service openvpn-export alice --file alice.ovpn"),
    crate::help::H("service action", "", "Press a button of a service", "patronus service action wol wake id=1"),
];
