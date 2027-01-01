// area-order: 264
// area-cfg: any(feature = "web", feature = "web-multicall")
//! `patronus system`: the System page (services, groups and privileges, login servers, stored settings) from a
//! shell (registered by build.rs). The work is `patronus_web`, the code the page's routes call.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum Cmd {
    /// Services, groups, login servers and stored settings of this router (the System page)
    System {
        #[command(subcommand)]
        action: SystemCommands,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum SystemCommands {
    /// The programs Patronus runs (web interface, DNS ...): see and control them
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
    /// Groups: what a web account may see and change, area by area
    Group {
        #[command(subcommand)]
        action: GroupCommands,
    },
    /// Servers that check web logins (RADIUS, LDAP)
    #[command(name = "auth-server")]
    AuthServer {
        #[command(subcommand)]
        action: AuthServerCommands,
    },
    /// Settings kept in the database, with who changed them and a way back
    Setting {
        #[command(subcommand)]
        action: SettingCommands,
    },
}

#[derive(Subcommand)]
pub enum ServiceCommands {
    /// List the services and whether they run
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Start a service
    Start {
        /// Name, as `system service list` shows it
        name: String,
    },
    /// Stop a service
    Stop {
        /// Name, as `system service list` shows it
        name: String,
    },
    /// Stop a service and start it again
    Restart {
        /// Name, as `system service list` shows it
        name: String,
    },
}

#[derive(Subcommand)]
pub enum GroupCommands {
    /// List the groups with their privileges and members
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a group
    Add {
        /// Name of the group
        name: String,
        /// What the group is for
        #[arg(long, default_value = "")]
        description: String,
        /// AREA=read or AREA=write (repeatable); areas: dashboard, firewall, interfaces, routing, vpn,
        /// services, qos, ha, segmentation, system
        #[arg(long, value_name = "AREA=LEVEL")]
        privilege: Vec<String>,
    },
    /// Delete a group (its members lose its privileges)
    Delete {
        /// Number, as `system group list` shows it
        id: i64,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum AuthServerCommands {
    /// List the login servers (secrets are never shown)
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a RADIUS or LDAP server
    Add {
        /// Name of the server
        name: String,
        /// Host name or address
        host: String,
        /// radius or ldap
        #[arg(long, default_value = "radius", value_parser = PossibleValuesParser::new(["radius", "ldap"]))]
        kind: String,
        /// Port (default: 1812 for RADIUS, 389 or 636 for LDAP)
        #[arg(long)]
        port: Option<u16>,
        /// RADIUS: read the shared secret from the first line of this file
        #[arg(long, value_name = "FILE")]
        secret_file: Option<PathBuf>,
        /// Role of an account this server accepts (readonly, operator or admin)
        #[arg(long)]
        default_role: Option<String>,
        /// Seconds to wait for an answer
        #[arg(long)]
        timeout_secs: Option<u32>,
        /// LDAP: where the search starts
        #[arg(long, default_value = "")]
        base_dn: String,
        /// LDAP: the account that searches
        #[arg(long, default_value = "")]
        bind_dn: String,
        /// LDAP: read that account's password from the first line of this file
        #[arg(long, value_name = "FILE")]
        bind_password_file: Option<PathBuf>,
        /// LDAP: how to find the user, with {user} for the name
        #[arg(long)]
        user_filter: Option<String>,
        /// LDAP: none, starttls or ldaps
        #[arg(long)]
        tls: Option<String>,
        /// LDAP: members of this group become operators
        #[arg(long, default_value = "")]
        operator_group: String,
    },
    /// Delete a login server
    Delete {
        /// Number, as `system auth-server list` shows it
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum SettingCommands {
    /// List every stored setting: value, default and last change
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show the changes of one setting, newest first
    History {
        /// Name of the setting, as `system setting list` shows it
        key: String,
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Change a setting
    Set {
        /// Name of the setting
        key: String,
        /// The new value
        value: String,
    },
    /// Put a setting back to what it was before a change
    Revert {
        /// Name of the setting
        key: String,
        /// Number of the change, as `system setting history` shows it
        id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::System { action } => commands::system::run(action, ctx.db.as_deref()).await,
    }
}

pub const HELP: &[crate::help::H] = &[
    crate::help::H("system", crate::help::ROUTER, "Control services, groups, login servers and settings", "patronus system service list"),
    crate::help::H("system service", "", "See and control the programs Patronus runs", "patronus system service list"),
    crate::help::H("system service list", "", "List the services and whether they run", "patronus system service list"),
    crate::help::H("system service start", "", "Start a service", "patronus system service start unbound"),
    crate::help::H("system service stop", "", "Stop a service", "patronus system service stop unbound"),
    crate::help::H("system service restart", "", "Stop a service and start it again", "patronus system service restart patronus-web"),
    crate::help::H("system group", "", "Show and change what web accounts may do", "patronus system group list"),
    crate::help::H("system group list", "", "List the groups with privileges and members", "patronus system group list"),
    crate::help::H("system group add", "", "Add a group with privileges per area", "patronus system group add helpdesk --privilege firewall=read --privilege dashboard=read"),
    crate::help::H("system group delete", "", "Delete a group", "patronus system group delete 2"),
    crate::help::H("system auth-server", "", "Show and change the servers that check logins", "patronus system auth-server list"),
    crate::help::H("system auth-server list", "", "List the login servers", "patronus system auth-server list"),
    crate::help::H("system auth-server add", "", "Add a RADIUS or LDAP login server", "patronus system auth-server add corp radius.example.net --secret-file /root/radius-secret"),
    crate::help::H("system auth-server delete", "", "Delete a login server", "patronus system auth-server delete 1"),
    crate::help::H("system setting", "", "Show and change the stored settings", "patronus system setting list"),
    crate::help::H("system setting list", "", "List every stored setting", "patronus system setting list"),
    crate::help::H("system setting history", "", "Show the changes of one setting", "patronus system setting history ui.default"),
    crate::help::H("system setting set", "", "Change a setting", "patronus system setting set ui.default v2"),
    crate::help::H("system setting revert", "", "Put a setting back to an earlier value", "patronus system setting revert ui.default 3"),
];
