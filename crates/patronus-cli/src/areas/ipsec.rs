// area-order: 152
// area-cfg: all(feature = "vpn-ipsec", any(feature = "web", feature = "web-multicall"))
//! `patronus ipsec`: IPsec tunnels between sites and IKEv2 remote access for phones and laptops (the VPN
//! page) from a shell (registered by build.rs). The work is `patronus_web`, the code the page's routes call.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum Cmd {
    /// IPsec: tunnels to other sites and remote access for phones and laptops
    Ipsec {
        #[command(subcommand)]
        action: IpsecCommands,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum IpsecCommands {
    /// IPsec tunnels to other sites: list, add, change, delete
    Connection {
        #[command(subcommand)]
        action: ConnectionCommands,
    },
    /// Remote access (IKEv2) for phones and laptops: profiles, users, setup files
    Roadwarrior {
        #[command(subcommand)]
        action: RoadwarriorCommands,
    },
}

#[derive(clap::Args)]
pub struct ConnectionFields {
    /// Address of the other site
    #[arg(long)]
    pub remote: Option<String>,
    /// Address of this router for the tunnel (default: chosen by the system)
    #[arg(long)]
    pub local: Option<String>,
    /// How this router names itself to the other site
    #[arg(long)]
    pub local_id: Option<String>,
    /// How the other site names itself
    #[arg(long)]
    pub remote_id: Option<String>,
    /// Read the shared key from the first line of this file (new tunnel without one: a key is made and shown once)
    #[arg(long, value_name = "FILE")]
    pub psk_file: Option<PathBuf>,
    /// Networks on this side, comma separated
    #[arg(long)]
    pub local_ts: Option<String>,
    /// Networks on the other side, comma separated
    #[arg(long)]
    pub remote_ts: Option<String>,
    /// Encryption for the key exchange (default: strong suites)
    #[arg(long)]
    pub ike: Option<String>,
    /// Encryption for the traffic (default: strong suites)
    #[arg(long)]
    pub esp: Option<String>,
    /// start, trap or none
    #[arg(long)]
    pub start_action: Option<String>,
    /// Seconds between liveness checks
    #[arg(long)]
    pub dpd_delay: Option<u32>,
    /// What the tunnel is for
    #[arg(long)]
    pub description: Option<String>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum ConnectionCommands {
    /// List the IPsec tunnels
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add an IPsec tunnel to another site
    Add {
        /// Name of the tunnel
        name: String,
        #[command(flatten)]
        fields: ConnectionFields,
        /// Add it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Change an IPsec tunnel (only what you give)
    Edit {
        /// Name or number, as `ipsec connection list` shows it
        tunnel: String,
        /// New name
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        fields: ConnectionFields,
        /// Switch it on
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Switch it off
        #[arg(long)]
        disable: bool,
    },
    /// Delete an IPsec tunnel
    Delete {
        /// Name or number, as `ipsec connection list` shows it
        tunnel: String,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum RoadwarriorCommands {
    /// List the profiles with their users
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show the certificate authority of remote access (PEM)
    Ca {
        /// Write it to this file instead of the screen
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Write the setup file of a user for a phone or laptop
    Export {
        /// Number of the user, as `ipsec roadwarrior list` shows it
        user: i64,
        /// mobileconfig (iPhone, Mac), sswan (Android), ps1 (Windows) or p12 (certificate)
        #[arg(value_parser = PossibleValuesParser::new(["mobileconfig", "sswan", "ps1", "p12"]))]
        format: String,
        /// Where to write it (default: the file's own name in this folder)
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Certificate profiles: read the password of the bundle (8+ characters) from this file
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Remote access profiles
    Profile {
        #[command(subcommand)]
        action: ProfileCommands,
    },
    /// Remote access users
    User {
        #[command(subcommand)]
        action: UserCommands,
    },
}

#[derive(clap::Args)]
pub struct ProfileFields {
    /// eap (user and password) or cert (a certificate each)
    #[arg(long)]
    pub auth: Option<String>,
    /// Address or name the clients connect to
    #[arg(long)]
    pub server_id: Option<String>,
    /// Address of this router on the listening side
    #[arg(long)]
    pub local_address: Option<String>,
    /// Addresses handed to clients, e.g. 10.20.0.0/24
    #[arg(long)]
    pub pool: Option<String>,
    /// DNS servers handed to clients, comma separated
    #[arg(long)]
    pub dns: Option<String>,
    /// Networks clients may reach, comma separated
    #[arg(long)]
    pub local_ts: Option<String>,
    /// Encryption for the key exchange
    #[arg(long)]
    pub ike: Option<String>,
    /// Encryption for the traffic
    #[arg(long)]
    pub esp: Option<String>,
    /// What the profile is for
    #[arg(long)]
    pub description: Option<String>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum ProfileCommands {
    /// Add a remote access profile (the authority and server certificate are made)
    Add {
        /// Name of the profile
        name: String,
        #[command(flatten)]
        fields: ProfileFields,
        /// Add it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a profile with its users
    Delete {
        /// Number, as `ipsec roadwarrior list` shows it
        id: i64,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
pub enum UserCommands {
    /// Add a user to a profile (a password is made and shown once, or a certificate issued)
    Add {
        /// Number of the profile, as `ipsec roadwarrior list` shows it
        profile: i64,
        /// Name of the user
        username: String,
        /// Read the password from the first line of this file
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        /// What the user is for
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a user
    Delete {
        /// Number of the user, as `ipsec roadwarrior list` shows it
        id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Ipsec { action } => commands::ipsec::run(action, ctx.db.as_deref()).await,
    }
}

pub const HELP: &[crate::help::H] = &[
    crate::help::H("ipsec", crate::help::VPN, "Set up IPsec tunnels and remote access", "patronus ipsec connection list"),
    crate::help::H("ipsec connection", "", "List, add, change and delete IPsec tunnels", "patronus ipsec connection list"),
    crate::help::H("ipsec connection list", "", "List the IPsec tunnels", "patronus ipsec connection list"),
    crate::help::H("ipsec connection add", "", "Add an IPsec tunnel to another site", "patronus ipsec connection add branch --remote 203.0.113.9 --local-ts 192.168.1.0/24 --remote-ts 10.5.0.0/16"),
    crate::help::H("ipsec connection edit", "", "Change an IPsec tunnel", "patronus ipsec connection edit branch --remote 203.0.113.10\npatronus ipsec connection edit branch --disable"),
    crate::help::H("ipsec connection delete", "", "Delete an IPsec tunnel", "patronus ipsec connection delete branch"),
    crate::help::H("ipsec roadwarrior", "", "Remote access for phones and laptops", "patronus ipsec roadwarrior list"),
    crate::help::H("ipsec roadwarrior list", "", "List the profiles with their users", "patronus ipsec roadwarrior list"),
    crate::help::H("ipsec roadwarrior ca", "", "Show the certificate authority of remote access", "patronus ipsec roadwarrior ca --out ipsec-ca.pem"),
    crate::help::H("ipsec roadwarrior export", "", "Write the setup file of a user", "patronus ipsec roadwarrior export 1 mobileconfig --out alice.mobileconfig"),
    crate::help::H("ipsec roadwarrior profile", "", "Add and delete remote access profiles", "patronus ipsec roadwarrior profile add staff --server-id vpn.example.net --pool 10.20.0.0/24"),
    crate::help::H("ipsec roadwarrior profile add", "", "Add a remote access profile", "patronus ipsec roadwarrior profile add staff --server-id vpn.example.net --pool 10.20.0.0/24"),
    crate::help::H("ipsec roadwarrior profile delete", "", "Delete a profile with its users", "patronus ipsec roadwarrior profile delete 1"),
    crate::help::H("ipsec roadwarrior user", "", "Add and delete remote access users", "patronus ipsec roadwarrior user add 1 alice"),
    crate::help::H("ipsec roadwarrior user add", "", "Add a user to a profile", "patronus ipsec roadwarrior user add 1 alice"),
    crate::help::H("ipsec roadwarrior user delete", "", "Delete a remote access user", "patronus ipsec roadwarrior user delete 1"),
];
