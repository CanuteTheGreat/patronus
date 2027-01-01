// area-order: 310
// area-cfg: feature = "ha"
//! `patronus ha`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
#[allow(clippy::enum_variant_names)]
pub enum Cmd {
    /// Two routers as a pair: configuration sync, standby and fail-over
    Ha {
        #[command(subcommand)]
        action: HaCmd,
    },
    /// HA WAN self-fencing controller (USE=ha)
    HaFence {
        #[command(subcommand)]
        action: commands::hafence::HaFenceCommands,
    },
    /// HA v2 WAN gate runtime (USE=ha, off unless ha.v2)
    HaGate {
        /// Options of the service, passed on as they are
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// HA v2 lease sync service (USE=ha, off unless ha.v2)
    HaLink {
        /// Options of the service, passed on as they are
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// HA v2 shared LAN identity pieces (USE=ha, off unless ha.v2)
    HaIdentity {
        #[command(subcommand)]
        action: commands::haidentity::HaIdentityCommands,
    },
    /// HA configuration sync and passive standby, headless (USE=ha)
    #[cfg(all(feature = "ha", feature = "web"))]
    HaSync {
        #[command(subcommand)]
        action: commands::hasync::HaSyncCommands,
    },
}

/// The grouped names: `ha sync`, `ha fence`, `ha gate`, `ha link`, `ha identity`.
#[derive(Subcommand)]
pub enum HaCmd {
    /// Sync the configuration to the peer and keep it as passive standby
    #[cfg(all(feature = "ha", feature = "web"))]
    Sync {
        #[command(subcommand)]
        action: commands::hasync::HaSyncCommands,
    },
    /// The virtual IPs of the pair
    #[cfg(all(feature = "ha", feature = "web"))]
    Vip {
        #[command(subcommand)]
        action: VipCommands,
    },
    /// Hand over to the peer for planned work (the HA page's maintenance switch)
    #[cfg(all(feature = "ha", feature = "web"))]
    Maintenance {
        /// on or off
        state: String,
        /// Hand the WAN over even though the peer is not heard or failed its own WAN (you accept the risk)
        #[arg(long)]
        force: bool,
    },
    /// The self-test of the configuration sync
    #[cfg(all(feature = "ha", feature = "web"))]
    Selftest {
        #[command(subcommand)]
        action: SelftestCommands,
    },
    /// Keep a pair member's WAN quiet while the other one is master
    Fence {
        #[command(subcommand)]
        action: commands::hafence::HaFenceCommands,
    },
    /// Run the WAN gate of a pair (version 2; the init system starts it)
    Gate {
        /// Options of the service, passed on as they are
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the lease sync of a pair (version 2; the init system starts it)
    Link {
        /// Options of the service, passed on as they are
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// The shared LAN identity of a pair (version 2; the init system runs these)
    Identity {
        #[command(subcommand)]
        action: commands::haidentity::HaIdentityCommands,
    },
}

/// `ha vip ...`: the virtual IPs of the HA page.
#[cfg(all(feature = "ha", feature = "web"))]
#[derive(Subcommand)]
pub enum VipCommands {
    /// List the virtual IPs
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(commands::netout::FORMATS))]
        output: String,
    },
    /// Add a virtual IP and apply it
    Add(VipArgs),
    /// Change a virtual IP: only the options you give change
    Edit(VipArgs),
    /// Delete a virtual IP and apply it
    Delete {
        /// Id of the virtual IP (see `patronus ha vip list`)
        id: i64,
    },
}

/// The fields of the virtual IP form.
#[cfg(all(feature = "ha", feature = "web"))]
#[derive(clap::Args)]
pub struct VipArgs {
    /// Id of the virtual IP to change (edit only)
    #[arg(long)]
    pub id: Option<i64>,
    /// Name (add: required)
    #[arg(long)]
    pub name: Option<String>,
    /// Device name or role, for example @lan
    #[arg(long)]
    pub interface: Option<String>,
    /// Address with prefix, for example 192.168.50.254/24
    #[arg(long)]
    pub address: Option<String>,
    /// Virtual router id, 1-255 (default 51)
    #[arg(long)]
    pub vrid: Option<u8>,
    /// carp (failover) or alias (extra address)
    #[arg(long)]
    pub mode: Option<String>,
    /// Free text shown in the list
    #[arg(long)]
    pub description: Option<String>,
    /// Use it (edit: switch it on)
    #[arg(long, conflicts_with = "disabled")]
    pub enabled: bool,
    /// Keep it but do not use it
    #[arg(long)]
    pub disabled: bool,
}

/// `ha selftest ...`
#[cfg(all(feature = "ha", feature = "web"))]
#[derive(Subcommand)]
pub enum SelftestCommands {
    /// Show the last self-test and what this member holds
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(commands::netout::FORMATS))]
        output: String,
    },
    /// Run the self-test now
    Run {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(commands::netout::FORMATS))]
        output: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    #[cfg(all(feature = "ha", feature = "web"))]
    let cmd = match cmd {
        Cmd::Ha { action: HaCmd::Vip { action } } => {
            return commands::opsweb::ha::vip(action, ctx.db.as_deref()).await
        }
        Cmd::Ha { action: HaCmd::Maintenance { state, force } } => {
            return commands::opsweb::ha::maintenance(&state, force, ctx.db.as_deref()).await
        }
        Cmd::Ha { action: HaCmd::Selftest { action } } => {
            return commands::opsweb::ha::selftest(action, ctx.db.as_deref()).await
        }
        other => other,
    };
    let cmd = match cmd {
        Cmd::Ha { action } => match action {
            #[cfg(all(feature = "ha", feature = "web"))]
            HaCmd::Sync { action } => Cmd::HaSync { action },
            #[cfg(all(feature = "ha", feature = "web"))]
            HaCmd::Vip { .. } | HaCmd::Maintenance { .. } | HaCmd::Selftest { .. } => {
                unreachable!("handled above")
            }
            HaCmd::Fence { action } => Cmd::HaFence { action },
            HaCmd::Gate { args } => Cmd::HaGate { args },
            HaCmd::Link { args } => Cmd::HaLink { args },
            HaCmd::Identity { action } => Cmd::HaIdentity { action },
        },
        other => other,
    };
    match cmd {
        Cmd::Ha { .. } => unreachable!("rewritten above"),
        Cmd::HaFence { action } => {
            commands::hafence::run(action)?;
        }
        Cmd::HaGate { args } => {
            commands::haidentity::run_gate(args)?;
        }
        Cmd::HaLink { args } => {
            commands::haidentity::run_link(args)?;
        }
        Cmd::HaIdentity { action } => {
            commands::haidentity::run(action)?;
        }
        #[cfg(all(feature = "ha", feature = "web"))]
        Cmd::HaSync { action } => {
            commands::hasync::run(action, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("ha", crate::help::NET, "Run two routers as a pair", "patronus ha sync status"),
    crate::help::H("ha sync", "", "Sync the configuration to the peer, standby mode", "patronus ha sync status"),
    crate::help::H("ha sync status", "", "Show settings, last push and receive, standby mode", "patronus ha sync status --json"),
    crate::help::H("ha sync accept", "", "Accept configuration pushed by the peer on or off", "patronus ha sync accept on"),
    crate::help::H("ha sync maintenance", "", "Hand over to the peer for planned work", "patronus ha sync maintenance on"),
    crate::help::H("ha sync retire-v1", "", "Retire what the old failover (v1) left on this member", "patronus ha sync retire-v1"),
    crate::help::H("ha sync gate-beat", "", "Show or set the WAN gate beat, 20-100 ms", "patronus ha sync gate-beat 50"),
    crate::help::H("ha sync standby", "", "Set the standby mode: passive, vrrp or off", "patronus ha sync standby passive"),
    crate::help::H("ha sync make-key", "", "Make an API key for the peer (shown once)", "patronus ha sync make-key --name peer"),
    crate::help::H("ha sync peer", "", "Set the peer's address, pin and key", "patronus ha sync peer --url https://192.0.2.2 --pin SHA256"),
    crate::help::H("ha sync push", "", "Push configuration to the peer on or off", "patronus ha sync push on"),
    crate::help::H("ha sync configure", "", "Set interfaces, virtual IPs and HA settings from a file", "patronus ha sync configure --spec ha.json --dry-run"),
    crate::help::H("ha sync push-now", "", "Push the configuration to the peer once now", "patronus ha sync push-now"),
    crate::help::H("ha vip", "", "Show and change the virtual IPs of the pair", "patronus ha vip list"),
    crate::help::H("ha vip list", "", "List the virtual IPs", "patronus ha vip list -o json"),
    crate::help::H("ha vip add", "", "Add a virtual IP", "patronus ha vip add --name gw --interface @lan --address 192.0.2.1/24"),
    crate::help::H("ha vip edit", "", "Change a virtual IP", "patronus ha vip edit --id 1 --vrid 52"),
    crate::help::H("ha vip delete", "", "Delete a virtual IP", "patronus ha vip delete 1"),
    crate::help::H("ha maintenance", "", "Hand over to the peer for planned work", "patronus ha maintenance on\npatronus ha maintenance off"),
    crate::help::H("ha selftest", "", "Show or run the self-test of the configuration sync", "patronus ha selftest show"),
    crate::help::H("ha selftest show", "", "Show the last self-test and what this member holds", "patronus ha selftest show -o json"),
    crate::help::H("ha selftest run", "", "Run the self-test now", "patronus ha selftest run"),
    crate::help::H("ha fence", "", "Keep a member's WAN quiet while the other is master", "patronus ha fence status"),
    crate::help::H("ha fence run", "", "Run the controller (the service does this)", "patronus ha fence run"),
    crate::help::H("ha fence status", "", "Show this member's fence phase", "patronus ha fence status"),
    crate::help::H("ha fence notify-script", "", "Print the keepalived notify script", "patronus ha fence notify-script"),
    crate::help::H("ha fence withdraw-ra", "", "Tell the LAN this member is not a router", "patronus ha fence withdraw-ra --dev eth1"),
    crate::help::H("ha fence wan-quiet", "", "Listen on the WAN; exit 0 when the master is quiet", "patronus ha fence wan-quiet --dev eth0 --mac aa:bb:cc:dd:ee:ff"),
    crate::help::H("ha gate", "", "Run the WAN gate of a pair (the service does this)", "patronus ha gate"),
    crate::help::H("ha link", "", "Run the lease sync of a pair (the service does this)", "patronus ha link"),
    crate::help::H("ha identity", "", "Set up the shared LAN identity (the service does this)", "patronus ha identity calibrate"),
    crate::help::H("ha identity render", "", "Print the keepalived.conf of a member", "patronus ha identity render --base 192.0.2.1 --vrid 51"),
    crate::help::H("ha identity wan-watch", "", "Restart the WAN client until the WAN has an address", "patronus ha identity wan-watch --wan eth0"),
    crate::help::H("ha identity wan-mac", "", "Give the WAN port the MAC address its role needs", "patronus ha identity wan-mac --wan eth0 --shared aa:bb:cc:dd:ee:ff --state master"),
    crate::help::H("ha identity notify-script", "", "Print the notify script of a member", "patronus ha identity notify-script --vrid 51"),
    crate::help::H("ha identity prepare", "", "Set sysctls, the egress filter and the closed guard", "patronus ha identity prepare --base 192.0.2.1 --vrid 51"),
    crate::help::H("ha identity announce", "", "Announce the shared address to the LAN", "patronus ha identity announce eth1 2001:db8::1"),
    crate::help::H("ha identity ra-now", "", "Ask every radvd to advertise now", "patronus ha identity ra-now"),
    crate::help::H("ha identity calibrate", "", "Measure the advert interval this machine needs", "patronus ha identity calibrate --seconds 10"),
    crate::help::H("ha identity run", "", "Prepare, then supervise (the service does this)", "patronus ha identity run"),
    crate::help::H("ha identity supervise", "", "Remove virtual interfaces when keepalived dies", "patronus ha identity supervise --vrid 51 --vrrp-pid 123"),
    crate::help::H("ha-fence", crate::help::OLD, "Old name of `patronus ha fence`", "patronus ha-fence status"),
    crate::help::H("ha-gate", crate::help::OLD, "Old name of `patronus ha gate`", "patronus ha-gate"),
    crate::help::H("ha-link", crate::help::OLD, "Old name of `patronus ha link`", "patronus ha-link"),
    crate::help::H("ha-identity", crate::help::OLD, "Old name of `patronus ha identity`", "patronus ha-identity calibrate"),
    crate::help::H("ha-sync", crate::help::OLD, "Old name of `patronus ha sync`", "patronus ha-sync status"),
];
