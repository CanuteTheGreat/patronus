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

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    let cmd = match cmd {
        Cmd::Ha { action } => match action {
            #[cfg(all(feature = "ha", feature = "web"))]
            HaCmd::Sync { action } => Cmd::HaSync { action },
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
    crate::help::H("ha sync migrate-v2", "", "Move this member from the v1 fence controller to HA v2", "patronus ha sync migrate-v2 --dry-run"),
    crate::help::H("ha sync gate-beat", "", "Show or set the WAN gate beat, 20-100 ms", "patronus ha sync gate-beat 50"),
    crate::help::H("ha sync standby", "", "Set the standby mode: passive, vrrp or off", "patronus ha sync standby passive"),
    crate::help::H("ha sync make-key", "", "Make an API key for the peer (shown once)", "patronus ha sync make-key --name peer"),
    crate::help::H("ha sync peer", "", "Set the peer's address, pin and key", "patronus ha sync peer --url https://192.0.2.2 --pin SHA256"),
    crate::help::H("ha sync push", "", "Push configuration to the peer on or off", "patronus ha sync push on"),
    crate::help::H("ha sync configure", "", "Set interfaces, virtual IPs and HA settings from a file", "patronus ha sync configure --spec ha.json --dry-run"),
    crate::help::H("ha sync push-now", "", "Push the configuration to the peer once now", "patronus ha sync push-now"),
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
