// area-order: 260
// area-cfg: feature = "guest"
//! `patronus guest`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// Guest network: an isolated VLAN/Wi-Fi network for visitors (USE=guest)
    Guest {
        #[command(subcommand)]
        action: GuestCommands,
    },
}

#[derive(Subcommand)]
pub enum GuestCommands {
    /// Every setting (secrets masked) and the vouchers
    Show,
    /// Live state: bridge, DHCP/DNS, firewall table, clients, access, Wi-Fi
    Status,
    /// Change settings, e.g. `patronus guest set vlan_id=40 down_kbit=20000 enabled=true`
    Set {
        /// key=value pairs (see `patronus guest show` for the keys)
        #[arg(required = true)]
        pairs: Vec<String>,
    },
    /// Switch the guest network on
    Enable,
    /// Switch the guest network off (bridge, VLAN, DHCP and firewall table are removed)
    Disable,
    /// Timed access: open for N minutes (the network closes by itself)
    Open {
        /// Minutes until the network closes by itself
        #[arg(default_value_t = 240)]
        minutes: i64,
    },
    /// Timed access: close now
    Close,
    /// Generate a new shared guest Wi-Fi password and print it once
    NewPassword,
    /// Make a voucher (its own Wi-Fi password that expires) and print the password once
    Voucher {
        /// Label of the voucher, for the list
        #[arg(long)]
        name: Option<String>,
        /// valid for this many minutes (0 = never expires)
        #[arg(long, default_value_t = 1440)]
        minutes: i64,
    },
    /// List the vouchers
    Vouchers,
    /// Delete a voucher by id
    VoucherDelete {
        /// Voucher id (see `patronus guest vouchers`)
        id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Guest { action } => {
            commands::guest::run(action, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("guest", crate::help::WIFI, "Run a separate network for visitors", "patronus guest status\npatronus guest voucher --minutes 120"),
    crate::help::H("guest show", "", "Show every setting and the vouchers", "patronus guest show"),
    crate::help::H("guest status", "", "Show the live state: clients, DHCP, firewall, Wi-Fi", "patronus guest status"),
    crate::help::H("guest set", "", "Change guest network settings", "patronus guest set vlan_id=40 enabled=true"),
    crate::help::H("guest enable", "", "Switch the guest network on", "patronus guest enable"),
    crate::help::H("guest disable", "", "Switch the guest network off", "patronus guest disable"),
    crate::help::H("guest open", "", "Open the guest network for some minutes", "patronus guest open 60"),
    crate::help::H("guest close", "", "Close the timed access now", "patronus guest close"),
    crate::help::H("guest new-password", "", "Make a new shared guest Wi-Fi password", "patronus guest new-password"),
    crate::help::H("guest voucher", "", "Make a Wi-Fi password that expires", "patronus guest voucher --name lunch --minutes 120"),
    crate::help::H("guest vouchers", "", "List the vouchers", "patronus guest vouchers"),
    crate::help::H("guest voucher-delete", "", "Delete a voucher", "patronus guest voucher-delete 3"),
];
