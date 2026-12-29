// area-order: 360
//! `patronus captive-portal`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{captiveportal};

#[derive(Subcommand)]
pub enum Cmd {
    /// Guest WiFi captive portal
    CaptivePortal {
        #[command(subcommand)]
        action: CaptivePortalCommands,
    },
}

#[derive(Subcommand)]
pub enum CaptivePortalCommands {
    /// Start the captive portal HTTP server
    Serve {
        /// Bind address for the portal HTTP server
        #[arg(short, long)]
        addr: Option<String>,

        /// Network interface to intercept guest traffic on
        #[arg(short, long)]
        interface: Option<String>,
    },
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::CaptivePortal { action } => match action {
            CaptivePortalCommands::Serve { addr, interface } => {
                captiveportal::handle_captiveportal_command(addr, interface).await?;
            }
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("captive-portal", crate::help::WIFI, "Run the sign-in page for guest Wi-Fi", "patronus captive-portal serve --addr 0.0.0.0:8081"),
    crate::help::H("captive-portal serve", "", "Start the sign-in page server", "patronus captive-portal serve --interface br-guest"),
];
