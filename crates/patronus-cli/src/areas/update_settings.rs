// area-order: 70
//! `patronus update-settings`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};

#[derive(Subcommand)]
pub enum Cmd {
    /// The update settings as KEY=VALUE lines, for the small routers' updater script (read only)
    #[command(name = "update-settings", hide = true)]
    UpdateSettings,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::UpdateSettings => commands::update_settings::run(ctx.db).await?,
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("update-settings", crate::help::SERVICES, "Print the update settings as KEY=VALUE lines", "patronus update-settings"),
];
