// area-order: 340
//! `patronus web`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{web};

#[derive(Subcommand)]
pub enum Cmd {
    /// Run the web management interface in the foreground, on plain HTTP
    /// (no HTTPS, no redirect), until stopped. This is not what the
    /// patronus-web service runs: that is /usr/bin/patronus-web, on HTTPS 443
    /// and HTTP 80 (redirect) unless `patronus web-settings` says otherwise.
    Web {
        /// Address and port to serve plain HTTP on
        #[arg(short, long, default_value = patronus_config::webui::FOREGROUND_ADDR)]
        addr: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Web { addr } => {
            web::handle_web_command(addr, ctx.config, ctx.db).await?;
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("web", crate::help::SERVICES, "Run the web UI in the foreground on plain HTTP", "patronus web --addr 127.0.0.1:8080"),
];
