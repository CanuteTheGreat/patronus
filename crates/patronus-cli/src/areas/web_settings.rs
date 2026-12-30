// area-order: 345
//! `patronus web-settings`: command definitions and dispatch (registered by build.rs).

use crate::commands::{self, output::Output};
use crate::Ctx;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// Where the web UI answers: addresses, ports and certificate (System page, "Web UI addresses
    /// and ports"). Not `patronus web`, which runs a plain-HTTP server in the foreground.
    #[command(name = "web-settings")]
    WebSettings {
        #[command(subcommand)]
        action: WebSettingsCommands,
    },
}

#[derive(Subcommand)]
pub enum WebSettingsCommands {
    /// Show the addresses, ports and certificate the web UI uses
    Show {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = Output::Text)]
        output: Output,
    },
    /// Save new web UI addresses, ports or certificate (only the given ones) and open the firewall
    /// for them; the web UI moves when it is restarted
    Set {
        /// HTTPS port [default: 443]
        #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
        https_port: Option<u16>,
        /// HTTP redirect port: plain HTTP that only sends the browser to HTTPS (0 = off)
        /// [default: 80]
        #[arg(long, value_name = "PORT")]
        http_redirect_port: Option<u16>,
        /// Extra HTTPS ports, comma separated ("none" = no extra port; empty = back to the default)
        #[arg(long, value_name = "PORTS")]
        extra_https_ports: Option<String>,
        /// Listen addresses (IP addresses, comma separated) [default: 0.0.0.0]
        #[arg(long, value_name = "ADDRESSES")]
        listen: Option<String>,
        /// TLS certificate file, an absolute path (empty = the generated self-signed one)
        #[arg(long, value_name = "FILE")]
        tls_cert: Option<String>,
        /// TLS key file, an absolute path (empty = the generated self-signed one)
        #[arg(long, value_name = "FILE")]
        tls_key: Option<String>,
    },
    /// Forget the saved web UI settings and go back to the defaults (HTTPS 443, HTTP 80 redirect)
    Reset,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::WebSettings { action } => match action {
            WebSettingsCommands::Show { output } => {
                commands::web_settings::show(ctx.db.as_deref(), output).await?
            }
            WebSettingsCommands::Set {
                https_port,
                http_redirect_port,
                extra_https_ports,
                listen,
                tls_cert,
                tls_key,
            } => {
                commands::web_settings::set(
                    ctx.db.as_deref(),
                    patronus_config::webui::WebInput {
                        listen,
                        https_port,
                        http_redirect_port,
                        extra_https_ports,
                        tls_cert,
                        tls_key,
                        reset: false,
                    },
                )
                .await?
            }
            WebSettingsCommands::Reset => commands::web_settings::reset(ctx.db.as_deref()).await?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("web-settings", crate::help::ROUTER, "Show or set the web UI ports and certificate", "patronus web-settings show"),
    crate::help::H("web-settings show", "", "Show the web UI addresses, ports and certificate", "patronus web-settings show -o json"),
    crate::help::H("web-settings set", "", "Save new web UI addresses, ports or certificate", "patronus web-settings set --https-port 8443 --http-redirect-port 0"),
    crate::help::H("web-settings reset", "", "Go back to the default web UI ports", "patronus web-settings reset"),
];
