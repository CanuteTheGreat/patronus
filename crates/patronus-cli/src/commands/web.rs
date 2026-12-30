//! `patronus web`: the web UI in the foreground.
//!
//! Builds the same store-backed `AppState` startup as `patronus-web`'s own `main.rs` and serves
//! plain HTTP on `--addr` (default [`patronus_config::webui::FOREGROUND_ADDR`]). It is for trying
//! the UI by hand. The `patronus-web` service (unit `ExecStart=/usr/bin/patronus-web`) is a
//! different way to run the same router: HTTPS on 443 and HTTP on 80 that redirects to HTTPS,
//! or the ports stored with `patronus web-settings`.

#[cfg(feature = "web")]
use colored::Colorize;
#[cfg(feature = "web")]
use std::net::SocketAddr;
use std::path::PathBuf;

pub async fn handle_web_command(
    addr: String,
    _config_path: PathBuf,
    db: Option<PathBuf>,
) -> anyhow::Result<()> {
    #[cfg(feature = "web")]
    {
        let socket_addr: SocketAddr = addr
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid --addr '{addr}': {e}"))?;

        println!(
            "{}",
            "Starting Patronus Web Interface...".bright_blue().bold()
        );
        println!("  Listening on http://{}", socket_addr);

        // Same startup as the patronus-web binary: open the config store
        // (--db / $PATRONUS_DB / /var/lib/patronus/config.db), seed
        // first-boot defaults, load the stored firewall into nftables.
        let mut state = patronus_web::state::startup(db).await?;
        state.auth.syslogin.seed_from_env()?;
        // No built-in account: system users sign in by group (PAM / shadow).
        println!(
            "  Web login: system users in {:?} (admin)",
            state.auth.syslogin.cfg.admin_groups
        );

        patronus_web::serve(socket_addr, state).await?;
        Ok(())
    }

    #[cfg(not(feature = "web"))]
    {
        let _ = (addr, _config_path, db);
        anyhow::bail!(
            "this patronus-cli binary was built without the \"web\" feature; rebuild with \
             --features web"
        )
    }
}
