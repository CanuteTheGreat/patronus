//! `patronus tunnel`: removed, see `removed.rs`.

use crate::areas::tunnel::TunnelCommands;
use std::path::PathBuf;

pub async fn handle_tunnel_command(
    _action: TunnelCommands,
    _config_path: PathBuf,
) -> anyhow::Result<()> {
    super::removed::removed(
        "tunnel",
        "WireGuard tunnels and peers are on the web page (VPN > WireGuard); `patronus config export` and `patronus config import` move them between routers.",
    )
}
