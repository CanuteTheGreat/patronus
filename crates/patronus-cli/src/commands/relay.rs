//! `patronus relay`: inbound access through a relay (docs/INBOUND-RELAY.md).
//! `show` prints the settings, `set` changes them (validated, a config
//! revision is kept), `host-config` prints the relay host's `wg-quick`
//! configuration, `status` shows the tunnel and what dynamic DNS publishes.

use super::apply::open_store;
use patronus_network::relay;
use std::path::PathBuf;

pub async fn show(db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let s = relay::load(&store).await?;
    println!("{}", serde_json::to_string_pretty(&s)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn set(
    db: Option<PathBuf>,
    interface: Option<String>,
    public_address: Option<String>,
    mode: Option<String>,
    forwards: Option<String>,
    host_wan_interface: Option<String>,
    host_tunnel_interface: Option<String>,
) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let mut s = relay::load(&store).await?;
    if let Some(v) = interface {
        s.interface = v;
    }
    if let Some(v) = public_address {
        s.public_address = v;
    }
    if let Some(v) = mode {
        s.mode = v;
    }
    if let Some(v) = forwards {
        s.forwards = v;
    }
    if let Some(v) = host_wan_interface {
        s.host_wan_interface = v;
    }
    if let Some(v) = host_tunnel_interface {
        s.host_tunnel_interface = v;
    }
    s.validated().map_err(|e| anyhow::anyhow!("{e}"))?;
    store.snapshot("cli", "before relay settings").await?;
    let v = relay::save(&store, &s).await?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

#[cfg(feature = "vpn-wireguard")]
pub async fn host_config(db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let s = relay::load(&store).await?.validated()?;
    let t = relay::tunnel_info(&store, &s).await?;
    print!("{}", relay::render_host_config(&s, &t)?);
    Ok(())
}

#[cfg(not(feature = "vpn-wireguard"))]
pub async fn host_config(_db: Option<PathBuf>) -> anyhow::Result<()> {
    anyhow::bail!("this build has no WireGuard support (USE=wireguard)")
}

pub async fn status(db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let v = relay::status(&store).await?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}
