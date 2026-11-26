//! `patronus applyd`: the root apply broker for the unprivileged web UI
//! (protocol and client in `patronus_network::applyd`). Besides serving
//! requests it refreshes dynamic DNS every five minutes and within 15 s of a
//! gateway state change (WAN address changes and failovers happen without
//! any UI action) and runs the gateway monitor, which pings
//! every gateway once a second and moves the default route when a gateway
//! group member goes down or comes back (lane E).

use super::apply::{open_store, registry};
use std::path::PathBuf;

pub async fn run(
    db: Option<PathBuf>,
    socket: Option<PathBuf>,
    group: String,
) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let socket = socket.unwrap_or_else(patronus_network::applyd::socket_path);
    let reg = registry();
    if let Some(ddns) = reg.by_name("ddns") {
        let store = open_store(db.as_deref()).await?;
        tokio::spawn(async move {
            // every 5 min, and within 15 s of a gateway changing state: a WAN
            // failover changes the address to publish (or makes it the relay's)
            let mut t = tokio::time::interval(std::time::Duration::from_secs(15));
            let mut last_sig = String::new();
            let mut last_run = std::time::Instant::now() - std::time::Duration::from_secs(3600);
            loop {
                t.tick().await;
                // HA passive standby: nothing is published (the wrapped applier would also do nothing)
                if patronus_network::ha_standby::passive(&store).await {
                    continue;
                }
                let sig = patronus_network::routes::current_status()
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| format!("{k}={:?}", v.state))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                if sig == last_sig && last_run.elapsed() < std::time::Duration::from_secs(300) {
                    continue;
                }
                last_sig = sig;
                last_run = std::time::Instant::now();
                if let Err(e) = ddns.apply(&store).await {
                    tracing::warn!("dynamic DNS refresh: {e}");
                }
            }
        });
    }
    if let Some(routes) = reg.by_name("routes") {
        let store = std::sync::Arc::new(open_store(db.as_deref()).await?);
        patronus_network::routes::Monitor::system(routes).spawn(store);
    }
    // intrusion detection: collect alerts into the history table and run the nightly rule-set update
    #[cfg(feature = "intrusion-detection")]
    {
        let store = std::sync::Arc::new(open_store(db.as_deref()).await?);
        patronus_network::ids::spawn_task(store, false);
    }
    // the LAN's IPv6 prefix follows the uplink that carries the default route (docs/IPV6-FAILOVER.md)
    if let Some(v6) = reg.by_name("v6follow") {
        let store = std::sync::Arc::new(open_store(db.as_deref()).await?);
        patronus_network::v6follow::spawn(v6, store);
    }
    // brute-force protection: follow the SSH logs and the web UI's reports, ban in nft
    #[cfg(feature = "bruteforce")]
    {
        let store = std::sync::Arc::new(open_store(db.as_deref()).await?);
        patronus_firewall::guard::spawn_task(store, false, socket.clone());
    }
    // access point: names of Wi-Fi clients from the DHCP requests crossing the bridge (read only)
    let ap = patronus_network::apwifi::Paths::default();
    if ap.present() {
        let names = std::fs::read_to_string(&ap.env)
            .map(|t| patronus_network::apwifi::view(&patronus_network::apwifi::parse(&t)).names)
            .unwrap_or_default();
        if names != "off" {
            patronus_network::apnames::spawn_snoop("br-lan".into());
        }
    }
    patronus_network::applyd::serve(reg, store, &socket, Some(&group))
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}
