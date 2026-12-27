//! `patronus applyd`: the root apply broker for the unprivileged web UI
//! (protocol and client in `patronus_network::applyd`). Besides serving
//! requests it refreshes dynamic DNS every five minutes and within 15 s of a
//! gateway state change (WAN address changes and failovers happen without
//! any UI action) and runs the gateway monitor, which pings
//! every gateway once a second and moves the default route when a gateway
//! group member goes down or comes back (lane E).

mod transition;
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
    // Recheck live addresses even when notify was lost. Do not restart HA itself.
    let role_registry = registry();
    let role_store = open_store(db.as_deref()).await?;
    let role_socket = socket.clone();
    tokio::spawn(async move {
        use patronus_network::{applyd, ha_standby as standby, lan};
        let mut applied: Option<(bool, transition::Notification)> = None;
        let state = std::path::Path::new(standby::STATE_FILE);
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            match lan::get_setting(&role_store, standby::KEY).await {
                Ok(Some(mode)) if mode.trim() == standby::VRRP => {}
                Err(_) => continue,
                _ => {
                    applied = None;
                    continue;
                }
            }
            let notification = transition::Notification::pin(state);
            let master = standby::owns_vips(&role_store, &lan::LanEnv::system()).await;
            let unchanged = applied
                .as_ref()
                .is_some_and(|(role, previous)| *role == master && previous.current(state, master));
            if unchanged && !master && std::path::Path::new("/etc/patronus/ha-lease-ssh").is_file()
            {
                let synced = tokio::task::spawn_blocking(|| {
                    std::process::Command::new("/usr/bin/patronus-ha-leases")
                        .arg("pull")
                        .status()
                        .is_ok_and(|s| s.success())
                })
                .await
                .unwrap_or(false);
                if !synced {
                    tracing::warn!("HA lease transfer unavailable");
                }
            }
            if unchanged {
                continue;
            }
            applied = None;
            let mut ok = true;
            for name in transition::order(master, standby::HELD) {
                if master && !notification.current(state, true) {
                    ok = false;
                    break;
                }
                if role_registry.by_name(name).is_none() {
                    continue;
                }
                if applyd::request(&role_socket, name).await.is_err() {
                    tracing::warn!("HA transition failed for {name}");
                    ok = false;
                    if master {
                        break;
                    }
                }
            }
            if ok && notification.current(state, master) {
                applied = Some((master, notification));
            }
        }
    });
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
    // NIC offload: a driver reset or link up puts features back; apply the stored wish again (docs/NIC-OFFLOAD.md)
    if reg.by_name("offload").is_some() {
        let store = std::sync::Arc::new(open_store(db.as_deref()).await?);
        patronus_network::offload::spawn(store, 15);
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
