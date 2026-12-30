//! Automatic firewall rules for high availability (lane G, `ha_vips` +
//! the `ha.*` keys of `lan_settings`), rendered after the user's rules:
//!
//! - input: VRRP (IP protocol 112, IPv4 multicast 224.0.0.18 or unicast
//!   from the peer, and IPv6) on the interfaces that carry a virtual IP;
//! - input: connection-state sync (conntrackd, UDP 3780) from the sync
//!   peer on the sync interface only.

use crate::nftables::TABLE;
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use sqlx::Row;
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const SYNC_PORT: u16 = 3780;
/// `ha_link::PORT` (lease sync, TCP) and the gate's message port (UDP): kept as numbers here, the firewall crate does not depend on the network crate
pub const LINK_PORT: u16 = 7003;
pub const GATE_PORT: u16 = 7001;

async fn setting(store: &ConfigStore, key: &str) -> Result<Option<String>> {
    let row = sqlx::query("SELECT value FROM lan_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("read HA settings: {e}")))?;
    Ok(row
        .map(|r| r.get::<String, _>(0))
        .filter(|v| !v.trim().is_empty()))
}

async fn devices(store: &ConfigStore, spec: &str) -> Vec<String> {
    match spec.strip_prefix('@') {
        Some(role) => store.interfaces_with_role(role).await.unwrap_or_default(),
        None => vec![spec.to_string()],
    }
}

fn safe_dev(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 15
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// `add rule ...` lines for the input chain.
pub async fn ha_rules(store: &ConfigStore) -> Result<Vec<String>> {
    let mut out = Vec::new();
    // Pairing precedes HA. The one-use listener binds only this local
    // address, and closes before any credentials are exchanged.
    if let Some(invitation) = setting(store, "ha.pair.invite").await? {
        let fields: Vec<_> = invitation.split_whitespace().collect();
        if let [dev, local, peer] = fields.as_slice() {
            if let (Ok(local), Ok(peer)) = (
                local.parse::<std::net::Ipv4Addr>(),
                peer.parse::<std::net::Ipv4Addr>(),
            ) {
                if safe_dev(dev) && local.is_private() && peer.is_private() && local != peer {
                    out.push(format!(
                        "add rule {TABLE} input iifname \"{dev}\" ip saddr {peer} ip daddr {local} tcp dport 7004 accept comment \"HA pairing\""
                    ));
                }
            }
        }
    }
    if !setting(store, "ha.enabled")
        .await?
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
    {
        return Ok(out);
    }
    let vips = sqlx::query("SELECT interface FROM ha_vips WHERE enabled = 1 AND mode = 'carp'")
        .fetch_all(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("read ha_vips: {e}")))?;
    let mut devs = BTreeSet::new();
    for r in vips {
        devs.extend(devices(store, &r.get::<String, _>(0)).await);
    }
    if devs.is_empty() {
        return Ok(out);
    }
    for d in devs.iter().filter(|d| safe_dev(d)) {
        out.push(format!(
            "add rule {TABLE} input iifname \"{d}\" meta l4proto 112 accept comment \"HA VRRP\""
        ));
    }
    // the members' own channels on the sync link, from the peer only: lease sync (TCP 7003, `ha_link`) and the gate's
    // beacon/message channel (UDP 7001). Opened by itself as soon as a pair has a sync link.
    if let (Some(spec), Some(peer)) = (
        setting(store, "ha.sync_interface").await?,
        setting(store, "ha.sync_peer").await?,
    ) {
        if let Ok(IpAddr::V4(p)) = peer.trim().parse::<IpAddr>() {
            for d in devices(store, &spec).await.iter().filter(|d| safe_dev(d)) {
                out.push(format!(
                    "add rule {TABLE} input iifname \"{d}\" ip saddr {p} tcp dport {LINK_PORT} accept comment \"HA lease sync\""
                ));
                out.push(format!(
                    "add rule {TABLE} input iifname \"{d}\" ip saddr {p} udp dport {GATE_PORT} accept comment \"HA gate\""
                ));
            }
        }
    }
    let sync = setting(store, "ha.sync")
        .await?
        .is_some_and(|v| v.trim() == "1");
    if let (true, Some(spec), Some(peer)) = (
        sync,
        setting(store, "ha.sync_interface").await?,
        setting(store, "ha.sync_peer").await?,
    ) {
        if let Ok(IpAddr::V4(p)) = peer.trim().parse::<IpAddr>() {
            for d in devices(store, &spec).await.iter().filter(|d| safe_dev(d)) {
                out.push(format!(
                    "add rule {TABLE} input iifname \"{d}\" ip saddr {p} udp dport {SYNC_PORT} accept comment \"HA state sync\""
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn put(s: &ConfigStore, k: &str, v: &str) {
        sqlx::query("INSERT INTO lan_settings (key, value, updated_at) VALUES (?, ?, 0)")
            .bind(k)
            .bind(v)
            .execute(s.pool().unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn invite_is_only_for_the_direct_peer_before_ha_is_enabled() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        put(&s, "ha.pair.invite", "eth2 10.0.0.2 10.0.0.1").await;
        let rules = ha_rules(&s).await.unwrap();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].contains(
            r#"iifname "eth2" ip saddr 10.0.0.1 ip daddr 10.0.0.2 tcp dport 7004 accept"#
        ));
        sqlx::query(
            "UPDATE lan_settings SET value='bad; 10.0.0.2 10.0.0.1' WHERE key='ha.pair.invite'",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        assert!(ha_rules(&s).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn vrrp_and_sync_are_opened_only_where_they_are_needed() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        assert!(ha_rules(&s).await.unwrap().is_empty(), "HA off: nothing");
        sqlx::query("INSERT INTO ha_vips (name, interface, address, updated_at) VALUES ('gw','@lan','192.168.50.254/24',0)")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        assert!(ha_rules(&s).await.unwrap().is_empty(), "no switch: nothing");
        put(&s, "ha.enabled", "1").await;
        let r = ha_rules(&s).await.unwrap();
        assert_eq!(r.len(), 1, "{r:?}");
        assert!(
            r[0].contains("iifname \"eth1\" meta l4proto 112 accept"),
            "{r:?}"
        );
        put(&s, "ha.sync", "1").await;
        put(&s, "ha.sync_interface", "eth2").await;
        put(&s, "ha.sync_peer", "10.9.9.2").await;
        let r = ha_rules(&s).await.unwrap();
        assert!(
            r.iter()
                .any(|l| l.contains("iifname \"eth2\" ip saddr 10.9.9.2 udp dport 3780 accept")),
            "{r:?}"
        );
        for want in [
            "iifname \"eth2\" ip saddr 10.9.9.2 tcp dport 7003 accept",
            "iifname \"eth2\" ip saddr 10.9.9.2 udp dport 7001 accept",
        ] {
            assert!(r.iter().any(|l| l.contains(want)), "{want}: {r:?}");
        }
        // nothing is opened to anyone else or on another device
        assert!(r
            .iter()
            .all(|l| !l.contains("dport 7003") || l.contains("ip saddr 10.9.9.2")));
        // a hostile device name never reaches nft
        sqlx::query(
            "UPDATE lan_settings SET value='eth2\" accept #' WHERE key='ha.sync_interface'",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        assert!(!ha_rules(&s)
            .await
            .unwrap()
            .iter()
            .any(|l| l.contains("accept #")));
    }
}
