//! `patronus dhcp`: the DHCP server from the command line. The same code path as the web page
//! "DHCP Server" and `/api/dhcp*` (`patronus_network::lan_ops::LanOps`): every change is validated,
//! saved, applied (DHCP, DNS, firewall) and undone when the apply fails. Nothing is re-implemented
//! here: validation, defaults and allowed values live in `patronus_network::dhcp`.

use super::apply::open_store;
use super::netout;
use crate::areas::dhcp::{DhcpCommands, PoolCommands, SettingsCommands, StaticCommands};
use patronus_config::ConfigStore;
use patronus_network::dhcp::{self, DhcpPool, PoolInput, StaticInput};
use patronus_network::lan_ops::LanOps;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

/// The same change step the web uses, as `cli`, with the firewall applier registered like the web does.
fn ops(store: ConfigStore) -> LanOps {
    LanOps::new(Arc::new(store), "cli").with_firewall(Arc::new(patronus_firewall::FirewallApplier))
}

fn mapped(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

/// An error that says what to do when the id is unknown.
fn unknown(e: anyhow::Error, what: &str, list: &str) -> anyhow::Error {
    if e.to_string().contains("not found") {
        anyhow::anyhow!("no {what}; see `patronus dhcp {list}` for the ids")
    } else {
        e
    }
}

fn opt_list<T: ToString>(v: &[T]) -> String {
    if v.is_empty() {
        "-".into()
    } else {
        v.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn dash(s: &Option<String>) -> String {
    s.clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".into())
}

pub async fn run(action: DhcpCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let ops = ops(store);
    let text = match action {
        DhcpCommands::Pool { action } => pool(&ops, action).await,
        DhcpCommands::Static { action } => statics(&ops, action).await,
        DhcpCommands::Settings { action } => settings(&ops, action).await,
        DhcpCommands::Leases { output } => leases(&ops, &output).await,
    }?;
    print!("{text}");
    Ok(())
}

pub(crate) async fn pool(ops: &LanOps, action: PoolCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        PoolCommands::List { output } => {
            let pools = dhcp::list_pools(ops.store()).await.map_err(mapped)?;
            if netout::is_json(&output) {
                return netout::to_text(&serde_json::to_value(&pools)?);
            }
            if pools.is_empty() {
                crate::outln!(out, "no DHCP pools (add one with `patronus dhcp pool add --range-start A --range-end B`)");
            }
            for p in &pools {
                crate::outln!(
                    out,
                    "{:<4} {:<10} {} - {}  lease {}s  gateway {}  dns {}  domain {}  {}{}",
                    p.id,
                    p.interface,
                    p.range_start,
                    p.range_end,
                    p.lease_time,
                    p.gateway
                        .map(|g| g.to_string())
                        .unwrap_or_else(|| "router".into()),
                    if p.dns_servers.is_empty() {
                        "router".into()
                    } else {
                        opt_list(&p.dns_servers)
                    },
                    dash(&p.domain),
                    if p.enabled { "enabled" } else { "disabled" },
                    if p.static_mappings.is_empty() {
                        String::new()
                    } else {
                        format!("  {} static", p.static_mappings.len())
                    },
                );
            }
            Ok(out)
        }
        PoolCommands::Add {
            interface,
            range_start,
            range_end,
            lease_time,
            gateway,
            dns_servers,
            domain,
            ntp_servers,
            description,
            enabled,
        } => {
            let input = PoolInput {
                interface,
                enabled,
                range_start,
                range_end,
                lease_time: Some(lease_time),
                gateway,
                dns_servers,
                domain,
                ntp_servers,
                options: vec![],
                description,
            };
            let want = input.validate().map_err(mapped)?;
            // the same pool again is not an error: say so, change nothing
            let pools = dhcp::list_pools(ops.store()).await.map_err(mapped)?;
            if let Some(have) = pools.iter().find(|p| same_pool(p, &want)) {
                crate::outln!(out,
                    "DHCP pool {} on {} ({} - {}) already exists with these settings; nothing changed",
                    have.id, have.interface, have.range_start, have.range_end
                );
                return Ok(out);
            }
            let id = ops.save_pool(None, input).await?;
            crate::outln!(
                out,
                "DHCP pool {id} added on {}: {} - {}, lease {}s, {}; applied",
                want.interface,
                want.range_start,
                want.range_end,
                want.lease_time,
                if want.enabled { "enabled" } else { "disabled" }
            );
            Ok(out)
        }
        PoolCommands::Delete { id } => {
            let had = dhcp::get_pool(ops.store(), id).await.map_err(mapped)?;
            ops.delete_pool(id)
                .await
                .map_err(|e| unknown(e, &format!("DHCP pool {id}"), "pool list"))?;
            match had {
                Some(p) => crate::outln!(
                    out,
                    "DHCP pool {id} deleted ({} {} - {}{}); applied",
                    p.interface,
                    p.range_start,
                    p.range_end,
                    if p.static_mappings.is_empty() {
                        String::new()
                    } else {
                        format!(", with its {} static mapping(s)", p.static_mappings.len())
                    }
                ),
                None => crate::outln!(out, "DHCP pool {id} deleted; applied"),
            }
            Ok(out)
        }
    }
}

fn same_pool(a: &DhcpPool, b: &DhcpPool) -> bool {
    let mut x = a.clone();
    x.id = b.id;
    x.static_mappings = vec![];
    x == *b
}

pub(crate) async fn statics(ops: &LanOps, action: StaticCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        StaticCommands::List { pool, output } => {
            let pools = dhcp::list_pools(ops.store()).await.map_err(mapped)?;
            if let Some(id) = pool {
                if !pools.iter().any(|p| p.id == id) {
                    anyhow::bail!("no DHCP pool {id}; see `patronus dhcp pool list` for the ids");
                }
            }
            let maps: Vec<_> = pools
                .into_iter()
                .filter(|p| pool.is_none_or(|id| p.id == id))
                .flat_map(|p| p.static_mappings)
                .collect();
            if netout::is_json(&output) {
                return netout::to_text(&serde_json::to_value(&maps)?);
            }
            if maps.is_empty() {
                crate::outln!(out, "no static mappings (add one with `patronus dhcp static add --pool ID --mac MAC --ip IP`)");
            }
            for m in &maps {
                crate::outln!(
                    out,
                    "{:<4} pool {:<3} {}  {:<15} {:<16} lease {}{}{}",
                    m.id,
                    m.pool_id,
                    m.mac,
                    m.ip,
                    dash(&m.hostname),
                    match m.lease_time {
                        None => "pool's".to_string(),
                        Some(0) => "infinite".to_string(),
                        Some(t) => format!("{t}s"),
                    },
                    if m.dns_record { "  DNS record" } else { "" },
                    m.description
                        .as_deref()
                        .map(|d| format!("  {d}"))
                        .unwrap_or_default(),
                );
            }
            Ok(out)
        }
        StaticCommands::Add {
            pool,
            mac,
            ip,
            hostname,
            lease_time,
            dns_record,
            description,
        } => {
            let input = StaticInput {
                mac,
                ip,
                hostname,
                description,
                lease_time,
                dns_record,
            };
            let p = dhcp::get_pool(ops.store(), pool)
                .await
                .map_err(mapped)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no DHCP pool {pool}; see `patronus dhcp pool list` for the ids"
                    )
                })?;
            let want = input.validate(&p).map_err(mapped)?;
            let pools = dhcp::list_pools(ops.store()).await.map_err(mapped)?;
            if let Some(have) = pools.iter().flat_map(|p| &p.static_mappings).find(|m| {
                m.pool_id == want.pool_id
                    && m.mac == want.mac
                    && m.ip == want.ip
                    && m.hostname == want.hostname
                    && m.lease_time == want.lease_time
                    && m.dns_record == want.dns_record
                    && m.description == want.description
            }) {
                crate::outln!(out,
                    "static mapping {} ({} -> {}) already exists with these settings; nothing changed",
                    have.id, have.mac, have.ip
                );
                return Ok(out);
            }
            let id = ops.add_static(pool, input).await?;
            crate::outln!(
                out,
                "static mapping {id} added to pool {pool}: {} -> {}; applied",
                want.mac,
                want.ip
            );
            Ok(out)
        }
        StaticCommands::Delete { id } => {
            ops.delete_static(id)
                .await
                .map_err(|e| unknown(e, &format!("static mapping {id}"), "static list"))?;
            crate::outln!(out, "static mapping {id} deleted; applied");
            Ok(out)
        }
    }
}

pub(crate) async fn settings(ops: &LanOps, action: SettingsCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        SettingsCommands::Show { output } => {
            let (backend, ra_backend) =
                dhcp::backend_settings(ops.store()).await.map_err(mapped)?;
            if netout::is_json(&output) {
                return netout::to_text(&json!({"backend": backend, "ra_backend": ra_backend}));
            }
            crate::outln!(out, "DHCP daemon: {backend}");
            crate::outln!(out, "RA daemon:   {ra_backend}");
            Ok(out)
        }
        SettingsCommands::Set {
            backend,
            ra_backend,
        } => {
            let (old_b, old_r) = dhcp::backend_settings(ops.store()).await.map_err(mapped)?;
            let same = backend.as_deref().is_none_or(|b| b == old_b)
                && ra_backend.as_deref().is_none_or(|r| r == old_r);
            if same {
                crate::outln!(
                    out,
                    "DHCP daemon is already {old_b}, RA daemon is already {old_r}; nothing changed"
                );
                return Ok(out);
            }
            ops.set_dhcp_backends(backend, ra_backend).await?;
            let (b, r) = dhcp::backend_settings(ops.store()).await.map_err(mapped)?;
            crate::outln!(
                out,
                "DHCP daemon: {old_b} -> {b}; RA daemon: {old_r} -> {r}; applied"
            );
            Ok(out)
        }
    }
}

pub(crate) async fn leases(ops: &LanOps, output: &str) -> anyhow::Result<String> {
    let mut out = String::new();
    let st = ops.status("dhcp").await?;
    let leases = st["leases"].as_array().cloned().unwrap_or_default();
    if netout::is_json(output) {
        return netout::to_text(&Value::Array(leases));
    }
    if leases.is_empty() {
        crate::outln!(out, "no leases");
    }
    for l in &leases {
        let s = |k: &str| l[k].as_str().unwrap_or("").to_string();
        let expires = match l["expires"].as_i64() {
            Some(0) | None => "never".to_string(),
            Some(t) => chrono::DateTime::from_timestamp(t, 0)
                .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| t.to_string()),
        };
        crate::outln!(
            out,
            "{:<39} {:<17} {:<20} {:<16} {:<8} {}",
            s("ip"),
            s("mac"),
            s("hostname"),
            expires,
            s("state"),
            if l["is_static"].as_bool().unwrap_or(false) {
                "static"
            } else {
                "dynamic"
            }
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use patronus_config::{Applier, ApplyReport, Phase};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Counts applies; fails while `fail` is set (a daemon refusing its config).
    #[derive(Default)]
    struct Fake {
        fail: AtomicBool,
        runs: AtomicUsize,
    }
    #[async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "dhcp"
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(patronus_core::Error::Config(
                    "Invalid generated /etc/kea/kea-dhcp4.conf".into(),
                ));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
        async fn status(&self, _s: &ConfigStore) -> patronus_core::Result<Value> {
            Ok(
                json!({"leases": [{"ip": "192.168.1.101", "mac": "aa:bb:cc:dd:ee:01",
                "hostname": "laptop", "expires": 0, "family": "ipv4", "source": "kea",
                "state": "active", "is_static": false}]}),
            )
        }
    }

    async fn setup() -> (LanOps, Arc<Fake>) {
        let store = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        let fake = Arc::new(Fake::default());
        (
            LanOps::with_appliers(store, vec![fake.clone()], "cli"),
            fake,
        )
    }

    fn add(start: &str, end: &str) -> PoolCommands {
        PoolCommands::Add {
            interface: dhcp::DEFAULT_INTERFACE.into(),
            range_start: start.into(),
            range_end: end.into(),
            lease_time: dhcp::DEFAULT_LEASE_TIME,
            gateway: None,
            dns_servers: None,
            domain: None,
            ntp_servers: None,
            description: None,
            enabled: true,
        }
    }

    #[tokio::test]
    async fn pool_add_list_delete_saves_applies_and_says_what_changed() {
        let (ops, fake) = setup().await;
        let out = pool(&ops, add("192.168.1.100", "192.168.1.199"))
            .await
            .unwrap();
        assert!(
            out.contains("DHCP pool 1 added on @lan: 192.168.1.100 - 192.168.1.199"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        assert_eq!(dhcp::list_pools(ops.store()).await.unwrap().len(), 1);
        assert!(!ops.store().list_revisions().await.unwrap().is_empty());
        // the same pool again: said, not repeated, not applied again
        let out = pool(&ops, add("192.168.1.100", "192.168.1.199"))
            .await
            .unwrap();
        assert!(
            out.contains("already exists") && out.contains("nothing changed"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        // json keys are the web API's
        let out = pool(
            &ops,
            PoolCommands::List {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["range_start"], "192.168.1.100");
        assert_eq!(v[0]["lease_time"], dhcp::DEFAULT_LEASE_TIME);
        assert_eq!(v[0]["static_mappings"], json!([]));
        let out = pool(
            &ops,
            PoolCommands::List {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            out.contains("192.168.1.100 - 192.168.1.199") && out.contains("enabled"),
            "{out}"
        );
        let out = pool(&ops, PoolCommands::Delete { id: 1 }).await.unwrap();
        assert!(out.contains("DHCP pool 1 deleted"), "{out}");
        assert!(dhcp::list_pools(ops.store()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn bad_values_and_unknown_ids_fail_with_what_to_do() {
        let (ops, fake) = setup().await;
        let e = pool(&ops, add("192.168.1.200", "192.168.1.100"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("start is after end"), "{e}");
        let e = pool(&ops, add("nope", "192.168.1.100"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("IPv4 address"), "{e}");
        let mut p = add("192.168.1.100", "192.168.1.199");
        if let PoolCommands::Add { lease_time, .. } = &mut p {
            *lease_time = 5;
        }
        let e = pool(&ops, p).await.unwrap_err().to_string();
        assert!(e.contains("lease time"), "{e}");
        assert_eq!(
            fake.runs.load(Ordering::SeqCst),
            0,
            "nothing reaches the daemon"
        );
        let e = pool(&ops, PoolCommands::Delete { id: 42 })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no DHCP pool 42") && e.contains("patronus dhcp pool list"),
            "{e}"
        );
        let e = statics(&ops, StaticCommands::Delete { id: 42 })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no static mapping 42") && e.contains("patronus dhcp static list"),
            "{e}"
        );
        let e = statics(
            &ops,
            StaticCommands::List {
                pool: Some(9),
                output: "text".into(),
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("no DHCP pool 9"), "{e}");
    }

    #[tokio::test]
    async fn a_refused_apply_is_undone() {
        let (ops, fake) = setup().await;
        fake.fail.store(true, Ordering::SeqCst);
        let e = pool(&ops, add("192.168.1.100", "192.168.1.199"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("Invalid generated"), "{e}");
        assert!(
            dhcp::list_pools(ops.store()).await.unwrap().is_empty(),
            "the pool is not kept"
        );
    }

    fn sadd(mac: &str, ip: &str) -> StaticCommands {
        StaticCommands::Add {
            pool: 1,
            mac: mac.into(),
            ip: ip.into(),
            hostname: Some("printer".into()),
            lease_time: None,
            dns_record: true,
            description: None,
        }
    }

    #[tokio::test]
    async fn static_mappings_add_list_delete() {
        let (ops, _fake) = setup().await;
        let e = statics(&ops, sadd("aa:bb:cc:dd:ee:ff", "192.168.1.50"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no DHCP pool 1"), "{e}");
        pool(&ops, add("192.168.1.100", "192.168.1.199"))
            .await
            .unwrap();
        let out = statics(&ops, sadd("AA:BB:CC:DD:EE:FF", "192.168.1.50"))
            .await
            .unwrap();
        assert!(
            out.contains("static mapping 1 added to pool 1: aa:bb:cc:dd:ee:ff -> 192.168.1.50"),
            "{out}"
        );
        let out = statics(&ops, sadd("AA:BB:CC:DD:EE:FF", "192.168.1.50"))
            .await
            .unwrap();
        assert!(out.contains("already exists"), "{out}");
        let e = statics(&ops, sadd("not-a-mac", "192.168.1.51"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("MAC"), "{e}");
        let out = statics(
            &ops,
            StaticCommands::List {
                pool: None,
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["hostname"], "printer");
        assert_eq!(v[0]["dns_record"], true);
        let out = statics(
            &ops,
            StaticCommands::List {
                pool: Some(1),
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            out.contains("192.168.1.50") && out.contains("DNS record"),
            "{out}"
        );
        let out = statics(&ops, StaticCommands::Delete { id: 1 })
            .await
            .unwrap();
        assert!(out.contains("static mapping 1 deleted"), "{out}");
    }

    #[tokio::test]
    async fn settings_show_and_set() {
        let (ops, fake) = setup().await;
        let out = settings(
            &ops,
            SettingsCommands::Show {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v, json!({"backend": "auto", "ra_backend": "auto"}));
        let out = settings(
            &ops,
            SettingsCommands::Set {
                backend: Some("kea".into()),
                ra_backend: None,
            },
        )
        .await
        .unwrap();
        assert!(out.contains("DHCP daemon: auto -> kea"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        let out = settings(
            &ops,
            SettingsCommands::Set {
                backend: Some("kea".into()),
                ra_backend: None,
            },
        )
        .await
        .unwrap();
        assert!(out.contains("nothing changed"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        let e = settings(
            &ops,
            SettingsCommands::Set {
                backend: Some("isc".into()),
                ra_backend: None,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("auto, kea, dnsmasq"),
            "the allowed values are listed: {e}"
        );
    }

    #[tokio::test]
    async fn leases_list_in_text_and_json() {
        let (ops, _fake) = setup().await;
        let out = leases(&ops, "json").await.unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["ip"], "192.168.1.101");
        let out = leases(&ops, "text").await.unwrap();
        assert!(
            out.contains("192.168.1.101") && out.contains("laptop") && out.contains("dynamic"),
            "{out}"
        );
    }
}
