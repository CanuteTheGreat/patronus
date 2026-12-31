//! `patronus dhcp`: the DHCP server from the command line. The same code path as the web page
//! "DHCP Server" and `/api/dhcp*` (`patronus_network::lan_ops::LanOps`): every change is validated,
//! saved, applied (DHCP, DNS, firewall) and undone when the apply fails. Nothing is re-implemented
//! here: validation, defaults and allowed values live in `patronus_network::dhcp`.

use super::apply::open_store;
use super::netout;
use crate::areas::dhcp::{
    DhcpCommands, PoolCommands, RaCommands, RelayCommands, SettingsCommands, StaticCommands,
    V6Commands,
};
use patronus_config::ConfigStore;
use patronus_network::dhcp::{self, DhcpPool, PoolInput, StaticInput};
use patronus_network::lan_ops::LanOps;
use patronus_network::{dhcp6, ra};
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

/// What an edit changed: `lease time 3600 -> 7200, gateway router -> 192.168.1.2` (nothing = no change).
fn changed(rows: Vec<(&str, String, String)>) -> String {
    rows.into_iter()
        .filter(|(_, a, b)| a != b)
        .map(|(what, a, b)| format!("{what} {a} -> {b}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A text option: `""` clears it, no option keeps it.
fn pick(new: Option<String>, old: Option<String>) -> Option<String> {
    new.or(old)
}

/// The store refuses a second entry for a network: say what to do instead.
fn exists_hint(e: anyhow::Error, edit: &str) -> anyhow::Error {
    if e.to_string().contains("already configured") {
        anyhow::anyhow!("{e}; change it with `patronus dhcp {edit}` or delete it first")
    } else {
        e
    }
}

fn shown<T: ToString>(o: &Option<T>, none: &str) -> String {
    o.as_ref()
        .map(|v| v.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| none.into())
}

fn list_or_router<T: ToString>(v: &[T]) -> String {
    if v.is_empty() {
        "router".into()
    } else {
        opt_list(v)
    }
}

pub async fn run(action: DhcpCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let ops = ops(store);
    let text = match action {
        DhcpCommands::Pool { action } => pool(&ops, action).await,
        DhcpCommands::Static { action } => statics(&ops, action).await,
        DhcpCommands::V6 { action } => v6(&ops, action).await,
        DhcpCommands::Ra { action } => ra_cmd(&ops, action).await,
        DhcpCommands::Relay { action } => relay(&ops, action).await,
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
        PoolCommands::Edit {
            id,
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
            let have = dhcp::get_pool(ops.store(), id)
                .await
                .map_err(mapped)?
                .ok_or_else(|| {
                    anyhow::anyhow!("no DHCP pool {id}; see `patronus dhcp pool list` for the ids")
                })?;
            let mut input = have.to_input();
            input.interface = interface.unwrap_or(input.interface);
            input.range_start = range_start.unwrap_or(input.range_start);
            input.range_end = range_end.unwrap_or(input.range_end);
            input.lease_time = lease_time.or(input.lease_time);
            input.gateway = pick(gateway, input.gateway);
            input.dns_servers = pick(dns_servers, input.dns_servers);
            input.domain = pick(domain, input.domain);
            input.ntp_servers = pick(ntp_servers, input.ntp_servers);
            input.description = pick(description, input.description);
            input.enabled = enabled.unwrap_or(input.enabled);
            let mut want = input.validate().map_err(mapped)?;
            want.id = have.id;
            want.static_mappings = have.static_mappings.clone();
            if want == have {
                crate::outln!(out, "DHCP pool {id} is already as asked; nothing changed");
                return Ok(out);
            }
            let what = changed(vec![
                ("interface", have.interface.clone(), want.interface.clone()),
                (
                    "start",
                    have.range_start.to_string(),
                    want.range_start.to_string(),
                ),
                (
                    "end",
                    have.range_end.to_string(),
                    want.range_end.to_string(),
                ),
                (
                    "lease time",
                    format!("{}s", have.lease_time),
                    format!("{}s", want.lease_time),
                ),
                (
                    "gateway",
                    shown(&have.gateway, "router"),
                    shown(&want.gateway, "router"),
                ),
                (
                    "dns",
                    list_or_router(&have.dns_servers),
                    list_or_router(&want.dns_servers),
                ),
                ("domain", dash(&have.domain), dash(&want.domain)),
                (
                    "ntp",
                    list_or_router(&have.ntp_servers),
                    list_or_router(&want.ntp_servers),
                ),
                ("note", dash(&have.description), dash(&want.description)),
                (
                    "enabled",
                    have.enabled.to_string(),
                    want.enabled.to_string(),
                ),
            ]);
            ops.save_pool(Some(id), input).await?;
            crate::outln!(out, "DHCP pool {id} changed: {what}; applied");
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
        StaticCommands::Edit {
            id,
            mac,
            ip,
            hostname,
            lease_time,
            pool_lease_time,
            dns_record,
            description,
        } => {
            let pools = dhcp::list_pools(ops.store()).await.map_err(mapped)?;
            let (pool, have) = pools
                .iter()
                .find_map(|p| {
                    p.static_mappings
                        .iter()
                        .find(|m| m.id == id)
                        .map(|m| (p, m.clone()))
                })
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no static mapping {id}; see `patronus dhcp static list` for the ids"
                    )
                })?;
            let mut input = have.to_input();
            input.mac = mac.unwrap_or(input.mac);
            input.ip = ip.unwrap_or(input.ip);
            input.hostname = pick(hostname, input.hostname);
            input.description = pick(description, input.description);
            input.lease_time = if pool_lease_time {
                None
            } else {
                lease_time.or(input.lease_time)
            };
            input.dns_record = dns_record.unwrap_or(input.dns_record);
            let mut want = input.validate(pool).map_err(mapped)?;
            want.id = have.id;
            if want == have {
                crate::outln!(
                    out,
                    "static mapping {id} is already as asked; nothing changed"
                );
                return Ok(out);
            }
            let lease = |t: Option<u32>| match t {
                None => "pool's".to_string(),
                Some(0) => "infinite".to_string(),
                Some(t) => format!("{t}s"),
            };
            let what = changed(vec![
                ("mac", have.mac.clone(), want.mac.clone()),
                ("ip", have.ip.to_string(), want.ip.to_string()),
                ("hostname", dash(&have.hostname), dash(&want.hostname)),
                ("lease", lease(have.lease_time), lease(want.lease_time)),
                (
                    "dns record",
                    have.dns_record.to_string(),
                    want.dns_record.to_string(),
                ),
                ("note", dash(&have.description), dash(&want.description)),
            ]);
            ops.save_static(id, input).await?;
            crate::outln!(out, "static mapping {id} changed: {what}; applied");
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

pub(crate) async fn v6(ops: &LanOps, action: V6Commands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        V6Commands::List { output } => {
            let pools = dhcp6::list(ops.store()).await.map_err(mapped)?;
            if netout::is_json(&output) {
                return netout::to_text(&serde_json::to_value(&pools)?);
            }
            if pools.is_empty() {
                crate::outln!(out, "no IPv6 pools (add one with `patronus dhcp v6 add --range-start A --range-end B`)");
            }
            for p in &pools {
                crate::outln!(
                    out,
                    "{:<4} {:<10} {} - {}  /{}  lease {}s  dns {}  {}{}",
                    p.id,
                    p.interface,
                    p.range_start,
                    p.range_end,
                    p.prefix_len,
                    p.lease_time,
                    list_or_router(&p.dns_servers),
                    if p.enabled { "enabled" } else { "disabled" },
                    p.description
                        .as_deref()
                        .map(|d| format!("  {d}"))
                        .unwrap_or_default(),
                );
            }
            Ok(out)
        }
        V6Commands::Add {
            interface,
            range_start,
            range_end,
            prefix_len,
            lease_time,
            dns_servers,
            description,
            enabled,
        } => {
            let input = dhcp6::Dhcp6Input {
                interface,
                enabled,
                range_start,
                range_end,
                prefix_len: Some(prefix_len),
                lease_time: Some(lease_time),
                dns_servers,
                description,
            };
            let want = input.validate().map_err(mapped)?;
            let pools = dhcp6::list(ops.store()).await.map_err(mapped)?;
            if let Some(have) = pools.iter().find(|p| {
                let mut w = want.clone();
                w.id = p.id;
                **p == w
            }) {
                crate::outln!(out,
                    "IPv6 pool {} on {} ({} - {}) already exists with these settings; nothing changed",
                    have.id, have.interface, have.range_start, have.range_end
                );
                return Ok(out);
            }
            let id = ops
                .save_dhcp6(None, input)
                .await
                .map_err(|e| exists_hint(e, "v6 edit ID"))?;
            crate::outln!(
                out,
                "IPv6 pool {id} added on {}: {} - {}, /{}, lease {}s, {}; applied",
                want.interface,
                want.range_start,
                want.range_end,
                want.prefix_len,
                want.lease_time,
                if want.enabled { "enabled" } else { "disabled" }
            );
            Ok(out)
        }
        V6Commands::Edit {
            id,
            interface,
            range_start,
            range_end,
            prefix_len,
            lease_time,
            dns_servers,
            description,
            enabled,
        } => {
            let have = dhcp6::list(ops.store())
                .await
                .map_err(mapped)?
                .into_iter()
                .find(|p| p.id == id)
                .ok_or_else(|| {
                    anyhow::anyhow!("no IPv6 pool {id}; see `patronus dhcp v6 list` for the ids")
                })?;
            let mut input = have.to_input();
            input.interface = interface.unwrap_or(input.interface);
            input.range_start = range_start.unwrap_or(input.range_start);
            input.range_end = range_end.unwrap_or(input.range_end);
            input.prefix_len = prefix_len.or(input.prefix_len);
            input.lease_time = lease_time.or(input.lease_time);
            input.dns_servers = pick(dns_servers, input.dns_servers);
            input.description = pick(description, input.description);
            input.enabled = enabled.unwrap_or(input.enabled);
            let mut want = input.validate().map_err(mapped)?;
            want.id = id;
            if want == have {
                crate::outln!(out, "IPv6 pool {id} is already as asked; nothing changed");
                return Ok(out);
            }
            let what = changed(vec![
                ("interface", have.interface.clone(), want.interface.clone()),
                (
                    "start",
                    have.range_start.to_string(),
                    want.range_start.to_string(),
                ),
                (
                    "end",
                    have.range_end.to_string(),
                    want.range_end.to_string(),
                ),
                (
                    "prefix",
                    format!("/{}", have.prefix_len),
                    format!("/{}", want.prefix_len),
                ),
                (
                    "lease time",
                    format!("{}s", have.lease_time),
                    format!("{}s", want.lease_time),
                ),
                (
                    "dns",
                    list_or_router(&have.dns_servers),
                    list_or_router(&want.dns_servers),
                ),
                ("note", dash(&have.description), dash(&want.description)),
                (
                    "enabled",
                    have.enabled.to_string(),
                    want.enabled.to_string(),
                ),
            ]);
            ops.save_dhcp6(Some(id), input)
                .await
                .map_err(|e| exists_hint(e, "v6 edit ID"))?;
            crate::outln!(out, "IPv6 pool {id} changed: {what}; applied");
            Ok(out)
        }
        V6Commands::Delete { id } => {
            ops.delete_dhcp6(id)
                .await
                .map_err(|e| unknown(e, &format!("IPv6 pool {id}"), "v6 list"))?;
            crate::outln!(out, "IPv6 pool {id} deleted; applied");
            Ok(out)
        }
    }
}

pub(crate) async fn ra_cmd(ops: &LanOps, action: RaCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        RaCommands::List { output } => {
            let all = ra::list(ops.store()).await.map_err(mapped)?;
            if netout::is_json(&output) {
                return netout::to_text(&serde_json::to_value(&all)?);
            }
            if all.is_empty() {
                crate::outln!(out, "no router advertisements (start them with `patronus dhcp ra add --interface @lan`)");
            }
            for r in &all {
                crate::outln!(
                    out,
                    "{:<4} {:<10} {:<9} prefix {}  dns {}  every {}-{}s  {}{}",
                    r.id,
                    r.interface,
                    r.mode,
                    r.prefix.as_deref().unwrap_or("all /64s"),
                    list_or_router(&r.dns_servers),
                    r.min_interval,
                    r.max_interval,
                    if r.enabled { "enabled" } else { "disabled" },
                    r.description
                        .as_deref()
                        .map(|d| format!("  {d}"))
                        .unwrap_or_default(),
                );
            }
            Ok(out)
        }
        RaCommands::Add {
            interface,
            mode,
            prefix,
            dns_servers,
            min_interval,
            max_interval,
            description,
            enabled,
        } => {
            let input = ra::RaInput {
                interface,
                enabled,
                mode: Some(mode),
                prefix,
                dns_servers,
                min_interval: Some(min_interval),
                max_interval: Some(max_interval),
                description,
            };
            let want = input.validate().map_err(mapped)?;
            let all = ra::list(ops.store()).await.map_err(mapped)?;
            if let Some(have) = all.iter().find(|r| {
                let mut w = want.clone();
                w.id = r.id;
                **r == w
            }) {
                crate::outln!(out,
                    "router advertisements {} on {} ({}) already exist with these settings; nothing changed",
                    have.id, have.interface, have.mode
                );
                return Ok(out);
            }
            let id = ops
                .save_ra(None, input)
                .await
                .map_err(|e| exists_hint(e, "ra edit ID"))?;
            crate::outln!(
                out,
                "router advertisements {id} added on {}: {}, every {}-{}s, {}; applied",
                want.interface,
                want.mode,
                want.min_interval,
                want.max_interval,
                if want.enabled { "enabled" } else { "disabled" }
            );
            Ok(out)
        }
        RaCommands::Edit {
            id,
            interface,
            mode,
            prefix,
            dns_servers,
            min_interval,
            max_interval,
            description,
            enabled,
        } => {
            let have = ra::list(ops.store())
                .await
                .map_err(mapped)?
                .into_iter()
                .find(|r| r.id == id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no router advertisements {id}; see `patronus dhcp ra list` for the ids"
                    )
                })?;
            let mut input = have.to_input();
            input.interface = interface.unwrap_or(input.interface);
            input.mode = mode.or(input.mode);
            input.prefix = pick(prefix, input.prefix);
            input.dns_servers = pick(dns_servers, input.dns_servers);
            input.min_interval = min_interval.or(input.min_interval);
            input.max_interval = max_interval.or(input.max_interval);
            input.description = pick(description, input.description);
            input.enabled = enabled.unwrap_or(input.enabled);
            let mut want = input.validate().map_err(mapped)?;
            want.id = id;
            if want == have {
                crate::outln!(
                    out,
                    "router advertisements {id} are already as asked; nothing changed"
                );
                return Ok(out);
            }
            let what = changed(vec![
                ("interface", have.interface.clone(), want.interface.clone()),
                ("mode", have.mode.clone(), want.mode.clone()),
                ("prefix", dash(&have.prefix), dash(&want.prefix)),
                (
                    "dns",
                    list_or_router(&have.dns_servers),
                    list_or_router(&want.dns_servers),
                ),
                (
                    "min interval",
                    format!("{}s", have.min_interval),
                    format!("{}s", want.min_interval),
                ),
                (
                    "max interval",
                    format!("{}s", have.max_interval),
                    format!("{}s", want.max_interval),
                ),
                ("note", dash(&have.description), dash(&want.description)),
                (
                    "enabled",
                    have.enabled.to_string(),
                    want.enabled.to_string(),
                ),
            ]);
            ops.save_ra(Some(id), input)
                .await
                .map_err(|e| exists_hint(e, "ra edit ID"))?;
            crate::outln!(out, "router advertisements {id} changed: {what}; applied");
            Ok(out)
        }
        RaCommands::Delete { id } => {
            ops.delete_ra(id)
                .await
                .map_err(|e| unknown(e, &format!("router advertisements {id}"), "ra list"))?;
            crate::outln!(out, "router advertisements {id} deleted; applied");
            Ok(out)
        }
    }
}

pub(crate) async fn relay(ops: &LanOps, action: RelayCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        RelayCommands::List { output } => {
            let all = dhcp::list_relays(ops.store()).await.map_err(mapped)?;
            if netout::is_json(&output) {
                return netout::to_text(&serde_json::to_value(&all)?);
            }
            if all.is_empty() {
                crate::outln!(out, "no DHCP relays (add one with `patronus dhcp relay add --interface @opt1 --servers IP`)");
            }
            for r in &all {
                crate::outln!(
                    out,
                    "{:<4} {:<10} servers {}  {}{}",
                    r.id,
                    r.interface,
                    opt_list(&r.servers),
                    if r.enabled { "enabled" } else { "disabled" },
                    r.description
                        .as_deref()
                        .map(|d| format!("  {d}"))
                        .unwrap_or_default(),
                );
            }
            Ok(out)
        }
        RelayCommands::Add {
            interface,
            servers,
            description,
            enabled,
        } => {
            let input = dhcp::RelayInput {
                interface,
                enabled,
                servers,
                description,
            };
            let want = input.validate().map_err(mapped)?;
            let all = dhcp::list_relays(ops.store()).await.map_err(mapped)?;
            if let Some(have) = all.iter().find(|r| {
                let mut w = want.clone();
                w.id = r.id;
                **r == w
            }) {
                crate::outln!(
                    out,
                    "DHCP relay {} on {} already exists with these settings; nothing changed",
                    have.id,
                    have.interface
                );
                return Ok(out);
            }
            let id = ops
                .save_relay(None, input)
                .await
                .map_err(|e| exists_hint(e, "relay delete ID"))?;
            crate::outln!(
                out,
                "DHCP relay {id} added on {}: forwards to {}, {}; applied",
                want.interface,
                opt_list(&want.servers),
                if want.enabled { "enabled" } else { "disabled" }
            );
            Ok(out)
        }
        RelayCommands::Delete { id } => {
            ops.delete_relay(id)
                .await
                .map_err(|e| unknown(e, &format!("DHCP relay {id}"), "relay list"))?;
            crate::outln!(out, "DHCP relay {id} deleted; applied");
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

    fn pedit(id: i64) -> PoolCommands {
        PoolCommands::Edit {
            id,
            interface: None,
            range_start: None,
            range_end: None,
            lease_time: None,
            gateway: None,
            dns_servers: None,
            domain: None,
            ntp_servers: None,
            description: None,
            enabled: None,
        }
    }

    #[tokio::test]
    async fn pool_edit_changes_the_stored_pool_and_keeps_its_mappings() {
        let (ops, fake) = setup().await;
        let e = pool(&ops, pedit(5)).await.unwrap_err().to_string();
        assert!(
            e.contains("no DHCP pool 5") && e.contains("pool list"),
            "{e}"
        );
        pool(&ops, add("192.168.1.100", "192.168.1.199"))
            .await
            .unwrap();
        statics(&ops, sadd("aa:bb:cc:dd:ee:ff", "192.168.1.50"))
            .await
            .unwrap();
        let runs = fake.runs.load(Ordering::SeqCst);
        let mut c = pedit(1);
        if let PoolCommands::Edit {
            lease_time,
            gateway,
            domain,
            enabled,
            ..
        } = &mut c
        {
            *lease_time = Some(7200);
            *gateway = Some("192.168.1.2".into());
            *domain = Some("home.lan".into());
            *enabled = Some(false);
        }
        let out = pool(&ops, c).await.unwrap();
        assert!(
            out.contains("DHCP pool 1 changed")
                && out.contains("lease time 86400s -> 7200s")
                && out.contains("gateway router -> 192.168.1.2")
                && out.contains("enabled true -> false")
                && out.contains("applied"),
            "{out}"
        );
        assert!(fake.runs.load(Ordering::SeqCst) > runs);
        let p = dhcp::get_pool(ops.store(), 1).await.unwrap().unwrap();
        assert_eq!(p.lease_time, 7200);
        assert_eq!(p.gateway.unwrap().to_string(), "192.168.1.2");
        assert_eq!(p.domain.as_deref(), Some("home.lan"));
        assert!(!p.enabled);
        assert_eq!(p.range_start.to_string(), "192.168.1.100");
        assert_eq!(p.static_mappings.len(), 1, "the mappings stay");
        // an empty value clears
        let mut c = pedit(1);
        if let PoolCommands::Edit { gateway, .. } = &mut c {
            *gateway = Some(String::new());
        }
        pool(&ops, c).await.unwrap();
        assert!(dhcp::get_pool(ops.store(), 1)
            .await
            .unwrap()
            .unwrap()
            .gateway
            .is_none());
        // the same again
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = pool(&ops, pedit(1)).await.unwrap();
        assert!(out.contains("already as asked"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        // bad value: refused, store unchanged
        let mut c = pedit(1);
        if let PoolCommands::Edit { lease_time, .. } = &mut c {
            *lease_time = Some(5);
        }
        let e = pool(&ops, c).await.unwrap_err().to_string();
        assert!(e.contains("lease time"), "{e}");
        assert_eq!(
            dhcp::get_pool(ops.store(), 1)
                .await
                .unwrap()
                .unwrap()
                .lease_time,
            7200
        );
        // a refused apply is undone
        fake.fail.store(true, Ordering::SeqCst);
        let mut c = pedit(1);
        if let PoolCommands::Edit { lease_time, .. } = &mut c {
            *lease_time = Some(900);
        }
        assert!(pool(&ops, c).await.is_err());
        assert_eq!(
            dhcp::get_pool(ops.store(), 1)
                .await
                .unwrap()
                .unwrap()
                .lease_time,
            7200
        );
    }

    fn sedit(id: i64) -> StaticCommands {
        StaticCommands::Edit {
            id,
            mac: None,
            ip: None,
            hostname: None,
            lease_time: None,
            pool_lease_time: false,
            dns_record: None,
            description: None,
        }
    }

    #[tokio::test]
    async fn static_edit_changes_the_stored_mapping() {
        let (ops, fake) = setup().await;
        let e = statics(&ops, sedit(3)).await.unwrap_err().to_string();
        assert!(
            e.contains("no static mapping 3") && e.contains("static list"),
            "{e}"
        );
        pool(&ops, add("192.168.1.100", "192.168.1.199"))
            .await
            .unwrap();
        statics(&ops, sadd("aa:bb:cc:dd:ee:ff", "192.168.1.50"))
            .await
            .unwrap();
        let mut c = sedit(1);
        if let StaticCommands::Edit {
            ip,
            hostname,
            lease_time,
            dns_record,
            ..
        } = &mut c
        {
            *ip = Some("192.168.1.51".into());
            *hostname = Some("printer2".into());
            *lease_time = Some(0);
            *dns_record = Some(false);
        }
        let out = statics(&ops, c).await.unwrap();
        assert!(
            out.contains("static mapping 1 changed")
                && out.contains("ip 192.168.1.50 -> 192.168.1.51")
                && out.contains("hostname printer -> printer2")
                && out.contains("lease pool's -> infinite")
                && out.contains("dns record true -> false"),
            "{out}"
        );
        let m = dhcp::get_pool(ops.store(), 1)
            .await
            .unwrap()
            .unwrap()
            .static_mappings
            .remove(0);
        assert_eq!(m.ip.to_string(), "192.168.1.51");
        assert_eq!(m.hostname.as_deref(), Some("printer2"));
        assert_eq!(m.lease_time, Some(0));
        assert!(!m.dns_record);
        assert_eq!(m.mac, "aa:bb:cc:dd:ee:ff");
        // back to the pool's lease time
        let mut c = sedit(1);
        if let StaticCommands::Edit {
            pool_lease_time, ..
        } = &mut c
        {
            *pool_lease_time = true;
        }
        statics(&ops, c).await.unwrap();
        let m = dhcp::get_pool(ops.store(), 1)
            .await
            .unwrap()
            .unwrap()
            .static_mappings
            .remove(0);
        assert_eq!(m.lease_time, None);
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = statics(&ops, sedit(1)).await.unwrap();
        assert!(out.contains("already as asked"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        let mut c = sedit(1);
        if let StaticCommands::Edit { mac, .. } = &mut c {
            *mac = Some("not-a-mac".into());
        }
        let e = statics(&ops, c).await.unwrap_err().to_string();
        assert!(e.contains("MAC"), "{e}");
    }

    fn v6add(start: &str, end: &str) -> V6Commands {
        V6Commands::Add {
            interface: dhcp::DEFAULT_INTERFACE.into(),
            range_start: start.into(),
            range_end: end.into(),
            prefix_len: dhcp6::DEFAULT_PREFIX_LEN,
            lease_time: dhcp::DEFAULT_LEASE_TIME,
            dns_servers: None,
            description: None,
            enabled: true,
        }
    }

    #[tokio::test]
    async fn v6_pools_add_edit_list_delete() {
        let (ops, fake) = setup().await;
        let e = v6(&ops, v6add("fd00::200", "fd00::100"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("start is after end"), "{e}");
        let e = v6(&ops, v6add("nope", "fd00::100"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("IPv6 address"), "{e}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
        let out = v6(&ops, v6add("fd00::100", "fd00::1ff")).await.unwrap();
        assert!(
            out.contains("IPv6 pool 1 added on @lan: fd00::100 - fd00::1ff, /64"),
            "{out}"
        );
        let p = dhcp6::list(ops.store()).await.unwrap().remove(0);
        assert_eq!(p.prefix_len, dhcp6::DEFAULT_PREFIX_LEN);
        assert_eq!(p.lease_time, dhcp::DEFAULT_LEASE_TIME);
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = v6(&ops, v6add("fd00::100", "fd00::1ff")).await.unwrap();
        assert!(out.contains("already exists"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        // another pool on the same network: the store refuses, the message says what to do
        let e = v6(&ops, v6add("fd00::300", "fd00::3ff"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("already configured") && e.contains("v6 edit"),
            "{e}"
        );
        let edit = |id: i64| V6Commands::Edit {
            id,
            interface: None,
            range_start: None,
            range_end: None,
            prefix_len: None,
            lease_time: Some(3600),
            dns_servers: Some("fd00::1".into()),
            description: None,
            enabled: Some(false),
        };
        let out = v6(&ops, edit(1)).await.unwrap();
        assert!(
            out.contains("lease time 86400s -> 3600s")
                && out.contains("dns router -> fd00::1")
                && out.contains("enabled true -> false"),
            "{out}"
        );
        let p = dhcp6::list(ops.store()).await.unwrap().remove(0);
        assert_eq!(
            (p.lease_time, p.enabled, p.dns_servers.len()),
            (3600, false, 1)
        );
        let out = v6(&ops, edit(1)).await.unwrap();
        assert!(out.contains("already as asked"), "{out}");
        let e = v6(&ops, edit(9)).await.unwrap_err().to_string();
        assert!(e.contains("no IPv6 pool 9") && e.contains("v6 list"), "{e}");
        let out = v6(
            &ops,
            V6Commands::List {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["range_start"], "fd00::100");
        assert_eq!(v[0]["prefix_len"], 64);
        let out = v6(
            &ops,
            V6Commands::List {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            out.contains("fd00::100 - fd00::1ff") && out.contains("disabled"),
            "{out}"
        );
        let e = v6(&ops, V6Commands::Delete { id: 9 })
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no IPv6 pool 9"), "{e}");
        let out = v6(&ops, V6Commands::Delete { id: 1 }).await.unwrap();
        assert!(out.contains("IPv6 pool 1 deleted"), "{out}");
        assert!(dhcp6::list(ops.store()).await.unwrap().is_empty());
    }

    fn raadd(mode: &str) -> RaCommands {
        RaCommands::Add {
            interface: dhcp::DEFAULT_INTERFACE.into(),
            mode: mode.into(),
            prefix: None,
            dns_servers: None,
            min_interval: ra::DEFAULT_MIN_INTERVAL,
            max_interval: ra::DEFAULT_MAX_INTERVAL,
            description: None,
            enabled: true,
        }
    }

    #[tokio::test]
    async fn ra_add_edit_list_delete() {
        let (ops, fake) = setup().await;
        let e = ra_cmd(&ops, raadd("bogus")).await.unwrap_err().to_string();
        assert!(e.contains("slaac, stateless, managed or assisted"), "{e}");
        let mut bad = raadd("slaac");
        if let RaCommands::Add {
            min_interval,
            max_interval,
            ..
        } = &mut bad
        {
            *min_interval = 900;
            *max_interval = 1000;
        }
        let e = ra_cmd(&ops, bad).await.unwrap_err().to_string();
        assert!(e.contains("RA intervals"), "{e}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
        let out = ra_cmd(&ops, raadd(ra::DEFAULT_MODE)).await.unwrap();
        assert!(
            out.contains("router advertisements 1 added on @lan: slaac, every 200-600s"),
            "{out}"
        );
        let c = ra::list(ops.store()).await.unwrap().remove(0);
        assert_eq!((c.min_interval, c.max_interval), (200, 600));
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = ra_cmd(&ops, raadd("slaac")).await.unwrap();
        assert!(out.contains("already exist"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        let e = ra_cmd(&ops, raadd("managed"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("already configured") && e.contains("ra edit"),
            "{e}"
        );
        let edit = |id: i64| RaCommands::Edit {
            id,
            interface: None,
            mode: Some("assisted".into()),
            prefix: Some("fd00:50::/64".into()),
            dns_servers: None,
            min_interval: Some(10),
            max_interval: None,
            description: None,
            enabled: None,
        };
        let out = ra_cmd(&ops, edit(1)).await.unwrap();
        assert!(
            out.contains("mode slaac -> assisted")
                && out.contains("prefix - -> fd00:50::/64")
                && out.contains("min interval 200s -> 10s"),
            "{out}"
        );
        let c = ra::list(ops.store()).await.unwrap().remove(0);
        assert_eq!(c.mode, "assisted");
        assert_eq!(c.prefix.as_deref(), Some("fd00:50::/64"));
        assert_eq!(c.min_interval, 10);
        assert_eq!(c.max_interval, 600);
        let out = ra_cmd(&ops, edit(1)).await.unwrap();
        assert!(out.contains("already as asked"), "{out}");
        let e = ra_cmd(&ops, edit(4)).await.unwrap_err().to_string();
        assert!(
            e.contains("no router advertisements 4") && e.contains("ra list"),
            "{e}"
        );
        let out = ra_cmd(
            &ops,
            RaCommands::List {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["mode"], "assisted");
        let out = ra_cmd(
            &ops,
            RaCommands::List {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            out.contains("assisted") && out.contains("fd00:50::/64"),
            "{out}"
        );
        let e = ra_cmd(&ops, RaCommands::Delete { id: 4 })
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no router advertisements 4"), "{e}");
        let out = ra_cmd(&ops, RaCommands::Delete { id: 1 }).await.unwrap();
        assert!(out.contains("router advertisements 1 deleted"), "{out}");
        assert!(ra::list(ops.store()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn relays_add_list_delete() {
        let (ops, fake) = setup().await;
        let radd = |servers: &str| RelayCommands::Add {
            interface: "@opt1".into(),
            servers: servers.into(),
            description: None,
            enabled: true,
        };
        let e = relay(&ops, radd("224.0.0.1"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("unicast"), "{e}");
        let e = relay(&ops, radd("")).await.unwrap_err().to_string();
        assert!(e.contains("at least one"), "{e}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
        let out = relay(&ops, radd("10.9.9.9")).await.unwrap();
        assert!(
            out.contains("DHCP relay 1 added on @opt1: forwards to 10.9.9.9"),
            "{out}"
        );
        assert_eq!(dhcp::list_relays(ops.store()).await.unwrap().len(), 1);
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = relay(&ops, radd("10.9.9.9")).await.unwrap();
        assert!(out.contains("already exists"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        let e = relay(&ops, radd("10.9.9.10"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("already configured") && e.contains("relay delete"),
            "{e}"
        );
        let out = relay(
            &ops,
            RelayCommands::List {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["servers"], json!(["10.9.9.9"]));
        let out = relay(
            &ops,
            RelayCommands::List {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(out.contains("@opt1") && out.contains("10.9.9.9"), "{out}");
        let e = relay(&ops, RelayCommands::Delete { id: 8 })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no DHCP relay 8") && e.contains("relay list"),
            "{e}"
        );
        let out = relay(&ops, RelayCommands::Delete { id: 1 }).await.unwrap();
        assert!(out.contains("DHCP relay 1 deleted"), "{out}");
        assert!(dhcp::list_relays(ops.store()).await.unwrap().is_empty());
    }

    #[test]
    fn the_form_defaults_are_the_constants_the_commands_use() {
        let d = dhcp::form_defaults();
        assert_eq!(d["lease_time"], dhcp::DEFAULT_LEASE_TIME);
        assert_eq!(d["v6_prefix_len"], dhcp6::DEFAULT_PREFIX_LEN);
        assert_eq!(d["ra_min_interval"], ra::DEFAULT_MIN_INTERVAL);
        assert_eq!(d["ra_max_interval"], ra::DEFAULT_MAX_INTERVAL);
        assert_eq!(d["ra_mode"], ra::DEFAULT_MODE);
        assert_eq!(d["interface"], dhcp::DEFAULT_INTERFACE);
    }
}
