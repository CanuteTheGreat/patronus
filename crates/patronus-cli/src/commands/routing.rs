//! `patronus route` and `patronus gateway`: static routes, gateways and the default gateway from the
//! command line. The same code path as the web page "Routing" and `/api/routing*`
//! (`patronus_network::routes_ops::RoutingManager`): every change is validated, snapshotted, saved,
//! applied (routes, and the firewall when gateways change) and undone when the apply fails.
//! Validation, defaults and allowed values live in `patronus_network::routes`.

use super::apply::open_store;
use super::netout;
use crate::areas::gateway::{DefaultCommands, GatewayCommands};
use crate::areas::route::{GroupCommands, RouteCommands};
use patronus_network::routes::{self, GatewayInput, GroupInput, MembersInput, RouteInput};
use patronus_network::routes_ops::RoutingManager;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

async fn manager(db: Option<PathBuf>) -> anyhow::Result<RoutingManager> {
    let store = open_store(db.as_deref()).await?;
    Ok(RoutingManager::new(
        Arc::new(store),
        Arc::new(patronus_firewall::FirewallApplier),
    )
    .with_actor("cli"))
}

fn mapped(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

fn unknown(e: anyhow::Error, what: &str, list: &str) -> anyhow::Error {
    if e.to_string().contains("not found") {
        anyhow::anyhow!("no {what}; see `patronus {list}` for what exists")
    } else {
        e
    }
}

fn dash(s: &Option<String>) -> String {
    s.clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".into())
}

/// What an apply warned about (load balancing the kernel only half took, ...): never dropped.
fn warn(w: &[String]) {
    for w in w {
        eprintln!("warning: {w}");
    }
}

/// What an edit changed: `metric 1 -> 20, gateway - -> 192.168.1.3` (nothing = no change).
fn changed(rows: Vec<(&str, String, String)>) -> String {
    rows.into_iter()
        .filter(|(_, a, b)| a != b)
        .map(|(what, a, b)| format!("{what} {a} -> {b}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn show<T: ToString>(o: &Option<T>) -> String {
    o.as_ref()
        .map(|v| v.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".into())
}

fn ips(v: &[std::net::IpAddr]) -> String {
    if v.is_empty() {
        "-".into()
    } else {
        v.iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
}

pub async fn route(action: RouteCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let m = manager(db).await?;
    print!("{}", run_route(&m, action).await?);
    Ok(())
}

pub(crate) async fn run_route(m: &RoutingManager, action: RouteCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        RouteCommands::List { output } => {
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            if netout::is_json(&output) {
                return netout::to_text(&serde_json::to_value(&cfg.routes)?);
            }
            if cfg.routes.is_empty() {
                crate::outln!(out, "no static routes (add one with `patronus route add 10.20.0.0/16 --gateway IP`)");
            }
            for r in &cfg.routes {
                crate::outln!(
                    out,
                    "{:<4} {:<22} gateway {:<16} interface {:<8} metric {:<6} {}{}",
                    r.id,
                    r.destination,
                    dash(&r.gateway),
                    dash(&r.interface),
                    r.metric
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "-".into()),
                    if r.enabled { "enabled" } else { "disabled" },
                    r.description
                        .as_deref()
                        .map(|d| format!("  {d}"))
                        .unwrap_or_default(),
                );
            }
            Ok(out)
        }
        RouteCommands::Add {
            destination,
            gateway,
            interface,
            metric,
            description,
            enabled,
        } => {
            let input = RouteInput {
                destination,
                gateway,
                interface,
                metric,
                description,
                enabled: Some(enabled),
            };
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            let want = input.validated(&cfg, 0).map_err(mapped)?;
            if let Some(have) = cfg.routes.iter().find(|r| {
                let mut w = want.clone();
                w.id = r.id;
                **r == w
            }) {
                crate::outln!(
                    out,
                    "route {} to {} already exists with these settings; nothing changed",
                    have.id,
                    have.destination
                );
                return Ok(out);
            }
            let (id, w) = m.save_route(None, input).await?;
            crate::outln!(
                out,
                "route {id} added: {} via {}{}{}; applied",
                want.destination,
                match (&want.gateway, &want.interface) {
                    (Some(g), Some(i)) => format!("{g} on {i}"),
                    (Some(g), None) => g.clone(),
                    (None, Some(i)) => i.clone(),
                    (None, None) => "-".into(),
                },
                want.metric
                    .map(|m| format!(", metric {m}"))
                    .unwrap_or_default(),
                if want.enabled { "" } else { ", disabled" },
            );
            warn(&w);
            Ok(out)
        }
        RouteCommands::Edit {
            id,
            destination,
            gateway,
            interface,
            metric,
            no_metric,
            description,
            enabled,
        } => {
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            let have = cfg
                .routes
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("no static route {id}; see `patronus route list` for the ids")
                })?;
            let mut input = have.to_input();
            input.destination = destination.unwrap_or(input.destination);
            input.gateway = gateway.or(input.gateway);
            input.interface = interface.or(input.interface);
            input.metric = if no_metric {
                None
            } else {
                metric.or(input.metric)
            };
            input.description = description.or(input.description);
            input.enabled = enabled.or(input.enabled);
            let mut want = input.validated(&cfg, id).map_err(mapped)?;
            want.id = id;
            if want == have {
                crate::outln!(out, "route {id} is already as asked; nothing changed");
                return Ok(out);
            }
            let what = changed(vec![
                (
                    "destination",
                    have.destination.to_string(),
                    want.destination.to_string(),
                ),
                ("gateway", show(&have.gateway), show(&want.gateway)),
                ("interface", show(&have.interface), show(&want.interface)),
                ("metric", show(&have.metric), show(&want.metric)),
                ("note", show(&have.description), show(&want.description)),
                (
                    "enabled",
                    have.enabled.to_string(),
                    want.enabled.to_string(),
                ),
            ]);
            let (_, w) = m
                .save_route(Some(id), input)
                .await
                .map_err(|e| unknown(e, &format!("static route {id}"), "route list"))?;
            crate::outln!(out, "route {id} changed: {what}; applied");
            warn(&w);
            Ok(out)
        }
        #[cfg(any(feature = "web", feature = "web-multicall"))]
        RouteCommands::Table { .. } => unreachable!("handled in areas/route.rs"),
        RouteCommands::Group { action } => group(m, action).await,
        RouteCommands::Delete { id } => {
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            let had = cfg.routes.iter().find(|r| r.id == id).cloned();
            let w = m
                .delete_route(id)
                .await
                .map_err(|e| unknown(e, &format!("static route {id}"), "route list"))?;
            match had {
                Some(r) => crate::outln!(out, "route {id} to {} deleted; applied", r.destination),
                None => crate::outln!(out, "route {id} deleted; applied"),
            }
            warn(&w);
            Ok(out)
        }
    }
}

async fn group(m: &RoutingManager, action: GroupCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        GroupCommands::List { output } => {
            let st = m.status().await?;
            let groups = st["groups"].as_array().cloned().unwrap_or_default();
            if netout::is_json(&output) {
                return netout::to_text(&Value::Array(groups));
            }
            if groups.is_empty() {
                crate::outln!(
                    out,
                    "no gateway groups (add one with `patronus route group add NAME --members GW1:1,GW2:2`)"
                );
            }
            for g in &groups {
                let s = |k: &str| g[k].as_str().unwrap_or("").to_string();
                let members = g["members"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|x| {
                        format!(
                            "{}:{}:{}{}",
                            x["gateway"].as_str().unwrap_or(""),
                            x["tier"],
                            x["weight"],
                            x["state"]
                                .as_str()
                                .map(|s| format!(" ({s})"))
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                crate::outln!(
                    out,
                    "{:<16} trigger {:<13} members {}{}",
                    s("name"),
                    s("trigger"),
                    members,
                    g["description"]
                        .as_str()
                        .filter(|d| !d.is_empty())
                        .map(|d| format!("  {d}"))
                        .unwrap_or_default(),
                );
            }
            Ok(out)
        }
        GroupCommands::Add {
            name,
            members,
            trigger,
            description,
        } => {
            let input = GroupInput {
                name,
                trigger: Some(trigger),
                members: MembersInput::Spec(members),
                description,
            };
            let want = input.validated().map_err(mapped)?;
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            if cfg.group(&want.name).is_some_and(|have| *have == want) {
                crate::outln!(
                    out,
                    "gateway group {} already exists with these settings; nothing changed",
                    want.name
                );
                return Ok(out);
            }
            let w = m.save_group(None, input).await?;
            crate::outln!(
                out,
                "gateway group {} added: {} (trigger {}); applied",
                want.name,
                want.members_spec(),
                want.trigger.as_str()
            );
            warn(&w);
            Ok(out)
        }
        GroupCommands::Edit {
            name,
            members,
            trigger,
            description,
        } => {
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            let have = cfg.group(&name).cloned().ok_or_else(|| {
                anyhow::anyhow!(
                    "no gateway group {name}; see `patronus route group list` for the names"
                )
            })?;
            let mut input = have.to_input();
            if let Some(v) = members {
                input.members = MembersInput::Spec(v);
            }
            input.trigger = trigger.or(input.trigger);
            input.description = description.or(input.description);
            let want = input.validated().map_err(mapped)?;
            if want == have {
                crate::outln!(
                    out,
                    "gateway group {name} is already as asked; nothing changed"
                );
                return Ok(out);
            }
            let what = changed(vec![
                ("members", have.members_spec(), want.members_spec()),
                (
                    "trigger",
                    have.trigger.as_str().into(),
                    want.trigger.as_str().into(),
                ),
                ("note", show(&have.description), show(&want.description)),
            ]);
            let w = m
                .save_group(Some(name.clone()), input)
                .await
                .map_err(|e| unknown(e, &format!("gateway group {name}"), "route group list"))?;
            crate::outln!(out, "gateway group {name} changed: {what}; applied");
            warn(&w);
            Ok(out)
        }
        GroupCommands::Delete { name } => {
            let w = m
                .delete_group(name.clone())
                .await
                .map_err(|e| unknown(e, &format!("gateway group {name}"), "route group list"))?;
            crate::outln!(out, "gateway group {name} deleted; applied");
            warn(&w);
            Ok(out)
        }
    }
}

pub async fn gateway(action: GatewayCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let m = manager(db).await?;
    print!("{}", run_gateway(&m, action).await?);
    Ok(())
}

pub(crate) async fn run_gateway(
    m: &RoutingManager,
    action: GatewayCommands,
) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        GatewayCommands::List { output } => {
            let st = m.status().await?;
            let gws = st["gateways"].as_array().cloned().unwrap_or_default();
            if netout::is_json(&output) {
                return netout::to_text(&Value::Array(gws));
            }
            if gws.is_empty() {
                crate::outln!(
                    out,
                    "no gateways (add one with `patronus gateway add NAME --interface @wan`)"
                );
            }
            for g in &gws {
                let s = |k: &str| match &g[k] {
                    Value::String(x) => x.clone(),
                    Value::Null => String::new(),
                    o => o.to_string(),
                };
                let addr = if g["dynamic"].as_bool().unwrap_or(false) {
                    "dynamic".to_string()
                } else {
                    s("address")
                };
                crate::outln!(
                    out,
                    "{:<16} {:<10} {:<6} {:<16} monitor {:<16} {:<11}{}{}",
                    s("name"),
                    s("interface"),
                    s("family"),
                    addr,
                    if g["monitor_enabled"].as_bool().unwrap_or(true) {
                        let ip = s("monitor_ip");
                        if ip.is_empty() {
                            "gateway".into()
                        } else {
                            ip
                        }
                    } else {
                        "off".into()
                    },
                    s("state"),
                    g["loss_pct"]
                        .as_u64()
                        .map(|l| format!("  loss {l} %"))
                        .unwrap_or_default(),
                    g["rtt_ms"]
                        .as_f64()
                        .map(|r| format!("  rtt {r:.1} ms"))
                        .unwrap_or_default(),
                );
            }
            Ok(out)
        }
        GatewayCommands::Add {
            name,
            interface,
            family,
            address,
            monitor_ip,
            monitor_ips,
            reliability,
            interval,
            down,
            up,
            monitor,
            loss_threshold,
            latency_threshold,
            failback_delay,
            failback_ramp,
            description,
        } => {
            let input = GatewayInput {
                name,
                interface,
                family,
                address,
                monitor_ip,
                monitor_ips,
                monitor_reliability: Some(reliability),
                monitor_interval: Some(interval),
                monitor_down: Some(down),
                monitor_up: Some(up),
                monitor_enabled: Some(monitor),
                loss_threshold: Some(loss_threshold),
                latency_threshold: Some(latency_threshold),
                failback_delay: Some(failback_delay),
                failback_ramp: Some(failback_ramp),
                description,
            };
            let want = input.validated().map_err(mapped)?;
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            if cfg.gateway(&want.name).is_some_and(|have| *have == want) {
                crate::outln!(
                    out,
                    "gateway {} already exists with these settings; nothing changed",
                    want.name
                );
                return Ok(out);
            }
            let w = m.save_gateway(None, input).await?;
            crate::outln!(
                out,
                "gateway {} added on {} ({}, {}); applied",
                want.name,
                want.interface,
                if want.family.v6() { "IPv6" } else { "IPv4" },
                want.address
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "dynamic address".into())
            );
            warn(&w);
            Ok(out)
        }
        GatewayCommands::Edit {
            name,
            interface,
            family,
            address,
            monitor_ip,
            monitor_ips,
            reliability,
            interval,
            down,
            up,
            monitor,
            loss_threshold,
            latency_threshold,
            failback_delay,
            failback_ramp,
            description,
        } => {
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            let have = cfg.gateway(&name).cloned().ok_or_else(|| {
                anyhow::anyhow!("no gateway {name}; see `patronus gateway list` for the names")
            })?;
            let mut input = have.to_input();
            input.interface = interface.unwrap_or(input.interface);
            input.family = family.or(input.family);
            input.address = address.or(input.address);
            input.monitor_ip = monitor_ip.or(input.monitor_ip);
            input.monitor_ips = monitor_ips.or(input.monitor_ips);
            input.monitor_reliability = reliability.or(input.monitor_reliability);
            input.monitor_interval = interval.or(input.monitor_interval);
            input.monitor_down = down.or(input.monitor_down);
            input.monitor_up = up.or(input.monitor_up);
            input.monitor_enabled = monitor.or(input.monitor_enabled);
            input.loss_threshold = loss_threshold.or(input.loss_threshold);
            input.latency_threshold = latency_threshold.or(input.latency_threshold);
            input.failback_delay = failback_delay.or(input.failback_delay);
            input.failback_ramp = failback_ramp.or(input.failback_ramp);
            input.description = description.or(input.description);
            let want = input.validated().map_err(mapped)?;
            if want == have {
                crate::outln!(out, "gateway {name} is already as asked; nothing changed");
                return Ok(out);
            }
            let n = |v: u32| v.to_string();
            let what = changed(vec![
                ("interface", have.interface.clone(), want.interface.clone()),
                (
                    "family",
                    have.family.as_str().into(),
                    want.family.as_str().into(),
                ),
                (
                    "address",
                    show(&have.address).replace('-', "dynamic"),
                    show(&want.address).replace('-', "dynamic"),
                ),
                ("monitor IP", show(&have.monitor_ip), show(&want.monitor_ip)),
                (
                    "monitor IPs",
                    ips(&have.monitor_ips),
                    ips(&want.monitor_ips),
                ),
                (
                    "reliability",
                    n(have.monitor_reliability),
                    n(want.monitor_reliability),
                ),
                (
                    "interval",
                    n(have.monitor_interval),
                    n(want.monitor_interval),
                ),
                ("down", n(have.monitor_down), n(want.monitor_down)),
                ("up", n(have.monitor_up), n(want.monitor_up)),
                (
                    "monitor",
                    have.monitor_enabled.to_string(),
                    want.monitor_enabled.to_string(),
                ),
                (
                    "loss threshold",
                    n(have.loss_threshold),
                    n(want.loss_threshold),
                ),
                (
                    "latency threshold",
                    n(have.latency_threshold),
                    n(want.latency_threshold),
                ),
                (
                    "failback delay",
                    n(have.failback_delay),
                    n(want.failback_delay),
                ),
                (
                    "failback ramp",
                    n(have.failback_ramp),
                    n(want.failback_ramp),
                ),
                ("note", show(&have.description), show(&want.description)),
            ]);
            let w = m
                .save_gateway(Some(name.clone()), input)
                .await
                .map_err(|e| unknown(e, &format!("gateway {name}"), "gateway list"))?;
            crate::outln!(out, "gateway {name} changed: {what}; applied");
            warn(&w);
            Ok(out)
        }
        GatewayCommands::Delete { name } => {
            let w = m
                .delete_gateway(name.clone())
                .await
                .map_err(|e| unknown(e, &format!("gateway {name}"), "gateway list"))?;
            crate::outln!(out, "gateway {name} deleted; applied");
            warn(&w);
            Ok(out)
        }
        GatewayCommands::Default { action } => default(m, action).await,
    }
}

async fn default(m: &RoutingManager, action: DefaultCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        DefaultCommands::Show { output } => {
            let st = m.status().await?;
            let via = |f: &str| -> Vec<String> {
                st["default_via"][f]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let name = |k: &str| st[k].as_str().filter(|s| !s.is_empty()).map(String::from);
            if netout::is_json(&output) {
                return netout::to_text(&json!({
                    "ipv4": name("default4"),
                    "ipv6": name("default6"),
                    "ipv4_via": via("inet"),
                    "ipv6_via": via("inet6"),
                }));
            }
            for (label, key, f) in [("IPv4", "default4", "inet"), ("IPv6", "default6", "inet6")] {
                let v = via(f);
                crate::outln!(
                    out,
                    "{label}: {}{}",
                    name(key).unwrap_or_else(|| routes::AUTOMATIC.into()),
                    if v.is_empty() {
                        String::new()
                    } else {
                        format!(" (via {})", v.join(" + "))
                    }
                );
            }
            Ok(out)
        }
        DefaultCommands::Set { ipv4, ipv6 } => {
            let cfg = routes::load(m.store()).await.map_err(mapped)?;
            // `automatic` (as the page's "Automatic") is the empty name
            let norm = |v: Option<String>| {
                v.map(|v| {
                    if v.trim().eq_ignore_ascii_case(routes::AUTOMATIC) {
                        String::new()
                    } else {
                        v.trim().to_string()
                    }
                })
            };
            let (v4, v6) = (norm(ipv4), norm(ipv6));
            let cur = |o: &Option<String>| o.clone().unwrap_or_default();
            let changes = v4.as_ref().is_some_and(|v| *v != cur(&cfg.default4))
                || v6.as_ref().is_some_and(|v| *v != cur(&cfg.default6));
            if !changes {
                crate::outln!(
                    out,
                    "the default gateway is already as asked; nothing changed"
                );
                return Ok(out);
            }
            let shown = |v: &str| {
                if v.is_empty() {
                    routes::AUTOMATIC.to_string()
                } else {
                    v.to_string()
                }
            };
            let mut said = Vec::new();
            if let Some(v) = &v4 {
                said.push(format!(
                    "IPv4: {} -> {}",
                    shown(&cur(&cfg.default4)),
                    shown(v)
                ));
            }
            if let Some(v) = &v6 {
                said.push(format!(
                    "IPv6: {} -> {}",
                    shown(&cur(&cfg.default6)),
                    shown(v)
                ));
            }
            let w = m.set_defaults(v4, v6).await?;
            crate::outln!(out, "default gateway {}; applied", said.join(", "));
            warn(&w);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use patronus_config::{Applier, ApplyReport, ConfigStore, Phase};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct Fake {
        fail: AtomicBool,
        runs: AtomicUsize,
    }
    #[async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "routes"
        }
        fn phase(&self) -> Phase {
            Phase::Routes
        }
        async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(patronus_core::Error::Network(
                    "`ip -4 route replace 10.9.0.0/16` failed: Nexthop has invalid gateway".into(),
                ));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
        /// what the real applier reports: the store plus live state
        async fn status(&self, s: &ConfigStore) -> patronus_core::Result<Value> {
            let cfg = routes::load(s).await?;
            Ok(json!({
                "gateways": cfg.gateways.iter().map(|g| json!({
                    "name": g.name, "interface": g.interface, "family": g.family.as_str(),
                    "address": g.address.map(|a| a.to_string()), "dynamic": g.address.is_none(),
                    "monitor_ip": g.monitor_ip.map(|a| a.to_string()), "monitor_enabled": g.monitor_enabled,
                    "state": "online", "loss_pct": 0, "rtt_ms": 12.5,
                })).collect::<Vec<_>>(),
                "groups": cfg.groups.iter().map(|g| json!({
                    "name": g.name, "trigger": g.trigger.as_str(), "description": g.description,
                    "members": g.members.iter().map(|m| json!({
                        "gateway": m.gateway, "tier": m.tier, "weight": m.weight, "state": "online",
                    })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "default4": cfg.default4, "default6": cfg.default6,
                "default_via": {"inet": [], "inet6": []},
            }))
        }
    }

    async fn setup() -> (RoutingManager, Arc<Fake>) {
        let store = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        store.set_interface_role("eth0", Some("wan")).await.unwrap();
        let fake = Arc::new(Fake::default());
        let m = RoutingManager::with_applier(store, fake.clone(), None).with_actor("cli");
        (m, fake)
    }

    fn gw(name: &str) -> GatewayCommands {
        GatewayCommands::Add {
            name: name.into(),
            interface: "@wan".into(),
            family: None,
            address: Some("203.0.113.1".into()),
            monitor_ip: Some("9.9.9.9".into()),
            monitor_ips: None,
            reliability: routes::DEFAULT_MONITOR_RELIABILITY,
            interval: routes::DEFAULT_MONITOR_INTERVAL,
            down: routes::DEFAULT_MONITOR_DOWN,
            up: routes::DEFAULT_MONITOR_UP,
            monitor: true,
            loss_threshold: routes::DEFAULT_LOSS_THRESHOLD,
            latency_threshold: routes::DEFAULT_LATENCY_THRESHOLD,
            failback_delay: 0,
            failback_ramp: 0,
            description: None,
        }
    }

    fn radd(dest: &str, gateway: Option<&str>) -> RouteCommands {
        RouteCommands::Add {
            destination: dest.into(),
            gateway: gateway.map(Into::into),
            interface: None,
            metric: None,
            description: None,
            enabled: true,
        }
    }

    #[tokio::test]
    async fn gateway_add_list_delete_and_the_same_again() {
        let (m, fake) = setup().await;
        let out = run_gateway(&m, gw("WAN_GW")).await.unwrap();
        assert!(
            out.contains("gateway WAN_GW added on @wan (IPv4, 203.0.113.1); applied"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        let out = run_gateway(&m, gw("WAN_GW")).await.unwrap();
        assert!(
            out.contains("already exists") && out.contains("nothing changed"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        let out = run_gateway(
            &m,
            GatewayCommands::List {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["name"], "WAN_GW");
        assert_eq!(v[0]["monitor_ip"], "9.9.9.9");
        let out = run_gateway(
            &m,
            GatewayCommands::List {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            out.contains("WAN_GW") && out.contains("online") && out.contains("9.9.9.9"),
            "{out}"
        );
        let out = run_gateway(
            &m,
            GatewayCommands::Delete {
                name: "WAN_GW".into(),
            },
        )
        .await
        .unwrap();
        assert!(out.contains("gateway WAN_GW deleted"), "{out}");
        assert!(routes::load(m.store()).await.unwrap().gateways.is_empty());
    }

    #[tokio::test]
    async fn gateway_failures_say_what_is_wrong() {
        let (m, fake) = setup().await;
        let e = run_gateway(&m, gw("bad name"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("Invalid"), "{e}");
        let mut g = gw("WAN_GW");
        if let GatewayCommands::Add { reliability, .. } = &mut g {
            *reliability = 4;
        }
        let e = run_gateway(&m, g).await.unwrap_err().to_string();
        assert!(e.contains("reliability"), "{e}");
        let e = run_gateway(
            &m,
            GatewayCommands::Delete {
                name: "nothere".into(),
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("no gateway nothere") && e.contains("patronus gateway list"),
            "{e}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
        // the kernel refuses: undone, and said
        fake.fail.store(true, Ordering::SeqCst);
        let e = run_gateway(&m, gw("WAN_GW")).await.unwrap_err().to_string();
        assert!(e.contains("Nexthop"), "{e}");
        assert!(routes::load(m.store()).await.unwrap().gateways.is_empty());
    }

    #[tokio::test]
    async fn static_routes_add_list_delete() {
        let (m, fake) = setup().await;
        let e = run_route(&m, radd("10.20.0.0/16", None))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("give a gateway, an interface, or both"), "{e}");
        let e = run_route(&m, radd("10.20.0.0/16", Some("nogw")))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("an IP address or a gateway name"), "{e}");
        let e = run_route(&m, radd("0.0.0.0/0", Some("192.168.1.2")))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("Default gateway"), "{e}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
        let out = run_route(&m, radd("10.20.3.4/16", Some("192.168.1.2")))
            .await
            .unwrap();
        assert!(
            out.contains("route 1 added: 10.20.0.0/16 via 192.168.1.2; applied"),
            "{out}"
        );
        let out = run_route(&m, radd("10.20.0.0/16", Some("192.168.1.2")))
            .await
            .unwrap();
        assert!(
            out.contains("already exists") && out.contains("nothing changed"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        // same network and metric through another gateway: the store refuses
        let e = run_route(&m, radd("10.20.0.0/16", Some("192.168.1.3")))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("already exists"), "{e}");
        let out = run_route(
            &m,
            RouteCommands::List {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["id"], 1);
        assert_eq!(v[0]["destination"], "10.20.0.0/16");
        assert_eq!(v[0]["gateway"], "192.168.1.2");
        assert_eq!(v[0]["enabled"], true);
        let out = run_route(
            &m,
            RouteCommands::List {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            out.contains("10.20.0.0/16") && out.contains("192.168.1.2"),
            "{out}"
        );
        let out = run_route(&m, RouteCommands::Delete { id: 1 })
            .await
            .unwrap();
        assert!(out.contains("route 1 to 10.20.0.0/16 deleted"), "{out}");
        let e = run_route(&m, RouteCommands::Delete { id: 1 })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no static route 1") && e.contains("patronus route list"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn default_gateway_show_and_set() {
        let (m, fake) = setup().await;
        run_gateway(&m, gw("WAN_GW")).await.unwrap();
        let show = |o: &str| GatewayCommands::Default {
            action: DefaultCommands::Show { output: o.into() },
        };
        let out = run_gateway(&m, show("text")).await.unwrap();
        assert!(
            out.contains("IPv4: automatic") && out.contains("IPv6: automatic"),
            "{out}"
        );
        let set = |v4: Option<&str>, v6: Option<&str>| GatewayCommands::Default {
            action: DefaultCommands::Set {
                ipv4: v4.map(Into::into),
                ipv6: v6.map(Into::into),
            },
        };
        let out = run_gateway(&m, set(Some("WAN_GW"), None)).await.unwrap();
        assert!(out.contains("IPv4: automatic -> WAN_GW"), "{out}");
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = run_gateway(&m, set(Some("WAN_GW"), None)).await.unwrap();
        assert!(out.contains("nothing changed"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        let out = run_gateway(&m, show("json")).await.unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ipv4"], "WAN_GW");
        assert_eq!(v["ipv6"], Value::Null);
        let e = run_gateway(&m, set(Some("nothere"), None))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("there is no gateway or group nothere"), "{e}");
        let e = run_gateway(&m, set(None, Some("WAN_GW")))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("not an IPv6 gateway"), "{e}");
        // a gateway that is the default cannot be deleted; `automatic` frees it
        let out = run_gateway(&m, set(Some("Automatic"), None)).await.unwrap();
        assert!(out.contains("IPv4: WAN_GW -> automatic"), "{out}");
        assert_eq!(routes::load(m.store()).await.unwrap().default4, None);
    }

    fn gedit(name: &str) -> GatewayCommands {
        GatewayCommands::Edit {
            name: name.into(),
            interface: None,
            family: None,
            address: None,
            monitor_ip: None,
            monitor_ips: None,
            reliability: None,
            interval: None,
            down: None,
            up: None,
            monitor: None,
            loss_threshold: None,
            latency_threshold: None,
            failback_delay: None,
            failback_ramp: None,
            description: None,
        }
    }

    #[tokio::test]
    async fn gateway_edit_changes_only_what_is_asked_and_saves_it() {
        let (m, fake) = setup().await;
        let e = run_gateway(&m, gedit("NOPE"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no gateway NOPE") && e.contains("gateway list"),
            "{e}"
        );
        run_gateway(&m, gw("WAN_GW")).await.unwrap();
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        let mut c = gedit("WAN_GW");
        if let GatewayCommands::Edit {
            monitor_ip,
            interval,
            description,
            ..
        } = &mut c
        {
            *monitor_ip = Some("1.1.1.1".into());
            *interval = Some(5);
            *description = Some("main uplink".into());
        }
        let out = run_gateway(&m, c).await.unwrap();
        assert!(
            out.contains("gateway WAN_GW changed")
                && out.contains("monitor IP 9.9.9.9 -> 1.1.1.1")
                && out.contains("interval 1 -> 5")
                && out.contains("applied"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 2);
        // the store has the new values and kept the rest
        let g = routes::load(m.store()).await.unwrap().gateways.remove(0);
        assert_eq!(g.monitor_ip.unwrap().to_string(), "1.1.1.1");
        assert_eq!(g.monitor_interval, 5);
        assert_eq!(g.description.as_deref(), Some("main uplink"));
        assert_eq!(g.address.unwrap().to_string(), "203.0.113.1");
        assert_eq!(g.monitor_down, routes::DEFAULT_MONITOR_DOWN);
        // an empty value clears a text option
        let mut c = gedit("WAN_GW");
        if let GatewayCommands::Edit { description, .. } = &mut c {
            *description = Some(String::new());
        }
        run_gateway(&m, c).await.unwrap();
        assert!(routes::load(m.store()).await.unwrap().gateways[0]
            .description
            .is_none());
        // the same again is said, not applied
        let before = fake.runs.load(Ordering::SeqCst);
        let out = run_gateway(&m, gedit("WAN_GW")).await.unwrap();
        assert!(out.contains("already as asked"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), before);
        // a bad value is refused with the allowed range, nothing is kept
        let mut c = gedit("WAN_GW");
        if let GatewayCommands::Edit { interval, .. } = &mut c {
            *interval = Some(0);
        }
        let e = run_gateway(&m, c).await.unwrap_err().to_string();
        assert!(e.contains("monitor interval"), "{e}");
        assert_eq!(
            routes::load(m.store()).await.unwrap().gateways[0].monitor_interval,
            5
        );
        // a refused apply is undone
        fake.fail.store(true, Ordering::SeqCst);
        let mut c = gedit("WAN_GW");
        if let GatewayCommands::Edit { interval, .. } = &mut c {
            *interval = Some(9);
        }
        assert!(run_gateway(&m, c).await.is_err());
        assert_eq!(
            routes::load(m.store()).await.unwrap().gateways[0].monitor_interval,
            5
        );
    }

    #[tokio::test]
    async fn route_edit_changes_the_stored_route() {
        let (m, fake) = setup().await;
        let redit = |id: i64| RouteCommands::Edit {
            id,
            destination: None,
            gateway: None,
            interface: None,
            metric: None,
            no_metric: false,
            description: None,
            enabled: None,
        };
        let e = run_route(&m, redit(7)).await.unwrap_err().to_string();
        assert!(
            e.contains("no static route 7") && e.contains("route list"),
            "{e}"
        );
        run_route(&m, radd("10.20.0.0/16", Some("192.168.77.2")))
            .await
            .unwrap();
        let runs = fake.runs.load(Ordering::SeqCst);
        let mut c = redit(1);
        if let RouteCommands::Edit {
            gateway,
            metric,
            enabled,
            ..
        } = &mut c
        {
            *gateway = Some("192.168.77.3".into());
            *metric = Some(20);
            *enabled = Some(false);
        }
        let out = run_route(&m, c).await.unwrap();
        assert!(
            out.contains("route 1 changed")
                && out.contains("gateway 192.168.77.2 -> 192.168.77.3")
                && out.contains("metric - -> 20")
                && out.contains("enabled true -> false"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs + 1);
        let r = routes::load(m.store()).await.unwrap().routes.remove(0);
        assert_eq!(r.gateway.as_deref(), Some("192.168.77.3"));
        assert_eq!(r.metric, Some(20));
        assert!(!r.enabled);
        assert_eq!(r.destination.to_string(), "10.20.0.0/16");
        // remove the metric again
        let mut c = redit(1);
        if let RouteCommands::Edit { no_metric, .. } = &mut c {
            *no_metric = true;
        }
        run_route(&m, c).await.unwrap();
        assert_eq!(
            routes::load(m.store()).await.unwrap().routes[0].metric,
            None
        );
        // the same again: said, not applied
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = run_route(&m, redit(1)).await.unwrap();
        assert!(out.contains("already as asked"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        // a bad destination fails and keeps the route
        let mut c = redit(1);
        if let RouteCommands::Edit { destination, .. } = &mut c {
            *destination = Some("nonsense".into());
        }
        let e = run_route(&m, c).await.unwrap_err().to_string();
        assert!(e.contains("destination"), "{e}");
        assert_eq!(
            routes::load(m.store()).await.unwrap().routes[0]
                .destination
                .to_string(),
            "10.20.0.0/16"
        );
    }

    #[cfg(not(feature = "multiwan"))]
    #[tokio::test]
    async fn gateway_groups_are_refused_plainly_without_multiwan() {
        let (m, _fake) = setup().await;
        run_gateway(&m, gw("WAN_GW")).await.unwrap();
        let e = group(
            &m,
            GroupCommands::Add {
                name: "FAILOVER".into(),
                members: "WAN_GW:1".into(),
                trigger: routes::DEFAULT_TRIGGER.into(),
                description: None,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("not built into this Patronus"), "{e}");
        assert!(routes::load(m.store()).await.unwrap().groups.is_empty());
    }

    #[cfg(feature = "multiwan")]
    #[tokio::test]
    async fn gateway_groups_add_edit_list_delete() {
        let (m, fake) = setup().await;
        run_gateway(&m, gw("WAN_GW")).await.unwrap();
        let mut other = gw("BACKUP_GW");
        if let GatewayCommands::Add {
            address,
            monitor_ip,
            ..
        } = &mut other
        {
            *address = Some("198.51.100.1".into());
            *monitor_ip = Some("8.8.8.8".into());
        }
        run_gateway(&m, other).await.unwrap();
        let gadd = |members: &str| GroupCommands::Add {
            name: "FAILOVER".into(),
            members: members.into(),
            trigger: routes::DEFAULT_TRIGGER.into(),
            description: None,
        };
        let e = group(&m, gadd("NOPE:1")).await.unwrap_err().to_string();
        assert!(e.contains("there is no gateway NOPE"), "{e}");
        let e = group(&m, gadd("WAN_GW:9")).await.unwrap_err().to_string();
        assert!(e.contains("tier"), "{e}");
        assert!(routes::load(m.store()).await.unwrap().groups.is_empty());
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = group(&m, gadd("WAN_GW:1, BACKUP_GW:2")).await.unwrap();
        assert!(
            out.contains(
                "gateway group FAILOVER added: WAN_GW:1:1, BACKUP_GW:2:1 (trigger down); applied"
            ),
            "{out}"
        );
        assert!(fake.runs.load(Ordering::SeqCst) > runs);
        let cfg = routes::load(m.store()).await.unwrap();
        assert_eq!(cfg.groups[0].members.len(), 2);
        // the same again
        let runs = fake.runs.load(Ordering::SeqCst);
        let out = group(&m, gadd("WAN_GW:1, BACKUP_GW:2")).await.unwrap();
        assert!(out.contains("already exists"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), runs);
        // edit
        let gedit = |trigger: Option<&str>, members: Option<&str>| GroupCommands::Edit {
            name: "FAILOVER".into(),
            members: members.map(Into::into),
            trigger: trigger.map(Into::into),
            description: None,
        };
        let out = group(&m, gedit(Some("loss"), Some("WAN_GW:1:3,BACKUP_GW:1")))
            .await
            .unwrap();
        assert!(
            out.contains("trigger down -> loss") && out.contains("members"),
            "{out}"
        );
        let g = routes::load(m.store()).await.unwrap().groups.remove(0);
        assert_eq!(g.trigger.as_str(), "loss");
        let member = |n: &str| g.members.iter().find(|m| m.gateway == n).unwrap().clone();
        assert_eq!(member("WAN_GW").weight, 3);
        assert_eq!(member("BACKUP_GW").tier, 1);
        let out = group(&m, gedit(None, None)).await.unwrap();
        assert!(out.contains("already as asked"), "{out}");
        let e = group(&m, gedit(Some("sometimes"), None))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("down, loss, latency, loss_latency"), "{e}");
        // list
        let out = group(
            &m,
            GroupCommands::List {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["name"], "FAILOVER");
        assert_eq!(v[0]["trigger"], "loss");
        let out = group(
            &m,
            GroupCommands::List {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            out.contains("FAILOVER") && out.contains("WAN_GW:1:3"),
            "{out}"
        );
        // unknown names
        let e = group(
            &m,
            GroupCommands::Edit {
                name: "NOPE".into(),
                members: None,
                trigger: None,
                description: None,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("no gateway group NOPE") && e.contains("route group list"),
            "{e}"
        );
        let e = group(
            &m,
            GroupCommands::Delete {
                name: "NOPE".into(),
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("no gateway group NOPE"), "{e}");
        // delete: gone from the store, gateways stay
        let out = group(
            &m,
            GroupCommands::Delete {
                name: "FAILOVER".into(),
            },
        )
        .await
        .unwrap();
        assert!(out.contains("gateway group FAILOVER deleted"), "{out}");
        let cfg = routes::load(m.store()).await.unwrap();
        assert!(cfg.groups.is_empty());
        assert_eq!(cfg.gateways.len(), 2);
    }

    #[test]
    fn the_trigger_words_are_one_list() {
        for t in routes::TRIGGERS {
            assert_eq!(routes::Trigger::parse(t).unwrap().as_str(), *t);
        }
        assert_eq!(
            routes::Trigger::parse("").unwrap().as_str(),
            routes::DEFAULT_TRIGGER
        );
    }
}
