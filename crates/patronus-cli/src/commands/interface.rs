//! `patronus interface list|set|up|down`: the Interfaces page from the command line.
//!
//! No logic of its own: it drives `patronus_network::interfaces_admin::InterfacesManager`, the
//! same code the web page uses (validation, the anti-lockout check, config history, apply, undo
//! when the apply fails). The anti-lockout check knows which port you are using when you are
//! connected over SSH (`$SSH_CONNECTION`).

use super::apply::open_store;
use super::fwrules::OUTPUT_JSON;
use crate::areas::interface::{InterfaceCommands, InterfaceSet, InterfaceSwitch};
use patronus_config::ApplyReport;
use patronus_network::interfaces_admin::{InterfaceUpdate, InterfacesManager, LOCKOUT};
use patronus_network::netconf::NetConfig;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// The address of the person at the other end of an SSH session, if this is one.
fn ssh_client() -> Option<IpAddr> {
    std::env::var("SSH_CONNECTION")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn explain(e: anyhow::Error) -> anyhow::Error {
    let m = e.to_string();
    if m.starts_with(LOCKOUT) {
        anyhow::anyhow!("{m}\nNothing was changed. Add --force if you are sure.")
    } else if m.contains("no such interface") {
        anyhow::anyhow!("{m}. See `patronus interface list` for the port names")
    } else if m.starts_with("failed to apply") {
        anyhow::anyhow!(
            "{m}\nNothing was changed: the previous settings were put back. Fix the settings and run the command again"
        )
    } else {
        e
    }
}

fn said(rep: &ApplyReport) {
    for w in &rep.warnings {
        eprintln!("warning: {w}");
    }
}

fn changes(old: &serde_json::Value, new: &serde_json::Value) -> Vec<String> {
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else {
        return Vec::new();
    };
    n.iter()
        .filter(|(k, _)| !matches!(k.as_str(), "force" | "repin"))
        .filter(|(k, v)| o.get(*k) != Some(v))
        .map(|(k, v)| {
            let was = o.get(k).cloned().unwrap_or_default();
            format!("{k}: {was} -> {v}")
        })
        .collect()
}

pub async fn run(action: InterfaceCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = Arc::new(open_store(db.as_deref()).await?);
    let firewall: Arc<dyn patronus_config::Applier> = Arc::new(patronus_config::DryGuard(
        Arc::new(patronus_firewall::FirewallApplier),
    ));
    let mgr = InterfacesManager::system(store.clone(), firewall).with_actor("cli");
    match action {
        InterfaceCommands::List { output } => list(&mgr, &output).await,
        InterfaceCommands::Set(s) => set(&mgr, &store, s).await,
        InterfaceCommands::Up(s) => switch(&mgr, &store, s, true).await,
        InterfaceCommands::Down(s) => switch(&mgr, &store, s, false).await,
    }
}

async fn list(mgr: &InterfacesManager, output: &str) -> anyhow::Result<()> {
    let v = mgr.overview(ssh_client()).await?;
    let devices = v["devices"].as_array().cloned().unwrap_or_default();
    if output == OUTPUT_JSON {
        println!("{}", serde_json::to_string_pretty(&devices)?);
        return Ok(());
    }
    if devices.is_empty() {
        println!("No network ports found.");
        return Ok(());
    }
    println!(
        "{:<12} {:<10} {:<6} {:<8} {:<10} ADDRESSES",
        "NAME", "TYPE", "STATE", "ROLE", "IPV4"
    );
    for d in &devices {
        let s = |k: &str| d[k].as_str().unwrap_or("").to_string();
        let role = d["config"]["role"].as_str().unwrap_or("-");
        let mode = d["config"]["ipv4_mode"].as_str().unwrap_or("-");
        let addrs: Vec<String> = d["addresses"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x["address"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let state = if d["up"].as_bool().unwrap_or(false) {
            "up"
        } else {
            "down"
        };
        println!(
            "{:<12} {:<10} {:<6} {:<8} {:<10} {}",
            s("name"),
            s("kind"),
            state,
            role,
            mode,
            if addrs.is_empty() {
                "none".to_string()
            } else {
                addrs.join(", ")
            }
        );
    }
    if let Some(m) = v["missing"].as_array().filter(|m| !m.is_empty()) {
        let names: Vec<&str> = m.iter().filter_map(|x| x.as_str()).collect();
        println!(
            "Set up but not present: {} (card missing or link not created yet)",
            names.join(", ")
        );
    }
    Ok(())
}

async fn set(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    s: InterfaceSet,
) -> anyhow::Result<()> {
    let cfg = NetConfig::load(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let existing = cfg.iface(&s.name).cloned();
    let mut u = existing
        .as_ref()
        .map(InterfaceUpdate::from_config)
        .unwrap_or_default();
    if existing.is_none() {
        // a port that has no row yet: the web form starts from "enabled, not managed"
        u.enabled = None;
    }
    let before = serde_json::to_value(&u)?;
    if let Some(r) = s.role {
        u.role = Some(r).filter(|r| !r.trim().is_empty());
    }
    if let Some(m) = s.ipv4_mode {
        u.ipv4_mode = m;
    }
    if !s.ipv4.is_empty() {
        u.ipv4 = s.ipv4;
    }
    if let Some(g) = s.gateway4 {
        u.gateway4 = Some(g);
    }
    if let Some(m) = s.ipv6_mode {
        u.ipv6_mode = m;
    }
    if !s.ipv6.is_empty() {
        u.ipv6 = s.ipv6;
    }
    if let Some(g) = s.gateway6 {
        u.gateway6 = Some(g);
    }
    if !s.pd_downstream.is_empty() {
        u.pd_downstream = s.pd_downstream;
    }
    if let Some(m) = s.mtu {
        u.mtu = Some(m);
    }
    if let Some(m) = s.mac {
        u.mac = Some(m);
    }
    if let Some(d) = s.description {
        u.description = Some(d);
    }
    if let Some(m) = s.metric {
        u.metric = Some(m);
    }
    if let Some(r) = s.reply_to {
        u.reply_to = Some(r == "on");
    }
    if let Some(d) = s.dhcp6_duid {
        u.dhcp6_duid = Some(d);
    }
    if let Some(i) = s.dhcp6_iaid {
        u.dhcp6_iaid = Some(i);
    }
    u.repin = s.repin;
    u.force = s.force;
    let after = serde_json::to_value(&u)?;
    let diff = changes(&before, &after);
    if existing.is_some() && diff.is_empty() && !s.repin {
        println!("{} already has these settings: nothing changed", s.name);
        return Ok(());
    }
    let rep = mgr
        .update_interface(&s.name, u, ssh_client())
        .await
        .map_err(explain)?;
    println!("{} changed and applied:", s.name);
    if existing.is_none() {
        println!("  new port settings stored");
    }
    for c in diff {
        println!("  {c}");
    }
    if s.repin {
        println!("  card recorded for this name");
    }
    said(&rep);
    Ok(())
}

async fn switch(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    s: InterfaceSwitch,
    on: bool,
) -> anyhow::Result<()> {
    let cfg = NetConfig::load(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let word = if on { "on" } else { "off" };
    let stored_same = cfg.iface(&s.name).is_some_and(|i| i.enabled == on);
    if stored_same {
        let live = mgr
            .list_template()
            .await?
            .into_iter()
            .find(|i| i.name == s.name)
            .map(|i| i.enabled);
        if live == Some(on) {
            println!("{} is already switched {word}: nothing changed", s.name);
            return Ok(());
        }
    }
    let rep = mgr
        .set_enabled(&s.name, on, ssh_client(), s.force)
        .await
        .map_err(explain)?;
    println!("{} switched {word} and applied", s.name);
    said(&rep);
    Ok(())
}
