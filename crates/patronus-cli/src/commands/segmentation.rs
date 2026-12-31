//! `patronus segmentation`: device groups from the command line. The same code path as the web page
//! "Device groups" and `/api/segmentation*` (`patronus_network::seg_ops` on `LanOps`): every change is
//! validated, saved, applied (L2 isolation, DHCP reservations, firewall, Wi-Fi) and undone when the apply
//! fails. Validation, defaults and allowed values live in `patronus_config::seg`, `seg_wifi`,
//! `patronus_network::seg_dns` and `patronus_firewall::seg_time`; nothing is re-implemented here.
//!
//! Secrets (Wi-Fi passphrases, enrolment secrets) are never taken as an argument; a new one is printed once
//! when it is made, an old one only with `--show` (and a line in the audit log).

use super::apply::open_store;
use super::netout;
use crate::areas::segmentation::*;
use patronus_config::seg::{self, GroupInput};
use patronus_config::ConfigStore;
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

/// Say what to do next: an unknown id points at the list, a bad value says nothing was changed.
fn explain(e: anyhow::Error, list: &str) -> anyhow::Error {
    let m = e.to_string();
    if m.contains("Invalid") && !m.contains("already exists") {
        anyhow::anyhow!(
            "{m}\nNothing was changed. See `--help` of the command for the allowed values"
        )
    } else if m.contains("already exists") {
        anyhow::anyhow!("{m}. Nothing was changed; pick another name or change the existing one")
    } else if m.starts_with("no ") || m.contains("not found") || m.contains(": no ") {
        anyhow::anyhow!("{m}; see `patronus segmentation {list}` for the ids and names")
    } else if m.starts_with("failed to apply") || m.contains("apply") {
        anyhow::anyhow!("{m}\nNothing was changed: the previous settings were put back")
    } else {
        e
    }
}

fn dash(s: &Option<String>) -> String {
    s.clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".into())
}

fn yes(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn json_or(output: &str, v: &impl serde::Serialize) -> anyhow::Result<Option<String>> {
    if netout::is_json(output) {
        return Ok(Some(netout::to_text(&serde_json::to_value(v)?)?));
    }
    Ok(None)
}

fn segment_mark(v: Option<&str>) -> String {
    v.filter(|s| !s.is_empty()).unwrap_or("-").to_string()
}

pub async fn run(action: SegCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let ops = ops(store);
    let text = dispatch(&ops, action).await?;
    print!("{text}");
    Ok(())
}

/// Run one command against a change step (the real one, or one with fake appliers in the tests); the
/// text it prints is returned.
pub async fn dispatch(ops: &LanOps, action: SegCommands) -> anyhow::Result<String> {
    match action {
        SegCommands::Show { output } => show(ops, &output).await,
        SegCommands::Preview { output } => preview(ops, &output).await,
        SegCommands::Segment { action } => segment(ops, action).await,
        SegCommands::Group { action } => group(ops, action).await,
        SegCommands::Link { action } => link(ops, action).await,
        SegCommands::Service { action } => service(ops, action).await,
        SegCommands::Device { action } => device(ops, action).await,
        #[cfg(feature = "dns-server")]
        SegCommands::Dns { action } => dns::run(ops, action).await,
        SegCommands::Time { action } => time::run(ops, action).await,
        #[cfg(feature = "wifi-ap")]
        SegCommands::Wifi { action } => wifi::run(ops, action).await,
    }
}

async fn show(ops: &LanOps, output: &str) -> anyhow::Result<String> {
    let v = ops.seg_overview().await?;
    if netout::is_json(output) {
        return netout::to_text(&v);
    }
    let mut out = String::new();
    crate::outln!(out, "Networks (isolation is off until you switch it on):");
    for s in v["segments"].as_array().into_iter().flatten() {
        crate::outln!(
            out,
            "  {:<12} isolation {:<3}  ports {}  subnets {}",
            s["segment"].as_str().unwrap_or(""),
            if s["enabled"].as_bool().unwrap_or(false) {
                "on"
            } else {
                "off"
            },
            join(&s["interfaces"]),
            join(&s["subnets"]),
        );
    }
    let count = |k: &str| v[k].as_array().map_or(0, |a| a.len());
    crate::outln!(
        out,
        "{} groups, {} devices, {} links, {} services; {} devices are enforced now",
        count("groups"),
        count("devices"),
        count("links"),
        count("services"),
        v["enforced_devices"]
    );
    for w in v["warnings"].as_array().into_iter().flatten() {
        crate::outln!(out, "warning: {}", w.as_str().unwrap_or(""));
    }
    crate::outln!(
        out,
        "See `patronus segmentation group list`, `device list`, `link list` and `service list` for the details."
    );
    Ok(out)
}

fn join(v: &Value) -> String {
    let l: Vec<&str> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if l.is_empty() {
        "-".into()
    } else {
        l.join(",")
    }
}

async fn preview(ops: &LanOps, output: &str) -> anyhow::Result<String> {
    let v = ops.seg_preview().await?;
    if netout::is_json(output) {
        return netout::to_text(&v);
    }
    let mut out = String::new();
    if v["active"].as_bool() != Some(true) {
        crate::outln!(
            out,
            "# isolation is off on every network: no rules would be loaded"
        );
    }
    out.push_str(v["script"].as_str().unwrap_or(""));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    for w in v["warnings"].as_array().into_iter().flatten() {
        crate::outln!(out, "# warning: {}", w.as_str().unwrap_or(""));
    }
    Ok(out)
}

async fn segment(ops: &LanOps, action: SegmentCommands) -> anyhow::Result<String> {
    let SegmentCommands::Set {
        segment: name,
        enabled: on,
        no_adopt,
    } = action;
    let adopt = on && !no_adopt;
    let name = seg::check_segment(&name)
        .map_err(mapped)
        .map_err(|e| explain(e, "show"))?;
    let now = seg::list_segments(ops.store())
        .await
        .map_err(mapped)?
        .into_iter()
        .find(|s| s.segment == name)
        .is_some_and(|s| s.enabled);
    if now == on {
        return Ok(format!(
            "isolation is already {} on {name}\n",
            if on { "on" } else { "off" }
        ));
    }
    let r = ops
        .seg_segment_set(&name, on, adopt)
        .await
        .map_err(|e| explain(e, "show"))?;
    let mut out = String::new();
    crate::outln!(
        out,
        "isolation is now {} on {name}",
        if on { "on" } else { "off" }
    );
    if let Some(a) = r["adoption"].as_object() {
        let n = |k: &str| a.get(k).and_then(Value::as_array).map_or(0, |v| v.len());
        crate::outln!(
            out,
            "{} devices on {name} were put into the group home, {} were skipped",
            n("adopted"),
            n("skipped")
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// groups
// ---------------------------------------------------------------------------

fn input_of(g: &seg::Group) -> GroupInput {
    GroupInput {
        name: g.name.clone(),
        description: g.description.clone(),
        intra: g.intra,
        internet: g.internet.clone(),
        quarantine: g.quarantine,
    }
}

async fn group(ops: &LanOps, action: GroupCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        GroupCommands::List { output } => {
            let l = seg::list_groups(ops.store()).await.map_err(mapped)?;
            if let Some(j) = json_or(&output, &l)? {
                return Ok(j);
            }
            crate::outln!(
                out,
                "{:<4} {:<16} {:<8} {:<9} {:<11} {:<8} description",
                "id",
                "name",
                "devices",
                "internet",
                "talk-to-self",
                "isolated"
            );
            for g in &l {
                crate::outln!(
                    out,
                    "{:<4} {:<16} {:<8} {:<9} {:<12} {:<8} {}{}",
                    g.id,
                    g.name,
                    g.members,
                    g.internet,
                    yes(g.intra),
                    yes(g.quarantine),
                    dash(&g.description),
                    if g.builtin { "  (built in)" } else { "" }
                );
            }
        }
        GroupCommands::Add {
            name,
            description,
            intra,
            internet,
            quarantine,
        } => {
            let id = ops
                .seg_group_save(
                    None,
                    GroupInput {
                        name: name.clone(),
                        description,
                        intra,
                        internet,
                        quarantine,
                    },
                )
                .await
                .map_err(|e| explain(e, "group list"))?;
            crate::outln!(out, "added group {name} (id {id})");
        }
        GroupCommands::Edit {
            id,
            name,
            description,
            intra,
            internet,
            quarantine,
        } => {
            let old = seg::get_group(ops.store(), id)
                .await
                .map_err(mapped)?
                .ok_or_else(|| explain(anyhow::anyhow!("no group {id}"), "group list"))?;
            let mut new = input_of(&old);
            if let Some(v) = name {
                new.name = v;
            }
            if let Some(v) = description {
                new.description = Some(v).filter(|v| !v.is_empty());
            }
            if let Some(v) = intra {
                new.intra = v;
            }
            if let Some(v) = internet {
                new.internet = v;
            }
            if let Some(v) = quarantine {
                new.quarantine = v;
            }
            let changes = [
                ("name", old.name.clone(), new.name.clone()),
                (
                    "description",
                    dash(&old.description),
                    dash(&new.description),
                ),
                (
                    "talk to each other",
                    yes(old.intra).into(),
                    yes(new.intra).into(),
                ),
                ("internet", old.internet.clone(), new.internet.clone()),
                (
                    "isolated",
                    yes(old.quarantine).into(),
                    yes(new.quarantine).into(),
                ),
            ];
            let said = changed(&changes);
            if said.is_empty() {
                return Ok(format!(
                    "group {id} ({}) already has these settings\n",
                    old.name
                ));
            }
            ops.seg_group_save(Some(id), new)
                .await
                .map_err(|e| explain(e, "group list"))?;
            crate::outln!(out, "changed group {id} ({}): {said}", old.name);
        }
        GroupCommands::Delete { id } => {
            let old = seg::get_group(ops.store(), id)
                .await
                .map_err(mapped)?
                .ok_or_else(|| explain(anyhow::anyhow!("no group {id}"), "group list"))?;
            ops.seg_group_delete(id)
                .await
                .map_err(|e| explain(e, "group list"))?;
            crate::outln!(out, "deleted group {} (id {id})", old.name);
        }
    }
    Ok(out)
}

/// `name old -> new, ...` for what differs.
fn changed(rows: &[(&str, String, String)]) -> String {
    rows.iter()
        .filter(|(_, a, b)| a != b)
        .map(|(what, a, b)| format!("{what} {a} -> {b}"))
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------
// links and services
// ---------------------------------------------------------------------------

async fn link(ops: &LanOps, action: LinkCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        LinkCommands::List { output } => {
            let l = seg::list_links(ops.store()).await.map_err(mapped)?;
            if let Some(j) = json_or(&output, &l)? {
                return Ok(j);
            }
            if l.is_empty() {
                crate::outln!(
                    out,
                    "no links (add one with `patronus segmentation link add GROUP GROUP`)"
                );
            }
            for k in &l {
                crate::outln!(out, "{:<4} {} <-> {}", k.id, k.a, k.b);
            }
        }
        LinkCommands::Add { a, b } => {
            let have = seg::list_links(ops.store()).await.map_err(mapped)?;
            if have
                .iter()
                .any(|k| (k.a == a && k.b == b) || (k.a == b && k.b == a))
            {
                return Ok(format!("{a} and {b} are already linked\n"));
            }
            let id = ops
                .seg_link_add(&a, &b)
                .await
                .map_err(|e| explain(e, "group list"))?;
            crate::outln!(out, "linked {a} and {b} (id {id})");
        }
        LinkCommands::Delete { id } => {
            ops.seg_link_delete(id)
                .await
                .map_err(|e| explain(e, "link list"))?;
            crate::outln!(out, "deleted link {id}");
        }
    }
    Ok(out)
}

async fn service(ops: &LanOps, action: ServiceCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        ServiceCommands::List { output } => {
            let l = seg::list_services(ops.store()).await.map_err(mapped)?;
            if let Some(j) = json_or(&output, &l)? {
                return Ok(j);
            }
            if l.is_empty() {
                crate::outln!(
                    out,
                    "no services (add one with `patronus segmentation service add`)"
                );
            }
            for s in &l {
                crate::outln!(
                    out,
                    "{:<4} {:<16} {}:{} -> {}:{}  {} {}  {}",
                    s.id,
                    s.name,
                    s.src_kind,
                    s.src,
                    s.dst_kind,
                    s.dst,
                    s.proto,
                    s.ports,
                    if s.enabled { "on" } else { "off" }
                );
            }
        }
        ServiceCommands::Add {
            name,
            from,
            to,
            proto,
            ports,
            enabled,
        } => {
            let id = ops
                .seg_service_add(seg::ServiceInput {
                    name: name.clone(),
                    src: from,
                    dst: to,
                    proto,
                    ports,
                    schedule: None,
                    enabled,
                })
                .await
                .map_err(|e| explain(e, "show"))?;
            crate::outln!(out, "added service {name} (id {id})");
        }
        ServiceCommands::Delete { id } => {
            ops.seg_service_delete(id)
                .await
                .map_err(|e| explain(e, "service list"))?;
            crate::outln!(out, "deleted service {id}");
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// devices
// ---------------------------------------------------------------------------

async fn device(ops: &LanOps, action: DeviceCommands) -> anyhow::Result<String> {
    let mut out = String::new();
    match action {
        DeviceCommands::List { output } => {
            let l = seg::list_devices(ops.store()).await.map_err(mapped)?;
            if let Some(j) = json_or(&output, &l)? {
                return Ok(j);
            }
            if l.is_empty() {
                crate::outln!(
                    out,
                    "no devices (add one with `patronus segmentation device add`)"
                );
            }
            for d in &l {
                crate::outln!(
                    out,
                    "{:<4} {:<16} {:<17} {:<14} {:<8} {:<8} {:<15} {}",
                    d.id,
                    d.name,
                    segment_mark(d.mac.as_deref()),
                    d.group,
                    d.kind,
                    d.state,
                    segment_mark(d.ip4.as_deref()),
                    d.segment
                );
            }
        }
        DeviceCommands::Add {
            name,
            mac,
            group,
            kind,
            segment,
            ip4,
            note,
        } => {
            let d = ops
                .seg_device_create(seg::DeviceInput {
                    name,
                    mac,
                    group: Some(group),
                    kind: Some(kind),
                    segment: Some(segment),
                    ip4,
                    note,
                })
                .await
                .map_err(|e| explain(e, "group list"))?;
            crate::outln!(
                out,
                "added device {} (id {}) to group {}: {}, address {}",
                d.name,
                d.id,
                d.group,
                d.state,
                segment_mark(d.ip4.as_deref())
            );
        }
        DeviceCommands::Edit {
            id,
            name,
            group,
            note,
        } => {
            let old = seg::get_device(ops.store(), id)
                .await
                .map_err(mapped)?
                .ok_or_else(|| explain(anyhow::anyhow!("no device {id}"), "device list"))?;
            let new_note = note
                .clone()
                .unwrap_or_else(|| old.note.clone().unwrap_or_default());
            let rows = [
                (
                    "name",
                    old.name.clone(),
                    name.clone().unwrap_or_else(|| old.name.clone()),
                ),
                (
                    "group",
                    old.group.clone(),
                    group.clone().unwrap_or_else(|| old.group.clone()),
                ),
                ("note", old.note.clone().unwrap_or_default(), new_note),
            ];
            let said = changed(&rows);
            if said.is_empty() {
                return Ok(format!(
                    "device {id} ({}) already has these settings\n",
                    old.name
                ));
            }
            ops.seg_device_update(id, name, group, note)
                .await
                .map_err(|e| explain(e, "device list"))?;
            crate::outln!(out, "changed device {id} ({}): {said}", old.name);
        }
        DeviceCommands::Revoke { id } => {
            let old = seg::get_device(ops.store(), id)
                .await
                .map_err(mapped)?
                .ok_or_else(|| explain(anyhow::anyhow!("no device {id}"), "device list"))?;
            if old.state == "revoked" {
                return Ok(format!(
                    "device {} (id {id}) is already revoked\n",
                    old.name
                ));
            }
            ops.seg_device_revoke(id)
                .await
                .map_err(|e| explain(e, "device list"))?;
            crate::outln!(out, "revoked device {} (id {id}): it is cut off", old.name);
        }
        DeviceCommands::Delete { id } => {
            let old = seg::get_device(ops.store(), id)
                .await
                .map_err(mapped)?
                .ok_or_else(|| explain(anyhow::anyhow!("no device {id}"), "device list"))?;
            ops.seg_device_delete(id)
                .await
                .map_err(|e| explain(e, "device list"))?;
            crate::outln!(out, "deleted device {} (id {id})", old.name);
        }
        DeviceCommands::Discovered { output } => {
            let v = ops.seg_discovered().await?;
            if netout::is_json(&output) {
                return netout::to_text(&v);
            }
            let l = v.as_array().cloned().unwrap_or_default();
            if l.is_empty() {
                crate::outln!(out, "no new hosts on the network");
            }
            for h in &l {
                crate::outln!(
                    out,
                    "{:<17} {:<15} {:<12} {}",
                    h["mac"].as_str().unwrap_or(""),
                    h["ip"].as_str().unwrap_or(""),
                    h["segment"].as_str().unwrap_or(""),
                    h["hostname"].as_str().unwrap_or("-")
                );
            }
        }
        DeviceCommands::Adopt {
            mac,
            name,
            group,
            segment,
        } => {
            let norm = seg::norm_mac(&mac).map_err(|e| explain(mapped(e), "device discovered"))?;
            if let Some(d) = seg::device_by_mac(ops.store(), &norm)
                .await
                .map_err(mapped)?
            {
                if d.state != "revoked" {
                    return Ok(format!(
                        "{norm} is already the device {} (id {})\n",
                        d.name, d.id
                    ));
                }
            }
            let d = ops
                .seg_adopt_host(&mac, name, Some(group), segment)
                .await
                .map_err(|e| explain(e, "device discovered"))?;
            crate::outln!(
                out,
                "adopted {} as device {} (id {}) in group {}",
                norm,
                d.name,
                d.id,
                d.group
            );
        }
        DeviceCommands::Bonus { id, minutes } => {
            ops.seg_time_bonus(id, minutes)
                .await
                .map_err(|e| explain(e, "device list"))?;
            crate::outln!(out, "gave device {id} {minutes} more minutes today");
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// DNS policies
// ---------------------------------------------------------------------------

#[cfg(feature = "dns-server")]
mod dns {
    use super::*;
    use patronus_network::seg_dns::{self, LogQuery, PolicyInput, RuleInput};

    fn input(a: DnsPolicyArgs) -> PolicyInput {
        PolicyInput {
            name: a.name,
            description: a.description,
            block_mode: a.block_mode,
            blocklist_urls: a.blocklist_urls,
            family: a.family,
            log_queries: a.log_queries,
            log_retention_days: a.log_retention_days,
            inherit_global: None,
            lists_mode: a.lists_mode,
            use_allow: a.use_allow,
            lists: a.lists,
        }
    }

    pub async fn run(ops: &LanOps, action: DnsCommands) -> anyhow::Result<String> {
        let mut out = String::new();
        match action {
            DnsCommands::Policy { action } => match action {
                DnsPolicyCommands::List { output } => {
                    let v = ops.seg_dns_overview().await?;
                    if netout::is_json(&output) {
                        return netout::to_text(&v);
                    }
                    for p in v["policies"].as_array().into_iter().flatten() {
                        crate::outln!(
                            out,
                            "{:<4} {:<14} block {:<8} family {:<3} log {:<3}  groups {}  devices {}{}",
                            p["id"],
                            p["name"].as_str().unwrap_or(""),
                            p["block_mode"].as_str().unwrap_or(""),
                            yes(p["family"].as_bool().unwrap_or(false)),
                            yes(p["log_queries"].as_bool().unwrap_or(false)),
                            join(&p["groups"]),
                            join(&p["devices"]),
                            if p["builtin"].as_bool() == Some(true) { "  (built in)" } else { "" }
                        );
                        for r in p["rules"].as_array().into_iter().flatten() {
                            crate::outln!(
                                out,
                                "       rule {:<4} {:<8} {} {}",
                                r["id"],
                                r["action"].as_str().unwrap_or(""),
                                r["domain"].as_str().unwrap_or(""),
                                r["address"].as_str().unwrap_or("")
                            );
                        }
                    }
                }
                DnsPolicyCommands::Add(a) => {
                    let name = a.name.clone().unwrap_or_default();
                    let id = ops
                        .seg_dns_save_policy(None, input(a))
                        .await
                        .map_err(|e| explain(e, "dns policy list"))?;
                    crate::outln!(out, "added DNS policy {name} (id {id})");
                }
                DnsPolicyCommands::Edit { id, args } => {
                    let old = seg_dns::get_policy(ops.store(), id)
                        .await
                        .map_err(mapped)?
                        .ok_or_else(|| {
                            explain(
                                anyhow::anyhow!("DNS policy {id} not found"),
                                "dns policy list",
                            )
                        })?;
                    ops.seg_dns_save_policy(Some(id), input(args))
                        .await
                        .map_err(|e| explain(e, "dns policy list"))?;
                    crate::outln!(out, "changed DNS policy {id} ({})", old.name);
                }
                DnsPolicyCommands::Delete { id } => {
                    ops.seg_dns_delete_policy(id)
                        .await
                        .map_err(|e| explain(e, "dns policy list"))?;
                    crate::outln!(out, "deleted DNS policy {id}");
                }
            },
            DnsCommands::Rule { action } => match action {
                DnsRuleCommands::Add {
                    policy,
                    action,
                    domain,
                    address,
                } => {
                    let id = ops
                        .seg_dns_add_rule(
                            policy,
                            RuleInput {
                                action: action.clone(),
                                domain: domain.clone(),
                                address,
                            },
                        )
                        .await
                        .map_err(|e| explain(e, "dns policy list"))?;
                    crate::outln!(
                        out,
                        "added rule {id} to DNS policy {policy}: {action} {domain}"
                    );
                }
                DnsRuleCommands::Delete { policy, rule } => {
                    ops.seg_dns_delete_rule(policy, rule)
                        .await
                        .map_err(|e| explain(e, "dns policy list"))?;
                    crate::outln!(out, "deleted rule {rule} of DNS policy {policy}");
                }
            },
            DnsCommands::Assign {
                kind,
                id,
                policy,
                none,
            } => {
                let want = if none { None } else { policy };
                let exists = match kind.as_str() {
                    "group" => seg::get_group(ops.store(), id)
                        .await
                        .map_err(mapped)?
                        .is_some(),
                    _ => seg::get_device(ops.store(), id)
                        .await
                        .map_err(mapped)?
                        .is_some(),
                };
                if !exists {
                    return Err(explain(anyhow::anyhow!("{kind} {id} not found"), "show"));
                }
                let before = seg_dns::assignment(ops.store(), &kind, id)
                    .await
                    .map_err(|e| explain(mapped(e), "show"))?;
                let what = match want {
                    Some(p) => format!("DNS policy {p}"),
                    None => "no DNS policy".into(),
                };
                if before == want {
                    return Ok(format!("{kind} {id} already has {what}\n"));
                }
                ops.seg_dns_assign(&kind, id, want)
                    .await
                    .map_err(|e| explain(e, "show"))?;
                crate::outln!(out, "{kind} {id} now has {what}");
            }
            DnsCommands::Status { output } => {
                let v = ops.seg_dns_status(None).await;
                if netout::is_json(&output) {
                    return netout::to_text(&v);
                }
                crate::outln!(
                    out,
                    "{} devices are filtered; query log {} ({} rows)",
                    v["enforced_devices"],
                    v["log_file"].as_str().unwrap_or(""),
                    v["log_rows"]
                );
                crate::outln!(out, "{}", v["limits"].as_str().unwrap_or(""));
            }
            DnsCommands::Log {
                device,
                query,
                blocked,
                limit,
                output,
            } => {
                let rows = seg_dns::search_log(
                    ops.store(),
                    &LogQuery {
                        device,
                        q: query,
                        blocked,
                        since: None,
                        until: None,
                        limit: Some(limit),
                        before: None,
                    },
                )
                .await
                .map_err(mapped)?;
                if netout::is_json(&output) {
                    return netout::to_text(&json!({ "rows": rows }));
                }
                if output == "csv" {
                    return Ok(seg_dns::to_csv(&rows));
                }
                if rows.is_empty() {
                    crate::outln!(
                        out,
                        "no logged queries (switch --log-queries on in a DNS policy)"
                    );
                }
                for r in &rows {
                    crate::outln!(out, "{} {} {:?}", r.ts, r.client, r.qname);
                }
            }
            DnsCommands::LogClear { device } => {
                let n = seg_dns::clear_log(ops.store(), device)
                    .await
                    .map_err(mapped)?;
                if n == 0 {
                    return Ok("the query log is already empty\n".into());
                }
                crate::outln!(out, "deleted {n} logged queries");
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// time limits
// ---------------------------------------------------------------------------

mod time {
    use super::*;
    use patronus_firewall::seg_time::{self, PolicyIn, WindowIo};

    fn input(a: &TimePolicyArgs) -> anyhow::Result<PolicyIn> {
        let windows = if a.clear_windows {
            Some(Vec::new())
        } else if a.windows.is_empty() {
            None
        } else {
            Some(
                a.windows
                    .iter()
                    .map(|w| WindowIo::parse(w).map_err(mapped))
                    .collect::<anyhow::Result<Vec<_>>>()?,
            )
        };
        Ok(PolicyIn {
            name: a.name.clone(),
            description: a.description.clone(),
            daily_limit_minutes: a.daily_limit_minutes,
            reset_hour: a.reset_hour,
            active_bytes_per_min: a.active_bytes_per_min,
            allow_dns: a.allow_dns,
            grace_minutes: a.grace_minutes,
            windows,
        })
    }

    pub async fn run(ops: &LanOps, action: TimeCommands) -> anyhow::Result<String> {
        let mut out = String::new();
        match action {
            TimeCommands::Policy { action } => match action {
                TimePolicyCommands::List { output } => {
                    let v = ops.seg_time_overview().await?;
                    if netout::is_json(&output) {
                        return netout::to_text(&v);
                    }
                    for p in v["policies"].as_array().into_iter().flatten() {
                        let windows: Vec<String> = p["windows"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|w| serde_json::from_value::<WindowIo>(w.clone()).ok())
                            .map(|w| w.to_string())
                            .collect();
                        crate::outln!(
                            out,
                            "{:<4} {:<14} limit {:<6} resets {:>2}h  windows {}  groups {}  devices {}",
                            p["id"],
                            p["name"].as_str().unwrap_or(""),
                            p["daily_limit_minutes"]
                                .as_i64()
                                .map_or("none".into(), |m| format!("{m} min")),
                            p["reset_hour"],
                            if windows.is_empty() { "any hour".into() } else { windows.join(" ") },
                            join(&p["groups"]),
                            join(&p["devices"]),
                        );
                    }
                    if v["policies"].as_array().is_none_or(|a| a.is_empty()) {
                        crate::outln!(out, "no time policies (add one with `patronus segmentation time policy add`)");
                    }
                    for u in v["usage"].as_array().into_iter().flatten() {
                        crate::outln!(
                            out,
                            "  device {:<4} {:<16} {:<10} used {:>4} min  left {}",
                            u["device_id"],
                            u["device"].as_str().unwrap_or(""),
                            u["state"].as_str().unwrap_or(""),
                            u["used_minutes"],
                            u["remaining_minutes"]
                                .as_i64()
                                .map_or("no daily limit".into(), |m| format!("{m} min"))
                        );
                    }
                }
                TimePolicyCommands::Add(a) => {
                    let name = a.name.clone().unwrap_or_default();
                    let id = ops
                        .seg_time_create(input(&a)?)
                        .await
                        .map_err(|e| explain(e, "time policy list"))?;
                    crate::outln!(out, "added time policy {name} (id {id})");
                }
                TimePolicyCommands::Edit { id, args } => {
                    ops.seg_time_update(id, input(&args)?)
                        .await
                        .map_err(|e| explain(e, "time policy list"))?;
                    crate::outln!(out, "changed time policy {id}");
                }
                TimePolicyCommands::Delete { id } => {
                    ops.seg_time_delete(id)
                        .await
                        .map_err(|e| explain(e, "time policy list"))?;
                    crate::outln!(out, "deleted time policy {id}");
                }
            },
            TimeCommands::Assign {
                kind,
                id,
                policy,
                none,
            } => {
                let want = if none { None } else { policy };
                // who has the policy now (by name, as the policy list shows it)
                let who = match kind.as_str() {
                    "group" => seg::get_group(ops.store(), id)
                        .await
                        .map_err(mapped)?
                        .map(|g| g.name),
                    _ => seg::get_device(ops.store(), id)
                        .await
                        .map_err(mapped)?
                        .map(|d| d.name),
                }
                .ok_or_else(|| explain(anyhow::anyhow!("{kind} {id} not found"), "show"))?;
                let have = seg_time::list_policies(ops.store())
                    .await
                    .map_err(mapped)?
                    .into_iter()
                    .find(|p| {
                        if kind == "group" {
                            p.groups.contains(&who)
                        } else {
                            p.devices.contains(&who)
                        }
                    })
                    .map(|p| p.id);
                let what = match want {
                    Some(p) => format!("time policy {p}"),
                    None => "no time policy".into(),
                };
                if have == want {
                    return Ok(format!("{kind} {who} (id {id}) already has {what}\n"));
                }
                ops.seg_time_assign(&kind, id, want)
                    .await
                    .map_err(|e| explain(e, "time policy list"))?;
                crate::outln!(out, "{kind} {who} (id {id}) now has {what}");
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Wi-Fi networks and device passphrases
// ---------------------------------------------------------------------------

#[cfg(feature = "wifi-ap")]
mod wifi {
    use super::*;
    use patronus_config::seg_wifi::{self, NetworkInput};

    const NOT_SHOWN: &str =
        "Not shown. Add --show to print it; the look is written to the audit log.";

    fn channel_of(v: &Option<String>) -> anyhow::Result<Option<i64>> {
        match v.as_deref() {
            None => Ok(None),
            Some(c) if c.eq_ignore_ascii_case("auto") => Ok(Some(0)),
            Some(c) => c.parse().map(Some).map_err(|_| {
                anyhow::anyhow!("Invalid channel {c:?}: a number, or auto. Nothing was changed")
            }),
        }
    }

    fn secret_text(out: &mut String, secret: &str, ssid: &str) {
        crate::outln!(out, "SSID: {ssid}");
        crate::outln!(out, "Passphrase: {secret}");
    }

    pub async fn run(ops: &LanOps, action: WifiCommands) -> anyhow::Result<String> {
        let mut out = String::new();
        match action {
            WifiCommands::Show { output } => {
                let v = ops.wifi_overview().await?;
                if netout::is_json(&output) {
                    return netout::to_text(&v);
                }
                for n in v["networks"].as_array().into_iter().flatten() {
                    crate::outln!(
                        out,
                        "{:<4} {:<12} {:<8} ssid {:<16} {} ch {}  {}  on {}  unknown devices: {}  {}",
                        n["id"],
                        n["name"].as_str().unwrap_or(""),
                        n["ifname"].as_str().unwrap_or(""),
                        n["ssid"].as_str().unwrap_or(""),
                        n["band"].as_str().unwrap_or(""),
                        n["channel"],
                        n["security"].as_str().unwrap_or(""),
                        n["segment"].as_str().unwrap_or(""),
                        n["unknown_policy"].as_str().unwrap_or(""),
                        if n["enabled"].as_bool() == Some(true) { "enabled" } else { "disabled" }
                    );
                }
                if v["networks"].as_array().is_none_or(|a| a.is_empty()) {
                    crate::outln!(
                        out,
                        "no Wi-Fi networks (add one with `patronus segmentation wifi network add`)"
                    );
                }
                for c in v["credentials"].as_array().into_iter().flatten() {
                    crate::outln!(
                        out,
                        "  credential {:<4} device {:<14} network {:<10} {}",
                        c["id"],
                        c["device"].as_str().unwrap_or(""),
                        c["network"].as_str().unwrap_or(""),
                        c["state"].as_str().unwrap_or("")
                    );
                }
            }
            WifiCommands::Stations { output } => {
                let v = ops.wifi_stations().await?;
                if netout::is_json(&output) {
                    return netout::to_text(&v);
                }
                let l = v.as_array().cloned().unwrap_or_default();
                if l.is_empty() {
                    crate::outln!(out, "no device is connected to the Wi-Fi");
                }
                for s in &l {
                    crate::outln!(
                        out,
                        "{:<12} {:<17} {:<14} {}",
                        s["network"].as_str().unwrap_or(""),
                        s["mac"].as_str().unwrap_or(""),
                        s["device"].as_str().unwrap_or("(unknown)"),
                        s["group"].as_str().unwrap_or("-")
                    );
                }
            }
            WifiCommands::Network { action } => network(ops, action, &mut out).await?,
            WifiCommands::Device { action } => match action {
                WifiDeviceCommands::Add {
                    name,
                    network,
                    mac,
                    group,
                    ip4,
                    note,
                } => {
                    let i = ops
                        .wifi_device_issue(
                            seg::DeviceInput {
                                name,
                                mac,
                                group: Some(group),
                                kind: Some("wifi".into()),
                                segment: None,
                                ip4,
                                note,
                            },
                            &network,
                        )
                        .await
                        .map_err(|e| explain(e, "wifi show"))?;
                    crate::outln!(
                        out,
                        "added device {} (id {}) on Wi-Fi network {}",
                        i.device.name,
                        i.device.id,
                        i.network
                    );
                    secret_text(&mut out, &i.secret, &i.ssid);
                    crate::outln!(out, "{}", seg_wifi::SECRET_SHOWN_ONCE);
                }
                WifiDeviceCommands::Rotate { id, grace_minutes } => {
                    let i = ops
                        .wifi_rotate_issue(id, grace_minutes.saturating_mul(60))
                        .await
                        .map_err(|e| explain(e, "device list"))?;
                    crate::outln!(out, "new passphrase for device {} (id {id})", i.device.name);
                    secret_text(&mut out, &i.secret, &i.ssid);
                    crate::outln!(out, "{}", seg_wifi::SECRET_SHOWN_ONCE);
                }
            },
            WifiCommands::Credential { action } => match action {
                WifiCredentialCommands::Revoke { id } => {
                    ops.wifi_revoke_credential(id)
                        .await
                        .map_err(|e| explain(e, "wifi show"))?;
                    crate::outln!(out, "revoked credential {id}");
                }
                WifiCredentialCommands::Reveal { id, show } => {
                    if !show {
                        return Ok(format!("{NOT_SHOWN}\n"));
                    }
                    let (secret, ssid, _sec) = ops
                        .wifi_reveal_secret(id, "cli")
                        .await
                        .map_err(|e| explain(e, "wifi show"))?;
                    secret_text(&mut out, &secret, &ssid);
                }
            },
        }
        Ok(out)
    }

    async fn network(
        ops: &LanOps,
        action: WifiNetworkCommands,
        out: &mut String,
    ) -> anyhow::Result<()> {
        match action {
            WifiNetworkCommands::Add(a) => {
                let need = |v: &Option<String>, what: &str| {
                    v.clone().ok_or_else(|| {
                        anyhow::anyhow!(
                            "Invalid: --{what} is needed to add a network. Nothing was changed"
                        )
                    })
                };
                let name = need(&a.name, "name")?;
                let i = NetworkInput {
                    name: name.clone(),
                    ifname: need(&a.interface, "interface")?,
                    ssid: need(&a.ssid, "ssid")?,
                    band: a.band.clone(),
                    channel: channel_of(&a.channel)?,
                    country: a.country.clone(),
                    security: a.security.clone(),
                    segment: a.segment.clone(),
                    unknown_policy: a.unknown_policy.clone(),
                    enabled: a.enabled,
                    chan: Default::default(),
                };
                let id = ops
                    .wifi_network_save(None, i)
                    .await
                    .map_err(|e| explain(e, "wifi show"))?;
                crate::outln!(out, "added Wi-Fi network {name} (id {id})");
            }
            WifiNetworkCommands::Edit { id, args: a } => {
                let old = seg_wifi::get_network(ops.store(), id)
                    .await
                    .map_err(mapped)?
                    .ok_or_else(|| {
                        explain(anyhow::anyhow!("no Wi-Fi network {id}"), "wifi show")
                    })?;
                // an update replaces the whole record: start from what is stored
                let i = NetworkInput {
                    name: a.name.clone().unwrap_or_else(|| old.name.clone()),
                    ifname: a.interface.clone().unwrap_or_else(|| old.ifname.clone()),
                    ssid: a.ssid.clone().unwrap_or_else(|| old.ssid.clone()),
                    band: Some(a.band.clone().unwrap_or_else(|| old.band.clone())),
                    channel: Some(channel_of(&a.channel)?.unwrap_or(old.channel)),
                    country: Some(a.country.clone().unwrap_or_else(|| old.country.clone())),
                    security: Some(a.security.clone().unwrap_or_else(|| old.security.clone())),
                    segment: Some(a.segment.clone().unwrap_or_else(|| old.segment.clone())),
                    unknown_policy: Some(
                        a.unknown_policy
                            .clone()
                            .unwrap_or_else(|| old.unknown_policy.clone()),
                    ),
                    enabled: Some(a.enabled.unwrap_or(old.enabled)),
                    chan: Default::default(),
                };
                let ch = |c: i64| {
                    if c == 0 {
                        "auto".to_string()
                    } else {
                        c.to_string()
                    }
                };
                let rows = [
                    ("name", old.name.clone(), i.name.clone()),
                    ("interface", old.ifname.clone(), i.ifname.clone()),
                    ("ssid", old.ssid.clone(), i.ssid.clone()),
                    ("band", old.band.clone(), i.band.clone().unwrap_or_default()),
                    ("channel", ch(old.channel), ch(i.channel.unwrap_or(0))),
                    (
                        "country",
                        old.country.clone(),
                        i.country.clone().unwrap_or_default(),
                    ),
                    (
                        "security",
                        old.security.clone(),
                        i.security.clone().unwrap_or_default(),
                    ),
                    (
                        "segment",
                        old.segment.clone(),
                        i.segment.clone().unwrap_or_default(),
                    ),
                    (
                        "unknown devices",
                        old.unknown_policy.clone(),
                        i.unknown_policy.clone().unwrap_or_default(),
                    ),
                    (
                        "enabled",
                        yes(old.enabled).into(),
                        yes(i.enabled.unwrap_or(true)).into(),
                    ),
                ];
                let said = changed(&rows);
                if said.is_empty() {
                    crate::outln!(
                        out,
                        "Wi-Fi network {id} ({}) already has these settings",
                        old.name
                    );
                    return Ok(());
                }
                ops.wifi_network_save(Some(id), i)
                    .await
                    .map_err(|e| explain(e, "wifi show"))?;
                crate::outln!(out, "changed Wi-Fi network {id} ({}): {said}", old.name);
            }
            WifiNetworkCommands::Delete { id } => {
                ops.wifi_network_delete(id)
                    .await
                    .map_err(|e| explain(e, "wifi show"))?;
                crate::outln!(out, "deleted Wi-Fi network {id}");
            }
            WifiNetworkCommands::RecheckChannel { id } => {
                ops.wifi_chan_request(id)
                    .await
                    .map_err(|e| explain(e, "wifi show"))?;
                crate::outln!(
                    out,
                    "re-check requested: it runs within seconds and takes a few minutes"
                );
            }
            WifiNetworkCommands::EnrolSecret { action } => match action {
                EnrolSecretCommands::Reveal { id, show } => {
                    if !show {
                        crate::outln!(out, "{NOT_SHOWN}");
                        return Ok(());
                    }
                    let v = ops
                        .wifi_enrol_reveal(id, "cli")
                        .await
                        .map_err(|e| explain(e, "wifi show"))?;
                    crate::outln!(out, "Shared secret: {}", v["secret"].as_str().unwrap_or(""));
                }
                EnrolSecretCommands::Rotate { id } => {
                    let v = ops
                        .wifi_enrol_rotate(id)
                        .await
                        .map_err(|e| explain(e, "wifi show"))?;
                    crate::outln!(
                        out,
                        "new shared secret for Wi-Fi network {id}; the old one stopped working"
                    );
                    crate::outln!(out, "Shared secret: {}", v["secret"].as_str().unwrap_or(""));
                    crate::outln!(
                        out,
                        "It is shown once; a later look needs `enrol-secret reveal --show`."
                    );
                }
            },
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use patronus_config::{Applier, ApplyReport, Phase};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Stands in for the firewall; fails while `fail` is set (a ruleset the kernel refuses).
    #[derive(Default)]
    struct Fake {
        fail: AtomicBool,
    }
    #[async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "firewall"
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(patronus_core::Error::Config(
                    "nft refused the ruleset".into(),
                ));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    async fn setup() -> (LanOps, Arc<Fake>) {
        let store = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        // a LAN port with an address and a DHCP pool, as a configured router has
        for q in [
            "INSERT INTO interfaces (name, enabled, role, updated_at) VALUES ('br0',1,'lan',0)",
            "INSERT INTO interface_addresses (interface_name, address, prefix_len, family) VALUES ('br0','192.168.50.1',24,'ipv4')",
            "INSERT INTO dhcp_pools (interface, enabled, range_start, range_end, lease_time, updated_at) VALUES ('@lan',1,'192.168.50.100','192.168.50.199',3600,0)",
        ] {
            sqlx::query(q).execute(store.pool().unwrap()).await.unwrap();
        }
        let fake = Arc::new(Fake::default());
        (
            LanOps::with_appliers(store, vec![fake.clone()], "cli"),
            fake,
        )
    }

    fn group_add(name: &str, internet: &str) -> SegCommands {
        SegCommands::Group {
            action: GroupCommands::Add {
                name: name.into(),
                description: None,
                intra: true,
                internet: internet.into(),
                quarantine: false,
            },
        }
    }

    async fn group_named(ops: &LanOps, name: &str) -> Option<seg::Group> {
        seg::list_groups(ops.store())
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.name == name)
    }

    #[tokio::test]
    async fn a_group_is_added_changed_and_deleted_in_the_store() {
        let (ops, _) = setup().await;
        let t = dispatch(&ops, group_add("kids", "deny")).await.unwrap();
        assert!(t.contains("added group kids"), "{t}");
        let g = group_named(&ops, "kids").await.unwrap();
        assert_eq!(g.internet, "deny");
        let edit = |internet: &str| SegCommands::Group {
            action: GroupCommands::Edit {
                id: g.id,
                name: None,
                description: None,
                intra: None,
                internet: Some(internet.into()),
                quarantine: None,
            },
        };
        let t = dispatch(&ops, edit("allow")).await.unwrap();
        assert!(t.contains("internet deny -> allow"), "{t}");
        assert_eq!(group_named(&ops, "kids").await.unwrap().internet, "allow");
        let t = dispatch(&ops, edit("allow")).await.unwrap();
        assert!(t.contains("already has these settings"), "{t}");
        let t = dispatch(
            &ops,
            SegCommands::Group {
                action: GroupCommands::Delete { id: g.id },
            },
        )
        .await
        .unwrap();
        assert!(t.contains("deleted group kids"), "{t}");
        assert!(group_named(&ops, "kids").await.is_none());
    }

    #[tokio::test]
    async fn a_bad_value_or_an_unknown_id_changes_nothing_and_says_what_to_do() {
        let (ops, _) = setup().await;
        let before = seg::list_groups(ops.store()).await.unwrap().len();
        let e = dispatch(&ops, group_add("Bad Name", "allow"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("Nothing was changed"), "{e}");
        let e = dispatch(&ops, group_add("kids", "sometimes"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("allow or deny"), "{e}");
        assert_eq!(seg::list_groups(ops.store()).await.unwrap().len(), before);
        let e = dispatch(
            &ops,
            SegCommands::Group {
                action: GroupCommands::Delete { id: 99999 },
            },
        )
        .await
        .unwrap_err();
        assert!(
            e.to_string().contains("patronus segmentation group list"),
            "{e}"
        );
        let e = dispatch(
            &ops,
            SegCommands::Device {
                action: DeviceCommands::Revoke { id: 99999 },
            },
        )
        .await
        .unwrap_err();
        assert!(
            e.to_string().contains("patronus segmentation device list"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn a_refused_apply_puts_the_old_state_back() {
        let (ops, fake) = setup().await;
        fake.fail.store(true, Ordering::SeqCst);
        let e = dispatch(&ops, group_add("kids", "deny")).await.unwrap_err();
        assert!(e.to_string().contains("nft refused"), "{e}");
        assert!(
            group_named(&ops, "kids").await.is_none(),
            "the failed change must be undone"
        );
        fake.fail.store(false, Ordering::SeqCst);
        dispatch(&ops, group_add("kids", "deny")).await.unwrap();
        assert!(group_named(&ops, "kids").await.is_some());
    }

    #[tokio::test]
    async fn links_and_services_are_stored_and_a_repeat_says_already() {
        let (ops, _) = setup().await;
        dispatch(&ops, group_add("kids", "allow")).await.unwrap();
        let add = || SegCommands::Link {
            action: LinkCommands::Add {
                a: "home".into(),
                b: "kids".into(),
            },
        };
        let t = dispatch(&ops, add()).await.unwrap();
        assert!(t.contains("linked home and kids"), "{t}");
        let t = dispatch(&ops, add()).await.unwrap();
        assert!(t.contains("already linked"), "{t}");
        let links = seg::list_links(ops.store()).await.unwrap();
        assert_eq!(links.len(), 1);
        dispatch(
            &ops,
            SegCommands::Link {
                action: LinkCommands::Delete { id: links[0].id },
            },
        )
        .await
        .unwrap();
        assert!(seg::list_links(ops.store()).await.unwrap().is_empty());

        let svc = |proto: &str| SegCommands::Service {
            action: ServiceCommands::Add {
                name: "print".into(),
                from: "group:kids".into(),
                to: "group:home".into(),
                proto: proto.into(),
                ports: "631,9100".into(),
                enabled: true,
            },
        };
        let e = dispatch(&ops, svc("icmp")).await.unwrap_err();
        assert!(e.to_string().contains("tcp or udp"), "{e}");
        dispatch(&ops, svc("tcp")).await.unwrap();
        let l = seg::list_services(ops.store()).await.unwrap();
        assert_eq!((l.len(), l[0].ports.as_str()), (1, "631,9100"));
        dispatch(
            &ops,
            SegCommands::Service {
                action: ServiceCommands::Delete { id: l[0].id },
            },
        )
        .await
        .unwrap();
        assert!(seg::list_services(ops.store()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_device_is_enrolled_moved_revoked_and_deleted() {
        let (ops, _) = setup().await;
        dispatch(&ops, group_add("kids", "allow")).await.unwrap();
        let t = dispatch(
            &ops,
            SegCommands::Device {
                action: DeviceCommands::Add {
                    name: "tablet".into(),
                    mac: Some("02:aa:bb:cc:dd:01".into()),
                    group: "home".into(),
                    kind: "wired".into(),
                    segment: "@lan".into(),
                    ip4: None,
                    note: None,
                },
            },
        )
        .await
        .unwrap();
        assert!(t.contains("added device tablet"), "{t}");
        let d = seg::list_devices(ops.store()).await.unwrap().remove(0);
        assert_eq!((d.group.as_str(), d.state.as_str()), ("home", "active"));
        dispatch(
            &ops,
            SegCommands::Device {
                action: DeviceCommands::Edit {
                    id: d.id,
                    name: None,
                    group: Some("kids".into()),
                    note: Some("school tablet".into()),
                },
            },
        )
        .await
        .unwrap();
        let d2 = seg::get_device(ops.store(), d.id).await.unwrap().unwrap();
        assert_eq!(d2.group, "kids");
        assert_eq!(d2.note.as_deref(), Some("school tablet"));
        let revoke = || SegCommands::Device {
            action: DeviceCommands::Revoke { id: d.id },
        };
        dispatch(&ops, revoke()).await.unwrap();
        let d3 = seg::get_device(ops.store(), d.id).await.unwrap().unwrap();
        assert_eq!(d3.state, "revoked");
        let t = dispatch(&ops, revoke()).await.unwrap();
        assert!(t.contains("already revoked"), "{t}");
        dispatch(
            &ops,
            SegCommands::Device {
                action: DeviceCommands::Delete { id: d.id },
            },
        )
        .await
        .unwrap();
        assert!(seg::list_devices(ops.store()).await.unwrap().is_empty());
        // the list as json has the stable keys
        let j = dispatch(
            &ops,
            SegCommands::Device {
                action: DeviceCommands::List {
                    output: "json".into(),
                },
            },
        )
        .await
        .unwrap();
        assert!(j.trim_start().starts_with('['), "{j}");
    }

    #[tokio::test]
    async fn isolation_is_switched_on_once_and_a_repeat_says_already() {
        let (ops, _) = setup().await;
        let set = |on: bool| SegCommands::Segment {
            action: SegmentCommands::Set {
                segment: "@lan".into(),
                enabled: on,
                no_adopt: true,
            },
        };
        let t = dispatch(&ops, set(true)).await.unwrap();
        assert!(t.contains("isolation is now on on @lan"), "{t}");
        assert!(seg::list_segments(ops.store())
            .await
            .unwrap()
            .iter()
            .any(|s| s.segment == "@lan" && s.enabled));
        let t = dispatch(&ops, set(true)).await.unwrap();
        assert!(t.contains("already on"), "{t}");
        dispatch(&ops, set(false)).await.unwrap();
        assert!(!seg::list_segments(ops.store())
            .await
            .unwrap()
            .iter()
            .any(|s| s.enabled));
    }

    #[tokio::test]
    async fn the_overview_and_the_preview_read_the_store() {
        let (ops, _) = setup().await;
        dispatch(&ops, group_add("kids", "deny")).await.unwrap();
        let j = dispatch(
            &ops,
            SegCommands::Show {
                output: "json".into(),
            },
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&j).unwrap();
        for k in [
            "segments", "groups", "devices", "links", "services", "enforced",
        ] {
            assert!(v.get(k).is_some(), "key {k} missing: {j}");
        }
        assert!(v["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "kids"));
        let t = dispatch(
            &ops,
            SegCommands::Preview {
                output: "text".into(),
            },
        )
        .await
        .unwrap();
        assert!(t.contains("isolation is off"), "{t}");
    }

    fn time_add(name: &str, limit: i64, window: &str) -> SegCommands {
        SegCommands::Time {
            action: TimeCommands::Policy {
                action: TimePolicyCommands::Add(TimePolicyArgs {
                    name: Some(name.into()),
                    description: None,
                    daily_limit_minutes: Some(limit),
                    reset_hour: None,
                    active_bytes_per_min: None,
                    allow_dns: None,
                    grace_minutes: None,
                    windows: vec![window.into()],
                    clear_windows: false,
                }),
            },
        }
    }

    #[tokio::test]
    async fn a_time_policy_is_stored_assigned_and_deleted() {
        let (ops, _) = setup().await;
        let t = dispatch(&ops, time_add("school", 90, "mon,tue@15:00-19:00"))
            .await
            .unwrap();
        assert!(t.contains("added time policy school"), "{t}");
        let p = patronus_firewall::seg_time::list_policies(ops.store())
            .await
            .unwrap()
            .remove(0);
        assert_eq!(p.daily_limit_minutes, Some(90));
        assert_eq!(
            p.reset_hour,
            patronus_firewall::seg_time::DEFAULT_RESET_HOUR
        );
        assert_eq!(p.windows[0].to_string(), "mon,tue@15:00-19:00");
        // a bad window is refused and nothing is stored
        let e = dispatch(&ops, time_add("bad", 30, "someday@25:00-26:00"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("Nothing was changed"), "{e}");
        assert_eq!(
            patronus_firewall::seg_time::list_policies(ops.store())
                .await
                .unwrap()
                .len(),
            1
        );
        let home = group_named(&ops, "home").await;
        let home = match home {
            Some(g) => g,
            None => {
                seg::ensure_builtin(ops.store()).await.unwrap();
                group_named(&ops, "home").await.unwrap()
            }
        };
        let assign = || SegCommands::Time {
            action: TimeCommands::Assign {
                kind: "group".into(),
                id: home.id,
                policy: Some(p.id),
                none: false,
            },
        };
        let t = dispatch(&ops, assign()).await.unwrap();
        assert!(t.contains("now has time policy"), "{t}");
        let t = dispatch(&ops, assign()).await.unwrap();
        assert!(t.contains("already has time policy"), "{t}");
        let after = patronus_firewall::seg_time::list_policies(ops.store())
            .await
            .unwrap()
            .remove(0);
        assert!(after.groups.contains(&"home".to_string()));
        dispatch(
            &ops,
            SegCommands::Time {
                action: TimeCommands::Policy {
                    action: TimePolicyCommands::Delete { id: p.id },
                },
            },
        )
        .await
        .unwrap();
        assert!(patronus_firewall::seg_time::list_policies(ops.store())
            .await
            .unwrap()
            .is_empty());
    }

    #[cfg(feature = "dns-server")]
    #[tokio::test]
    async fn a_dns_policy_gets_a_rule_and_is_assigned() {
        use patronus_network::seg_dns;
        let (ops, _) = setup().await;
        let add = SegCommands::Dns {
            action: DnsCommands::Policy {
                action: DnsPolicyCommands::Add(DnsPolicyArgs {
                    name: Some("kids".into()),
                    description: None,
                    block_mode: None,
                    blocklist_urls: None,
                    family: Some(true),
                    log_queries: None,
                    log_retention_days: None,
                    lists_mode: None,
                    use_allow: None,
                    lists: None,
                }),
            },
        };
        dispatch(&ops, add).await.unwrap();
        let p = seg_dns::list_policies(ops.store())
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.name == "kids")
            .unwrap();
        assert!(p.family);
        assert_eq!(p.block_mode, seg_dns::DEFAULT_BLOCK_MODE);
        let rule = |action: &str, addr: Option<&str>| SegCommands::Dns {
            action: DnsCommands::Rule {
                action: DnsRuleCommands::Add {
                    policy: p.id,
                    action: action.into(),
                    domain: "ads.example.com".into(),
                    address: addr.map(String::from),
                },
            },
        };
        let e = dispatch(&ops, rule("override", None)).await.unwrap_err();
        assert!(e.to_string().contains("needs an address"), "{e}");
        dispatch(&ops, rule("block", None)).await.unwrap();
        let rules = seg_dns::list_rules(ops.store(), p.id).await.unwrap();
        assert_eq!(rules.len(), 1);
        seg::ensure_builtin(ops.store()).await.unwrap();
        let home = group_named(&ops, "home").await.unwrap();
        let assign = || SegCommands::Dns {
            action: DnsCommands::Assign {
                kind: "group".into(),
                id: home.id,
                policy: Some(p.id),
                none: false,
            },
        };
        dispatch(&ops, assign()).await.unwrap();
        assert_eq!(
            seg_dns::assignment(ops.store(), "group", home.id)
                .await
                .unwrap(),
            Some(p.id)
        );
        let t = dispatch(&ops, assign()).await.unwrap();
        assert!(t.contains("already has"), "{t}");
        dispatch(
            &ops,
            SegCommands::Dns {
                action: DnsCommands::Rule {
                    action: DnsRuleCommands::Delete {
                        policy: p.id,
                        rule: rules[0].id,
                    },
                },
            },
        )
        .await
        .unwrap();
        assert!(seg_dns::list_rules(ops.store(), p.id)
            .await
            .unwrap()
            .is_empty());
        dispatch(
            &ops,
            SegCommands::Dns {
                action: DnsCommands::Policy {
                    action: DnsPolicyCommands::Delete { id: p.id },
                },
            },
        )
        .await
        .unwrap();
        assert!(seg_dns::get_policy(ops.store(), p.id)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            seg_dns::assignment(ops.store(), "group", home.id)
                .await
                .unwrap(),
            None,
            "deleting a policy detaches it"
        );
    }

    #[cfg(feature = "wifi-ap")]
    mod wifi_tests {
        use super::*;
        use patronus_config::seg_wifi;

        fn net_add(name: &str, unknown: &str) -> SegCommands {
            SegCommands::Wifi {
                action: WifiCommands::Network {
                    action: WifiNetworkCommands::Add(WifiNetworkArgs {
                        name: Some(name.into()),
                        interface: Some("wlan0".into()),
                        ssid: Some("HomeNet".into()),
                        band: None,
                        channel: None,
                        country: None,
                        security: None,
                        segment: None,
                        unknown_policy: Some(unknown.into()),
                        enabled: None,
                    }),
                },
            }
        }

        #[tokio::test]
        async fn secrets_are_printed_once_and_only_shown_on_request() {
            let (ops, _) = setup().await;
            dispatch(&ops, net_add("home", "enrol")).await.unwrap();
            let n = seg_wifi::list_networks(ops.store())
                .await
                .unwrap()
                .remove(0);
            assert_eq!(
                (n.band.as_str(), n.channel, n.security.as_str()),
                ("2g", 0, "wpa2")
            );
            // the shared secret: not printed without --show
            let reveal = |show: bool| SegCommands::Wifi {
                action: WifiCommands::Network {
                    action: WifiNetworkCommands::EnrolSecret {
                        action: EnrolSecretCommands::Reveal { id: n.id, show },
                    },
                },
            };
            let stored = seg_wifi::enrol_secret(ops.store(), n.id).await.unwrap();
            let t = dispatch(&ops, reveal(false)).await.unwrap();
            assert!(!t.contains(&stored) && t.contains("--show"), "{t}");
            let t = dispatch(&ops, reveal(true)).await.unwrap();
            assert!(t.contains(&stored), "{t}");
            // rotate: a new one is printed and stored, the old one is gone
            let t = dispatch(
                &ops,
                SegCommands::Wifi {
                    action: WifiCommands::Network {
                        action: WifiNetworkCommands::EnrolSecret {
                            action: EnrolSecretCommands::Rotate { id: n.id },
                        },
                    },
                },
            )
            .await
            .unwrap();
            let fresh = seg_wifi::enrol_secret(ops.store(), n.id).await.unwrap();
            assert_ne!(fresh, stored);
            assert!(t.contains(&fresh) && !t.contains(&stored), "{t}");

            // a device with its own passphrase: printed once, never in a list
            let t = dispatch(
                &ops,
                SegCommands::Wifi {
                    action: WifiCommands::Device {
                        action: WifiDeviceCommands::Add {
                            name: "phone".into(),
                            network: "home".into(),
                            mac: Some("02:aa:bb:cc:dd:02".into()),
                            group: "home".into(),
                            ip4: None,
                            note: None,
                        },
                    },
                },
            )
            .await
            .unwrap();
            let cred = seg_wifi::list_credentials(ops.store())
                .await
                .unwrap()
                .remove(0);
            let (secret, _, _) = seg_wifi::reveal(ops.store(), cred.id).await.unwrap();
            assert!(t.contains(&secret), "{t}");
            let list = dispatch(
                &ops,
                SegCommands::Wifi {
                    action: WifiCommands::Show {
                        output: "json".into(),
                    },
                },
            )
            .await
            .unwrap();
            assert!(
                !list.contains(&secret),
                "a listing must not carry a passphrase"
            );
            let t = dispatch(
                &ops,
                SegCommands::Wifi {
                    action: WifiCommands::Credential {
                        action: WifiCredentialCommands::Reveal {
                            id: cred.id,
                            show: false,
                        },
                    },
                },
            )
            .await
            .unwrap();
            assert!(!t.contains(&secret), "{t}");
            // rotate: the passphrase changes
            let t = dispatch(
                &ops,
                SegCommands::Wifi {
                    action: WifiCommands::Device {
                        action: WifiDeviceCommands::Rotate {
                            id: cred.device_id,
                            grace_minutes: 0,
                        },
                    },
                },
            )
            .await
            .unwrap();
            assert!(t.contains("Passphrase:") && !t.contains(&secret), "{t}");
            // revoke the credential
            let live = seg_wifi::list_credentials(ops.store())
                .await
                .unwrap()
                .into_iter()
                .find(|c| c.state != "revoked")
                .unwrap();
            dispatch(
                &ops,
                SegCommands::Wifi {
                    action: WifiCommands::Credential {
                        action: WifiCredentialCommands::Revoke { id: live.id },
                    },
                },
            )
            .await
            .unwrap();
            assert!(seg_wifi::list_credentials(ops.store())
                .await
                .unwrap()
                .iter()
                .all(|c| c.state == "revoked"));
        }

        #[tokio::test]
        async fn a_network_is_edited_deleted_and_bad_values_change_nothing() {
            let (ops, _) = setup().await;
            dispatch(&ops, net_add("home", "reject")).await.unwrap();
            let n = seg_wifi::list_networks(ops.store())
                .await
                .unwrap()
                .remove(0);
            let edit = |channel: &str| SegCommands::Wifi {
                action: WifiCommands::Network {
                    action: WifiNetworkCommands::Edit {
                        id: n.id,
                        args: WifiNetworkArgs {
                            name: None,
                            interface: None,
                            ssid: None,
                            band: Some("5g".into()),
                            channel: Some(channel.into()),
                            country: None,
                            security: None,
                            segment: None,
                            unknown_policy: None,
                            enabled: None,
                        },
                    },
                },
            };
            let e = dispatch(&ops, edit("99")).await.unwrap_err();
            assert!(e.to_string().contains("Nothing was changed"), "{e}");
            assert_eq!(
                seg_wifi::get_network(ops.store(), n.id)
                    .await
                    .unwrap()
                    .unwrap()
                    .band,
                "2g"
            );
            let t = dispatch(&ops, edit("36")).await.unwrap();
            assert!(
                t.contains("band 2g -> 5g") && t.contains("channel auto -> 36"),
                "{t}"
            );
            let after = seg_wifi::get_network(ops.store(), n.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!((after.band.as_str(), after.channel), ("5g", 36));
            assert_eq!(
                after.ssid, "HomeNet",
                "an edit keeps what it was not asked to change"
            );
            let t = dispatch(&ops, edit("36")).await.unwrap();
            assert!(t.contains("already has these settings"), "{t}");
            dispatch(
                &ops,
                SegCommands::Wifi {
                    action: WifiCommands::Network {
                        action: WifiNetworkCommands::Delete { id: n.id },
                    },
                },
            )
            .await
            .unwrap();
            assert!(seg_wifi::list_networks(ops.store())
                .await
                .unwrap()
                .is_empty());
        }
    }
}
