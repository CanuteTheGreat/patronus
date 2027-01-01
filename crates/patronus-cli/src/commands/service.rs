//! `patronus service ...`: the twelve service pages of the web UI (IGMP proxy, L2TP, mDNS, NAT64,
//! NetFlow, OpenVPN, web proxy, syslog, UPnP, VRF, Wake-on-LAN, intrusion detection) from the
//! command line. The same code path as `/api/svc/<slug>`: `patronus_network::lan_ops::LanOps`
//! (validate, snapshot, write, apply, undo on failure) over the field tables of
//! `patronus_network::svc`. Nothing about a single service is typed here: fields, allowed values
//! and defaults are read from the service's own table.

use super::apply::open_store;
use super::netout;
use crate::outln;
use patronus_network::lan_ops::LanOps;
use patronus_network::svc::{self, Coll, Field, Kind, Spec, SECRET_MASK};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::Arc;

/// The services of this command group, in the order of the web UI's menu.
pub const SLUGS: &[&str] = &[
    "igmp", "ids", "l2tp", "mdns", "nat64", "netflow", "openvpn", "proxy", "syslog", "upnp", "vrf",
    "wol",
];

/// The same change step the web uses, as `cli`, with the firewall applier registered like the web does.
fn ops(store: patronus_config::ConfigStore) -> LanOps {
    LanOps::new(Arc::new(store), "cli").with_firewall(Arc::new(patronus_firewall::FirewallApplier))
}

/// The services this build of Patronus has (a small router image leaves some out), in menu order.
pub fn built() -> Vec<&'static str> {
    SLUGS
        .iter()
        .copied()
        .filter(|s| LanOps::svc_model(s).is_ok())
        .collect()
}

/// Accepts every known service name, so that a service this build lacks gets its own plain answer
/// from `spec_of` and not a parser dump.
pub fn parse_slug(s: &str) -> Result<String, String> {
    if SLUGS.contains(&s) {
        Ok(s.to_string())
    } else {
        Err(format!(
            "'{s}' is not a service; the services of this device are: {} (see `patronus service list`)",
            built().join(", ")
        ))
    }
}

fn spec_of(slug: &str) -> anyhow::Result<&'static Spec> {
    if !SLUGS.contains(&slug) {
        anyhow::bail!(
            "'{slug}' is not a service of this command; the services of this device are: {}",
            built().join(", ")
        );
    }
    match LanOps::svc_model(slug) {
        Ok(m) => Ok(m.spec()),
        Err(_) => anyhow::bail!(
            "the {slug} service is not part of this device's build; the services of this device are: {}",
            built().join(", ")
        ),
    }
}

fn yes_no(v: &Value) -> String {
    match v {
        Value::Bool(true) => "yes".into(),
        Value::Bool(false) => "no".into(),
        Value::String(s) if s.is_empty() => "-".into(),
        Value::String(s) => s.clone(),
        Value::Null => "-".into(),
        o => o.to_string(),
    }
}

fn field_of<'a>(fields: &'a [Field], key: &str, what: &str) -> anyhow::Result<&'a Field> {
    fields.iter().find(|f| f.key == key).ok_or_else(|| {
        anyhow::anyhow!(
            "{what} has no field '{key}'; the fields are: {} (see `patronus service info`)",
            fields.iter().map(|f| f.key).collect::<Vec<_>>().join(", ")
        )
    })
}

fn coll_of(spec: &'static Spec, key: &str) -> anyhow::Result<&'static Coll> {
    spec.colls.iter().find(|c| c.key == key).ok_or_else(|| {
        if spec.colls.is_empty() {
            anyhow::anyhow!(
                "{} has no tables of rows (see `patronus service show {}`)",
                spec.slug,
                spec.slug
            )
        } else {
            anyhow::anyhow!(
                "{} has no table '{key}'; the tables are: {}",
                spec.slug,
                spec.colls
                    .iter()
                    .map(|c| c.key)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    })
}

/// `KEY=VALUE` words into a JSON object, each value checked against the field (so a bad value is
/// refused here with the allowed values, before anything is written). A secret is never taken from
/// the command line: `KEY=-` reads it from stdin (or a hidden prompt).
fn parse_pairs(
    fields: &[Field],
    what: &str,
    pairs: &[String],
    read_secret: &mut dyn FnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Map<String, Value>> {
    let mut m = Map::new();
    for p in pairs {
        let Some((k, v)) = p.split_once('=') else {
            anyhow::bail!(
                "'{p}' is not KEY=VALUE, for example enabled=yes (see `patronus service info`)"
            );
        };
        let f = field_of(fields, k.trim(), what)?;
        let v = if f.kind == Kind::Secret {
            if v != "-" {
                anyhow::bail!(
                    "'{k}' is a secret and is not taken from the command line (it would show in `ps` and the shell history); write {k}=- and give it on stdin"
                );
            }
            read_secret(f.label)?
        } else {
            v.to_string()
        };
        // the same validation as the web: refuse here with the reason
        svc::check(f, &Value::String(v.clone())).map_err(|e| anyhow::anyhow!("{e}"))?;
        m.insert(f.key.into(), Value::String(v));
    }
    if m.is_empty() {
        anyhow::bail!("nothing to set; give at least one KEY=VALUE (see `patronus service info`)");
    }
    Ok(m)
}

fn stdin_secret(what: &str) -> anyhow::Result<String> {
    super::secret::read_secret(what, None, false)
}

/// The raw stored strings of the settings, secrets masked: what `set` compares with.
async fn current(ops: &LanOps, spec: &Spec) -> anyhow::Result<Map<String, Value>> {
    svc::raw_settings(ops.store(), spec)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

pub async fn list(ops: &LanOps, output: &str) -> anyhow::Result<String> {
    let mut rows = Vec::new();
    for slug in SLUGS {
        let Ok(m) = LanOps::svc_model(slug) else {
            continue;
        };
        let spec = m.spec();
        let on = enabled_of(ops, spec).await?;
        rows.push(json!({"slug": slug, "title": spec.title, "enabled": on}));
    }
    if netout::is_json(output) {
        return netout::to_text(&Value::Array(rows));
    }
    let mut out = String::new();
    for r in &rows {
        let on = match r["enabled"] {
            Value::Bool(true) => "on",
            Value::Bool(false) => "off",
            _ => "-",
        };
        outln!(
            out,
            "{:<9}{:<4}{}",
            r["slug"].as_str().unwrap_or(""),
            on,
            r["title"].as_str().unwrap_or("")
        );
    }
    Ok(out)
}

/// `Some(on)` for a service with a switch of its own, `None` for one without (syslog, VRF, Wake-on-LAN).
async fn enabled_of(ops: &LanOps, spec: &Spec) -> anyhow::Result<Option<bool>> {
    if !spec
        .fields
        .iter()
        .any(|f| f.key == "enabled" && f.kind == Kind::Bool)
    {
        return Ok(None);
    }
    let cur = current(ops, spec).await?;
    Ok(Some(patronus_network::lan::flag(
        cur.get("enabled").and_then(Value::as_str).unwrap_or(""),
    )))
}

fn field_line(out: &mut String, f: &Field) {
    outln!(out, "  {:<14}{}", f.key, f.label);
    let mut d = format!("    takes: {}", f.kind.words());
    if f.required {
        d.push_str("; required");
    }
    if !f.default.is_empty() {
        let shown = match f.kind {
            Kind::Bool => {
                if patronus_network::lan::flag(f.default) {
                    "yes"
                } else {
                    "no"
                }
            }
            _ => f.default,
        };
        d.push_str(&format!("; default {shown}"));
    }
    outln!(out, "{d}");
    if !f.help.is_empty() {
        outln!(out, "    {}", f.help);
    }
}

pub fn info(slug: &str, output: &str) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    if netout::is_json(output) {
        let mut v = svc::schema(spec);
        // the words of what each field takes, next to the page's own schema
        let words = |list: &mut Value, fields: &[Field]| {
            for (j, f) in list.as_array_mut().into_iter().flatten().zip(fields) {
                j["takes"] = Value::String(f.kind.words());
            }
        };
        words(&mut v["fields"], spec.fields);
        for (i, c) in spec.colls.iter().enumerate() {
            words(&mut v["collections"][i]["fields"], c.fields);
        }
        return netout::to_text(&v);
    }
    let mut out = String::new();
    outln!(out, "{} ({slug})", spec.title);
    outln!(out);
    outln!(out, "{}", spec.blurb);
    if !spec.fields.is_empty() {
        outln!(out);
        outln!(out, "Settings (patronus service set {slug} KEY=VALUE ...):");
        for f in spec.fields {
            field_line(&mut out, f);
        }
    }
    for c in spec.colls {
        outln!(out);
        outln!(
            out,
            "{} (table '{}': patronus service add {slug} {} KEY=VALUE ...):",
            c.title,
            c.key,
            c.key
        );
        for f in c.fields {
            field_line(&mut out, f);
        }
    }
    if !spec.actions.is_empty() {
        outln!(out);
        outln!(out, "Buttons (patronus service action {slug} NAME):");
        for (n, l) in spec.actions {
            outln!(out, "  {n:<14}{l}");
        }
    }
    Ok(out)
}

pub async fn show(ops: &LanOps, slug: &str, output: &str) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    let mut v = ops.svc_overview(slug).await?;
    if let Some(o) = v.as_object_mut() {
        o.remove("schema"); // `service info` has it
    }
    if netout::is_json(output) {
        return netout::to_text(&v);
    }
    let mut out = String::new();
    outln!(out, "{} ({slug})", spec.title);
    if !spec.fields.is_empty() {
        outln!(out, "Settings:");
        for f in spec.fields {
            outln!(
                out,
                "  {:<14}{:<20}{}",
                f.key,
                yes_no(&v["settings"][f.key]),
                f.label
            );
        }
    }
    for c in spec.colls {
        let rows = v["collections"][c.key]
            .as_array()
            .cloned()
            .unwrap_or_default();
        outln!(
            out,
            "{} ({}): {}",
            c.title,
            c.key,
            if rows.is_empty() { "none" } else { "" }
        );
        for r in rows {
            let cells: Vec<String> = c
                .fields
                .iter()
                .map(|f| format!("{}={}", f.key, yes_no(&r[f.key])))
                .collect();
            outln!(
                out,
                "  id {:<4}{}",
                r["id"].as_i64().unwrap_or(0),
                cells.join("  ")
            );
        }
    }
    Ok(out)
}

pub async fn status(ops: &LanOps, slug: &str, output: &str) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    let live = if spec.applier.is_empty() {
        Value::Null
    } else {
        ops.status(spec.applier).await.unwrap_or(Value::Null)
    };
    let on = enabled_of(ops, spec).await?;
    if netout::is_json(output) {
        return netout::to_text(&json!({"slug": slug, "enabled": on, "status": live}));
    }
    let mut out = String::new();
    let word = match on {
        Some(true) => "on",
        Some(false) => "off",
        None => "has no on/off switch (see `patronus service show`)",
    };
    outln!(out, "{} is {word}", spec.title);
    if live.is_null() {
        outln!(out, "The service reports no live state.");
    } else {
        outln!(out, "{}", serde_json::to_string_pretty(&live)?);
    }
    Ok(out)
}

/// Switch the service on or off (the page's "enabled" checkbox).
pub async fn switch(ops: &LanOps, slug: &str, on: bool) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    let Some(now) = enabled_of(ops, spec).await? else {
        anyhow::bail!(
            "{} has no on/off switch of its own: each row has its own 'enabled' (see `patronus service show {slug}`, change one with `patronus service change {slug} TABLE ID enabled={}`)",
            spec.title,
            if on { "yes" } else { "no" }
        );
    };
    let word = if on { "on" } else { "off" };
    if now == on {
        return Ok(format!(
            "{} is already {word}: nothing changed\n",
            spec.title
        ));
    }
    ops.svc_put(slug, json!({"enabled": on})).await?;
    Ok(format!("{} is now {word}\n", spec.title))
}

pub async fn set(
    ops: &LanOps,
    slug: &str,
    pairs: &[String],
    read_secret: &mut dyn FnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    if spec.fields.is_empty() {
        anyhow::bail!(
            "{} has no settings, only tables of rows (see `patronus service info {slug}`)",
            spec.title
        );
    }
    let body = parse_pairs(spec.fields, slug, pairs, read_secret)?;
    let cur = current(ops, spec).await?;
    let mut changes = Vec::new();
    for f in spec.fields {
        let Some(v) = body.get(f.key) else { continue };
        let new = svc::check(f, v).map_err(|e| anyhow::anyhow!("{e}"))?;
        let old = cur.get(f.key).and_then(Value::as_str).unwrap_or("");
        let secret = f.kind == Kind::Secret;
        if secret && new == SECRET_MASK {
            continue;
        }
        if new != old || secret {
            let show = |s: &str| -> String {
                if secret {
                    return if s.is_empty() {
                        "-".into()
                    } else {
                        SECRET_MASK.into()
                    };
                }
                match f.kind {
                    Kind::Bool => if patronus_network::lan::flag(s) {
                        "yes"
                    } else {
                        "no"
                    }
                    .into(),
                    _ if s.is_empty() => "-".into(),
                    _ => s.to_string(),
                }
            };
            changes.push(format!("{}: {} -> {}", f.key, show(old), show(&new)));
        }
    }
    if changes.is_empty() {
        return Ok(format!(
            "{} already has these values: nothing changed\n",
            spec.title
        ));
    }
    ops.svc_put(slug, Value::Object(body)).await?;
    let mut out = format!("{} changed and applied:\n", spec.title);
    for c in changes {
        outln!(out, "  {c}");
    }
    Ok(out)
}

pub async fn add(
    ops: &LanOps,
    slug: &str,
    table: &str,
    pairs: &[String],
    read_secret: &mut dyn FnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    let c = coll_of(spec, table)?;
    let body = parse_pairs(c.fields, &format!("{slug} {table}"), pairs, read_secret)?;
    let id = ops
        .svc_save_row(slug, table, None, Value::Object(body))
        .await?;
    Ok(format!(
        "{}: row {id} added to '{table}' and applied\n",
        spec.title
    ))
}

pub async fn change(
    ops: &LanOps,
    slug: &str,
    table: &str,
    id: i64,
    pairs: &[String],
    read_secret: &mut dyn FnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    let c = coll_of(spec, table)?;
    let body = parse_pairs(c.fields, &format!("{slug} {table}"), pairs, read_secret)?;
    let rows = svc::raw_rows(ops.store(), c)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let Some(old) = rows.iter().find(|r| r["id"].as_i64() == Some(id)) else {
        anyhow::bail!(
            "no row {id} in '{table}' of {slug}; see `patronus service show {slug}` for the ids"
        );
    };
    let same = body.iter().all(|(k, v)| {
        let f = c.fields.iter().find(|f| f.key == k.as_str());
        match f {
            Some(f) if f.kind != Kind::Secret => {
                svc::check(f, v).ok().as_deref() == old[k].as_str()
            }
            _ => false,
        }
    });
    if same {
        return Ok(format!(
            "{}: row {id} of '{table}' already has these values: nothing changed\n",
            spec.title
        ));
    }
    ops.svc_save_row(slug, table, Some(id), Value::Object(body))
        .await?;
    Ok(format!(
        "{}: row {id} of '{table}' changed and applied\n",
        spec.title
    ))
}

pub async fn remove(ops: &LanOps, slug: &str, table: &str, id: i64) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    coll_of(spec, table)?;
    ops.svc_delete_row(slug, table, id).await.map_err(|e| {
        if e.to_string().contains("no ") {
            anyhow::anyhow!("no row {id} in '{table}' of {slug}; see `patronus service show {slug}` for the ids")
        } else {
            e
        }
    })?;
    Ok(format!(
        "{}: row {id} removed from '{table}' and applied\n",
        spec.title
    ))
}

/// A button of the page (`wake`, `test`). `pairs` become the request body; whole numbers stay numbers.
pub async fn action(
    ops: &LanOps,
    slug: &str,
    name: &str,
    pairs: &[String],
) -> anyhow::Result<String> {
    let spec = spec_of(slug)?;
    if !spec.actions.iter().any(|(n, _)| *n == name) {
        anyhow::bail!(
            "{} has no button '{name}'{}",
            spec.title,
            if spec.actions.is_empty() {
                String::new()
            } else {
                format!(
                    "; the buttons are: {}",
                    spec.actions
                        .iter()
                        .map(|a| a.0)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
    }
    let mut body = Map::new();
    for p in pairs {
        let (k, v) = p
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("'{p}' is not KEY=VALUE, for example id=1"))?;
        let v = v
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(v.to_string()));
        body.insert(k.to_string(), v);
    }
    let v = ops.svc_action(slug, name, Value::Object(body)).await?;
    Ok(format!(
        "{}: '{name}' done\n{}\n",
        spec.title,
        serde_json::to_string_pretty(&v)?
    ))
}

/// The action of the command group, given to `run` by the area file.
pub async fn run(
    action_cmd: crate::areas::service::ServiceCommands,
    db: Option<PathBuf>,
) -> anyhow::Result<()> {
    use crate::areas::service::ServiceCommands as C;
    let store = open_store(db.as_deref()).await?;
    let ops = ops(store);
    let mut secret = |what: &str| stdin_secret(what);
    let text = match action_cmd {
        C::List { output } => list(&ops, &output).await,
        C::Info { slug, output } => info(&slug, &output),
        C::Show { slug, output } => show(&ops, &slug, &output).await,
        C::Status { slug, output } => status(&ops, &slug, &output).await,
        C::On { slug } => switch(&ops, &slug, true).await,
        C::Off { slug } => switch(&ops, &slug, false).await,
        C::Set { slug, values } => set(&ops, &slug, &values, &mut secret).await,
        C::Add {
            slug,
            table,
            values,
        } => add(&ops, &slug, &table, &values, &mut secret).await,
        C::Change {
            slug,
            table,
            id,
            values,
        } => change(&ops, &slug, &table, id, &values, &mut secret).await,
        C::Remove { slug, table, id } => remove(&ops, &slug, &table, id).await,
        C::Action { slug, name, values } => action(&ops, &slug, &name, &values).await,
        C::IdsAlerts {
            window,
            from,
            to,
            src,
            dst,
            sid,
            q,
            action,
            limit,
            offset,
            output,
        } => {
            ids_alerts(
                &ops,
                IdsQuery {
                    window,
                    from,
                    to,
                    src,
                    dst,
                    sid,
                    q,
                    action,
                    limit,
                    offset,
                },
                &output,
            )
            .await
        }
        C::OpenvpnExport { name, file } => openvpn_export(&ops, &name, &file).await,
    };
    ops.store.close().await;
    print!("{}", text?);
    Ok(())
}

/// The options of `service ids-alerts`.
#[cfg_attr(not(feature = "intrusion-detection"), allow(dead_code))]
pub struct IdsQuery {
    pub window: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub sid: Option<i64>,
    pub q: Option<String>,
    pub action: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[cfg(feature = "intrusion-detection")]
async fn ids_alerts(ops: &LanOps, a: IdsQuery, output: &str) -> anyhow::Result<String> {
    use patronus_network::ids_alerts as ids;
    let time = |what: &str, v: &Option<String>| -> anyhow::Result<Option<i64>> {
        v.as_deref()
            .map(|t| {
                ids::parse_time(t).ok_or_else(|| {
                    anyhow::anyhow!("--{what}: {t:?} is not a time (like 2027-01-05T08:00)")
                })
            })
            .transpose()
    };
    let mut from = time("from", &a.from)?;
    if let Some(w) = &a.window {
        let secs = ids::window_secs(w).ok_or_else(|| {
            anyhow::anyhow!("--window: {w:?} is not a span (like 30m, 24h or 7d)")
        })?;
        from = Some(chrono::Utc::now().timestamp() - secs);
    }
    let f = ids::Filter {
        from,
        to: time("to", &a.to)?,
        src: a.src,
        dst: a.dst,
        sid: a.sid,
        q: a.q,
        action: a.action,
        limit: a.limit,
        offset: a.offset,
    };
    let (total, rows) = ids::query(&ops.store, &f).await?;
    if netout::is_json(output) {
        return netout::to_text(&serde_json::json!({
            "total": total,
            "limit": a.limit.clamp(1, 1000),
            "offset": a.offset.max(0),
            "alerts": rows
        }));
    }
    if rows.is_empty() {
        return Ok(format!("No alerts match ({total} in all).\n"));
    }
    let mut out = format!("{total} alerts match; showing {}\n", rows.len());
    for r in &rows {
        let g = |k: &str| match &r[k] {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => "-".into(),
            v => v.to_string(),
        };
        out.push_str(&format!(
            "{}  {:<8} {} -> {}  [{}] {}\n",
            g("ts"),
            g("action"),
            g("src_ip"),
            g("dst_ip"),
            g("sid"),
            g("signature")
        ));
    }
    Ok(out)
}

#[cfg(not(feature = "intrusion-detection"))]
async fn ids_alerts(_: &LanOps, _: IdsQuery, _: &str) -> anyhow::Result<String> {
    anyhow::bail!("intrusion detection is not part of this device's build")
}

#[cfg(feature = "vpn-openvpn")]
async fn openvpn_export(
    ops: &LanOps,
    name: &str,
    file: &std::path::Path,
) -> anyhow::Result<String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._:@+-".contains(c))
    {
        anyhow::bail!("{name:?} is not a VPN user name (see `patronus service show openvpn`)");
    }
    let p = patronus_network::openvpn_server::export_profile(&ops.store, name)
        .await
        .map_err(|e| {
            if e.to_string().contains("no such OpenVPN client") {
                anyhow::anyhow!("{e}; see `patronus service show openvpn` for the users")
            } else {
                anyhow::anyhow!("{e}")
            }
        })?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(file)
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", file.display()))?;
    f.write_all(p.as_bytes())?;
    Ok(format!(
        "Wrote {} for {name}; it holds the user's private key, so only its owner can read it\n",
        file.display()
    ))
}

#[cfg(not(feature = "vpn-openvpn"))]
async fn openvpn_export(_: &LanOps, _: &str, _: &std::path::Path) -> anyhow::Result<String> {
    anyhow::bail!("the OpenVPN server is not part of this device's build")
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use patronus_config::{Applier, ApplyReport, ConfigStore, Phase};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// An applier that stands in for the daemon of one service.
    struct Fake {
        name: &'static str,
        fail: AtomicBool,
        runs: AtomicUsize,
    }
    #[async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            self.name
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(patronus_core::Error::Config("the daemon refused it".into()));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
        async fn status(&self, _s: &ConfigStore) -> patronus_core::Result<Value> {
            Ok(json!({"running": true}))
        }
    }

    async fn setup(name: &'static str) -> (LanOps, Arc<Fake>) {
        let store = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        let fake = Arc::new(Fake {
            name,
            fail: AtomicBool::new(false),
            runs: AtomicUsize::new(0),
        });
        (
            LanOps::with_appliers(store, vec![fake.clone()], "cli"),
            fake,
        )
    }

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn no_secret(_: &str) -> anyhow::Result<String> {
        anyhow::bail!("no secret expected")
    }

    #[tokio::test]
    #[cfg(feature = "netflow")]
    async fn set_then_show_returns_it_and_says_what_changed() {
        let (ops, fake) = setup("netflow").await;
        let out = set(
            &ops,
            "netflow",
            &v(&["collector=10.0.0.9", "version=10"]),
            &mut no_secret,
        )
        .await
        .unwrap();
        assert!(
            out.contains("collector: - -> 10.0.0.9") && out.contains("version: 9 -> 10"),
            "{out}"
        );
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        let j = show(&ops, "netflow", "json").await.unwrap();
        let j: Value = serde_json::from_str(&j).unwrap();
        assert_eq!(j["settings"]["collector"], "10.0.0.9");
        assert_eq!(j["settings"]["version"], "10");
        assert_eq!(j["settings"]["port"], 2055, "the default of the table");
        assert!(j.get("schema").is_none());
        // the store holds it, a revision was written for the undo
        assert!(!ops.store().list_revisions().await.unwrap().is_empty());
        // again: said, not applied again
        let out = set(&ops, "netflow", &v(&["collector=10.0.0.9"]), &mut no_secret)
            .await
            .unwrap();
        assert!(out.contains("already"), "{out}");
        assert_eq!(fake.runs.load(Ordering::SeqCst), 1);
        let text = show(&ops, "netflow", "text").await.unwrap();
        assert!(
            text.contains("collector") && text.contains("10.0.0.9"),
            "{text}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "upnp")]
    async fn on_and_off_flip_the_enabled_state() {
        let (ops, fake) = setup("upnp").await;
        assert!(switch(&ops, "upnp", false)
            .await
            .unwrap()
            .contains("already off"));
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
        assert!(switch(&ops, "upnp", true).await.unwrap().contains("now on"));
        let st: Value = serde_json::from_str(&status(&ops, "upnp", "json").await.unwrap()).unwrap();
        assert_eq!(st["enabled"], true);
        assert_eq!(st["status"]["running"], true);
        assert!(switch(&ops, "upnp", true)
            .await
            .unwrap()
            .contains("already on"));
        assert!(switch(&ops, "upnp", false)
            .await
            .unwrap()
            .contains("now off"));
        let st: Value = serde_json::from_str(&status(&ops, "upnp", "json").await.unwrap()).unwrap();
        assert_eq!(st["enabled"], false);
        assert_eq!(fake.runs.load(Ordering::SeqCst), 2);
        // the list shows it too
        let l: Value = serde_json::from_str(&list(&ops, "json").await.unwrap()).unwrap();
        let u = l
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["slug"] == "upnp")
            .unwrap();
        assert_eq!(u["enabled"], false);
    }

    #[tokio::test]
    #[cfg(feature = "syslog")]
    async fn a_service_without_a_switch_says_so() {
        let (ops, _f) = setup("syslog").await;
        let e = switch(&ops, "syslog", true).await.unwrap_err().to_string();
        assert!(
            e.contains("no on/off switch") && e.contains("service change syslog"),
            "{e}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "netflow")]
    async fn bad_values_and_names_list_what_is_allowed() {
        let (ops, fake) = setup("netflow").await;
        let e = set(&ops, "netflow", &v(&["version=11"]), &mut no_secret)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("5, 9, 10"), "{e}");
        let e = set(&ops, "netflow", &v(&["nosuch=1"]), &mut no_secret)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("enabled, interface, collector, port, version"),
            "{e}"
        );
        let e = set(&ops, "netflow", &v(&["port"]), &mut no_secret)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("KEY=VALUE"), "{e}");
        let e = spec_of("cron").unwrap_err().to_string();
        assert!(e.contains("wol") && e.contains(built()[0]), "{e}");
        // nothing was written or applied
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
        let j: Value = serde_json::from_str(&show(&ops, "netflow", "json").await.unwrap()).unwrap();
        assert_eq!(j["settings"]["version"], "9", "the default is still there");
    }

    #[tokio::test]
    #[cfg(feature = "netflow")]
    async fn a_failed_apply_puts_the_old_values_back() {
        let (ops, fake) = setup("netflow").await;
        set(&ops, "netflow", &v(&["collector=10.0.0.9"]), &mut no_secret)
            .await
            .unwrap();
        fake.fail.store(true, Ordering::SeqCst);
        let e = set(
            &ops,
            "netflow",
            &v(&["collector=10.0.0.77"]),
            &mut no_secret,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("refused"), "{e}");
        let j: Value = serde_json::from_str(&show(&ops, "netflow", "json").await.unwrap()).unwrap();
        // the change was undone: the old collector is back, and the daemon was re-applied with it
        assert_eq!(j["settings"]["collector"], "10.0.0.9");
        assert!(fake.runs.load(Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    #[cfg(feature = "syslog")]
    async fn rows_are_added_changed_and_removed() {
        let (ops, fake) = setup("syslog").await;
        let out = add(
            &ops,
            "syslog",
            "targets",
            &v(&["host=Log.Example.com", "port=1514"]),
            &mut no_secret,
        )
        .await
        .unwrap();
        assert!(out.contains("row 1 added"), "{out}");
        let j: Value = serde_json::from_str(&show(&ops, "syslog", "json").await.unwrap()).unwrap();
        assert_eq!(j["collections"]["targets"][0]["host"], "log.example.com");
        assert_eq!(j["collections"]["targets"][0]["port"], 1514);
        assert_eq!(
            j["collections"]["targets"][0]["proto"], "udp",
            "default of the table"
        );
        let out = change(
            &ops,
            "syslog",
            "targets",
            1,
            &v(&["proto=tcp"]),
            &mut no_secret,
        )
        .await
        .unwrap();
        assert!(out.contains("changed"), "{out}");
        let j: Value = serde_json::from_str(&show(&ops, "syslog", "json").await.unwrap()).unwrap();
        assert_eq!(j["collections"]["targets"][0]["proto"], "tcp");
        let out = change(
            &ops,
            "syslog",
            "targets",
            1,
            &v(&["proto=tcp"]),
            &mut no_secret,
        )
        .await
        .unwrap();
        assert!(out.contains("already"), "{out}");
        let runs = fake.runs.load(Ordering::SeqCst);
        // failures: unknown id, unknown table, bad value, missing required
        let e = change(
            &ops,
            "syslog",
            "targets",
            9,
            &v(&["proto=tcp"]),
            &mut no_secret,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("no row 9") && e.contains("service show syslog"),
            "{e}"
        );
        let e = remove(&ops, "syslog", "targets", 9)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no row 9"), "{e}");
        let e = add(&ops, "syslog", "nosuch", &v(&["host=a"]), &mut no_secret)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("the tables are: targets"), "{e}");
        let e = add(
            &ops,
            "syslog",
            "targets",
            &v(&["host=a.b", "proto=icmp"]),
            &mut no_secret,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("udp, tcp"), "{e}");
        let e = add(&ops, "syslog", "targets", &v(&["port=5"]), &mut no_secret)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("required"), "{e}");
        assert_eq!(
            fake.runs.load(Ordering::SeqCst),
            runs,
            "nothing applied for a refused change"
        );
        let out = remove(&ops, "syslog", "targets", 1).await.unwrap();
        assert!(out.contains("row 1 removed"), "{out}");
        let j: Value = serde_json::from_str(&show(&ops, "syslog", "json").await.unwrap()).unwrap();
        assert_eq!(j["collections"]["targets"], json!([]));
    }

    #[tokio::test]
    #[cfg(feature = "l2tp")]
    async fn a_secret_is_never_taken_from_the_arguments() {
        let (ops, _f) = setup("l2tp").await;
        let e = add(
            &ops,
            "l2tp",
            "users",
            &v(&["username=bob", "password=hunter22hunter"]),
            &mut no_secret,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("not taken from the command line"), "{e}");
        let mut give = |_: &str| Ok("good-secret-1".to_string());
        add(
            &ops,
            "l2tp",
            "users",
            &v(&["username=bob", "password=-"]),
            &mut give,
        )
        .await
        .unwrap();
        let j: Value = serde_json::from_str(&show(&ops, "l2tp", "json").await.unwrap()).unwrap();
        assert_eq!(
            j["collections"]["users"][0]["password"], SECRET_MASK,
            "never shown"
        );
        let raw = svc::raw_rows(
            ops.store(),
            &LanOps::svc_model("l2tp").unwrap().spec().colls[0],
        )
        .await
        .unwrap();
        assert_eq!(raw[0]["password"], "good-secret-1", "but stored");
    }

    #[tokio::test]
    #[cfg(feature = "nat64")]
    async fn a_service_with_cross_field_rules_keeps_them() {
        let (ops, _f) = setup("nat64").await;
        let e = set(&ops, "nat64", &v(&["prefix=64:ff9b::/64"]), &mut no_secret)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("/96") || e.contains("prefix"), "{e}");
        set(&ops, "nat64", &v(&["prefix=64:ff9b::/96"]), &mut no_secret)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[cfg(feature = "upnp")]
    async fn a_port_range_must_not_be_upside_down() {
        let (ops, _f) = setup("upnp").await;
        let e = set(
            &ops,
            "upnp",
            &v(&["port_min=5000", "port_max=2000"]),
            &mut no_secret,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("above the highest"), "{e}");
    }

    #[tokio::test]
    async fn buttons_and_info_cover_every_service() {
        let (ops, _f) = setup("wol").await;
        let e = action(&ops, "wol", "dance", &[])
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("the buttons are: wake"), "{e}");
        let e = action(&ops, "wol", "wake", &v(&["id=7"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no host 7"), "{e}");
        #[cfg(feature = "nat64")]
        {
            let e = action(&ops, "nat64", "wake", &[])
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains("no button"), "{e}");
        }
        for slug in built() {
            let t = info(slug, "text").unwrap();
            assert!(t.contains(&format!("({slug})")), "{slug}: {t}");
            let j: Value = serde_json::from_str(&info(slug, "json").unwrap()).unwrap();
            assert_eq!(j["slug"], slug);
            assert!(j["title"].as_str().unwrap().len() > 2);
        }
        // every field of every service has words for what it takes
        let l = list(&ops, "text").await.unwrap();
        assert_eq!(l.lines().count(), built().len(), "{l}");
    }

    #[test]
    fn netflow_info_names_its_values() {
        #[cfg(feature = "netflow")]
        {
            let t = info("netflow", "text").unwrap();
            assert!(
                t.contains("one of 5, 9, 10") && t.contains("default 2055"),
                "{t}"
            );
        }
    }

    #[tokio::test]
    async fn a_service_this_build_lacks_is_said_plainly() {
        // wake-on-LAN is in every build; the others depend on the build's features
        assert!(built().contains(&"wol"));
        let (ops, _f) = setup("wol").await;
        for slug in SLUGS.iter().filter(|s| !built().contains(s)) {
            let e = show(&ops, slug, "text").await.unwrap_err().to_string();
            assert!(
                e.contains("not part of this device's build") && e.contains("wol"),
                "{e}"
            );
            assert!(info(slug, "text").is_err());
        }
        assert!(parse_slug("cron").unwrap_err().contains("wol"));
        assert!(parse_slug("wol").is_ok());
    }
}
