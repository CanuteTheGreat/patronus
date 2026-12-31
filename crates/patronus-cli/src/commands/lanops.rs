//! What the commands for names, time and traffic (`dns`, `ddns`, `ntp`, `qos`) share: the same change step
//! the web page uses (`patronus_network::lan_ops::LanOps`, actor `cli`) and the printing of what changed.

use super::apply::open_store;
use patronus_network::lan_ops::LanOps;
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;

/// The change step of the web, as `cli`, with the firewall applier registered like the web does.
pub async fn ops(db: Option<&Path>) -> anyhow::Result<LanOps> {
    let store = open_store(db).await?;
    Ok(LanOps::new(Arc::new(store), "cli")
        .with_firewall(Arc::new(patronus_firewall::FirewallApplier)))
}

pub fn mapped(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

fn flat(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flat(&p, x, out);
            }
        }
        other => out.push((prefix.to_string(), show(other))),
    }
}

/// A value as a person reads it: lists comma separated, empty as `-`.
pub fn show(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) if s.is_empty() => "-".into(),
        Value::String(s) => s.clone(),
        Value::Array(a) if a.is_empty() => "-".into(),
        Value::Array(a) => a.iter().map(show).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    }
}

/// `mode auto -> resolver, cache_size 10000 -> 500`; empty when nothing differs.
pub fn changed(before: &Value, after: &Value) -> String {
    let (mut a, mut b) = (Vec::new(), Vec::new());
    flat("", before, &mut a);
    flat("", after, &mut b);
    let mut parts = Vec::new();
    for (k, new) in &b {
        let old = a.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
        if old != Some(new.as_str()) {
            parts.push(format!(
                "{} {} -> {}",
                k.replace('_', " "),
                old.unwrap_or("-"),
                new
            ));
        }
    }
    parts.join(", ")
}

/// The line after a settings change: what changed, or that it already was so.
pub fn settings_report(what: &str, before: &Value, after: &Value) -> String {
    let c = changed(before, after);
    if c.is_empty() {
        format!("{what}: already like that, nothing changed\n")
    } else {
        format!("{what} changed: {c}\n")
    }
}

/// The text of a `-o json` choice.
pub fn json_or(output: &str, v: &Value, text: impl FnOnce() -> String) -> anyhow::Result<String> {
    if super::netout::is_json(output) {
        super::netout::to_text(v)
    } else {
        Ok(text())
    }
}

/// An unknown id says what to do.
pub fn unknown_id(e: anyhow::Error, what: &str, list: &str) -> anyhow::Error {
    let t = e.to_string();
    if t.contains("not found") || t.contains("no shaper") {
        anyhow::anyhow!("no {what} with that id; see `patronus {list}` for the ids")
    } else {
        e
    }
}
