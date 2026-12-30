//! Rules that remove themselves. Table `fw_rule_expiry` (migration 0126, configuration:
//! it travels with the rule through export, rollback and restore). A web task checks it
//! every 30 s and deletes a rule whose time has come, as a generation named
//! "Rule N 'name' expired". Shared by the web page and `patronus firewall rule`.

use patronus_config::ConfigStore;
use serde_json::Value;
use sqlx::Row;
use std::collections::BTreeMap;

pub const MIN_SECS: i64 = 30;
pub const MAX_SECS: i64 = 366 * 86400;

/// `600`, `"90"`, `"30m"`, `"2h"`, `"1d"`, `"1w"` to seconds.
pub fn parse_duration(v: &Value) -> Result<i64, String> {
    let secs = match v {
        Value::Number(n) => n
            .as_i64()
            .ok_or("expires_in must be a whole number of seconds")?,
        Value::String(s) => {
            let t = s.trim().to_ascii_lowercase();
            let (num, mult) = match t.chars().last() {
                Some('s') => (&t[..t.len() - 1], 1),
                Some('m') => (&t[..t.len() - 1], 60),
                Some('h') => (&t[..t.len() - 1], 3600),
                Some('d') => (&t[..t.len() - 1], 86400),
                Some('w') => (&t[..t.len() - 1], 7 * 86400),
                _ => (t.as_str(), 1),
            };
            num.trim()
                .parse::<i64>()
                .map_err(|_| format!("Invalid expires_in {s:?}: use seconds or 30m, 2h, 1d"))?
                * mult
        }
        _ => return Err("Invalid expires_in: use seconds or 30m, 2h, 1d".into()),
    };
    if !(MIN_SECS..=MAX_SECS).contains(&secs) {
        return Err(format!(
            "Invalid expires_in: between {MIN_SECS} seconds and a year ({secs} given)"
        ));
    }
    Ok(secs)
}

pub async fn set(store: &ConfigStore, rule_id: u64, at: Option<i64>) -> Result<(), String> {
    let p = store.pool().map_err(|e| e.to_string())?;
    match at {
        Some(at) => sqlx::query(
            "INSERT INTO fw_rule_expiry (rule_id, expires_at) VALUES (?, ?)
             ON CONFLICT(rule_id) DO UPDATE SET expires_at = excluded.expires_at",
        )
        .bind(rule_id as i64)
        .bind(at)
        .execute(p)
        .await
        .map(|_| ()),
        None => sqlx::query("DELETE FROM fw_rule_expiry WHERE rule_id = ?")
            .bind(rule_id as i64)
            .execute(p)
            .await
            .map(|_| ()),
    }
    .map_err(|e| e.to_string())
}

pub async fn all(store: &ConfigStore) -> BTreeMap<u64, i64> {
    let Ok(p) = store.pool() else {
        return BTreeMap::new();
    };
    sqlx::query("SELECT rule_id, expires_at FROM fw_rule_expiry")
        .fetch_all(p)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| {
            (
                r.get::<i64, _>("rule_id") as u64,
                r.get::<i64, _>("expires_at"),
            )
        })
        .collect()
}

/// Add `expires_at` / `expires_in` (seconds left) to every rule object in a list.
pub fn annotate(list: Vec<Value>, exp: &BTreeMap<u64, i64>, now: i64) -> Vec<Value> {
    list.into_iter()
        .map(|mut v| {
            if let (Some(id), Some(o)) = (v.get("id").and_then(Value::as_u64), v.as_object_mut()) {
                if let Some(at) = exp.get(&id) {
                    o.insert("expires_at".into(), (*at).into());
                    o.insert("expires_in".into(), (*at - now).max(0).into());
                }
            }
            v
        })
        .collect()
}
