//! Rules that remove themselves. Table `fw_rule_expiry` (migration 0126, configuration:
//! it travels with the rule through export, rollback and restore). A web task checks it
//! every 30 s and deletes a rule whose time has come, as a generation named
//! "Rule N 'name' expired".

use patronus_config::ConfigStore;
use serde_json::Value;
use sqlx::Row;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const MIN_SECS: i64 = 30;
pub const MAX_SECS: i64 = 366 * 86400;
pub const TICK_SECS: u64 = 30;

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

/// Delete every rule whose time has come; returns the ids removed.
pub async fn run_due(state: &crate::AppState, now: i64) -> Vec<u32> {
    let exp = all(&state.config_store).await;
    let live: Vec<u32> = state
        .firewall
        .list_rules()
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| r.id)
        .collect();
    let mut done = Vec::new();
    for (id, at) in exp {
        if !live.contains(&(id as u32)) {
            // the rule went by hand: forget its timer
            let _ = set(&state.config_store, id, None).await;
            continue;
        }
        if at > now {
            continue;
        }
        let name = state
            .firewall
            .list_rules()
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|r| u64::from(r.id) == id)
            .map(|r| r.name)
            .unwrap_or_default();
        let r = patronus_config::generations::ACTOR
            .scope("rule expiry".to_string(), async {
                let r = state.firewall.delete_rule(id as u32).await;
                if r.is_ok() {
                    let _ = set(&state.config_store, id, None).await;
                    let _ = state.config_store.finish_change_set().await;
                    if let Ok(Some(g)) = state.config_store.live_generation().await {
                        let _ = state
                            .config_store
                            .set_generation_message(g.id, &format!("Rule {id} '{name}' expired"))
                            .await;
                    }
                }
                r
            })
            .await;
        match r {
            Ok(()) => {
                tracing::info!("firewall rule {id} '{name}' expired and was removed");
                done.push(id as u32);
            }
            Err(e) => tracing::warn!("firewall rule {id} expired but could not be removed: {e}"),
        }
    }
    done
}

pub fn spawn(state: crate::AppState) {
    let _keep: Arc<ConfigStore> = state.config_store.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(TICK_SECS));
        loop {
            tick.tick().await;
            run_due(&state, chrono::Utc::now().timestamp()).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn durations() {
        assert_eq!(parse_duration(&json!(600)).unwrap(), 600);
        assert_eq!(parse_duration(&json!("30m")).unwrap(), 1800);
        assert_eq!(parse_duration(&json!("2h")).unwrap(), 7200);
        assert_eq!(parse_duration(&json!("1d")).unwrap(), 86400);
        assert!(parse_duration(&json!("5")).is_err());
        assert!(parse_duration(&json!("never")).is_err());
        assert!(parse_duration(&json!(9_999_999_999i64)).is_err());
    }
}
