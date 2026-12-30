//! Rules that remove themselves: the store side (durations, the `fw_rule_expiry` table) is
//! `patronus_firewall::expiry`, shared with `patronus firewall rule`; the 30 s task that deletes the
//! rules whose time has come runs here, in the web service.

use patronus_config::ConfigStore;
use std::sync::Arc;

pub use patronus_firewall::expiry::{all, annotate, parse_duration, set, MAX_SECS, MIN_SECS};

pub const TICK_SECS: u64 = 30;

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
