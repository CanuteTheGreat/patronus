//! Certificate manager glue (lane y): making the services pick a managed
//! certificate up ("use for"), deploying a renewed one, and the background task
//! (expiry warnings, CRL upkeep, ACME renewals).
//!
//! The certificate logic itself is `patronus_network::{certmgr, acme}`; this file
//! is what only the web process can do: write `web.*` through the same
//! mechanism as `PUT /api/system/web`, wake the TLS listener's reloader, re-apply
//! the OpenVPN / IPsec / reverse-proxy appliers and the firewall.

use super::{telemetry, AppState};
use async_trait::async_trait;
use patronus_config::ConfigStore;
use patronus_core::Result as CoreResult;
use patronus_network::{acme, certmgr};
use serde_json::{json, Value};
use std::sync::Arc;

fn e(x: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{x}")
}

/// Hooks for the ACME code: firewall re-apply for the HTTP-01 window, and
/// redeploying a renewed certificate to everything that uses it.
pub struct WebHooks {
    pub state: AppState,
}

#[async_trait]
impl acme::Hooks for WebHooks {
    async fn firewall_changed(&self) -> CoreResult<()> {
        // a missing firewall applier (tests) is not an error; a failing one is
        match self.state.lan.reapply("firewall").await {
            Ok(_) => Ok(()),
            Err(err) if err.to_string().contains("not built into this binary") => Ok(()),
            Err(err) => Err(patronus_core::Error::Firewall(err.to_string())),
        }
    }

    async fn deployed(&self, cert_id: i64) -> Vec<String> {
        deploy(&self.state, cert_id).await
    }
}

/// Make everything that uses certificate `cert_id` take up its (changed) files.
pub async fn deploy(state: &AppState, cert_id: i64) -> Vec<String> {
    let mut done = Vec::new();
    let uses = match certmgr::list_uses(&state.config_store).await {
        Ok(u) => u,
        Err(err) => {
            tracing::warn!("certificates: {err}");
            return done;
        }
    };
    for u in uses.iter().filter(|u| u["cert_id"] == json!(cert_id)) {
        let target = u["target"].as_str().unwrap_or_default();
        match apply_target(state, target).await {
            Ok(msg) => done.push(msg),
            Err(err) => {
                tracing::warn!("certificates: deploying to {target}: {err}");
                done.push(format!("{target}: FAILED ({err})"));
            }
        }
    }
    done
}

/// (Re)apply what `target` uses from the store. Returns a line for the log / UI.
pub async fn apply_target(state: &AppState, target: &str) -> anyhow::Result<String> {
    let store = state.config_store.clone();
    let used = certmgr::use_of(&store, target).await.map_err(e)?;
    match target {
        "web" => {
            let (c, k) = match used.and_then(|u| u.0) {
                Some(id) => (
                    certmgr::cert_fullchain_path(id).display().to_string(),
                    certmgr::cert_key_path(id).display().to_string(),
                ),
                None => (String::new(), String::new()),
            };
            state
                .lan
                .save_web(patronus_config::webui::WebInput {
                    tls_cert: Some(c.clone()),
                    tls_key: Some(k),
                    ..Default::default()
                })
                .await?;
            crate::tls::RELOAD.notify_one();
            Ok(if c.is_empty() {
                "web UI: back to the built-in certificate".to_string()
            } else {
                "web UI: the listeners reload the certificate (no restart)".to_string()
            })
        }
        "openvpn" => {
            state.lan.reapply("openvpn").await?;
            Ok("OpenVPN server: configuration re-applied and the daemon reloaded".into())
        }
        "ipsec" => {
            state
                .tunnels
                .change(
                    crate::state::tunnels::Kind::Ipsec,
                    "use a managed certificate",
                    |_s| async { Ok(()) },
                )
                .await?;
            Ok("IPsec: swanctl credentials reloaded".into())
        }
        t if t.starts_with("revproxy:") => {
            state.lan.reapply("revproxy").await?;
            Ok(format!("reverse proxy ({}): HAProxy reloaded", &t[9..]))
        }
        t => anyhow::bail!("unknown target {t}"),
    }
}

/// "Use for": validate, remember, apply; undo the record when applying fails.
pub async fn set_use(
    state: &AppState,
    target: &str,
    cert: &str,
    ca: &str,
) -> anyhow::Result<Value> {
    let store = &state.config_store;
    let before = certmgr::use_of(store, target).await.map_err(e)?;
    let (c, a) = certmgr::set_use(store, target, cert, ca).await.map_err(e)?;
    // reverse proxy: the frontend's certificate file is the managed bundle
    let old_cert_file = if let Some(front) = target.strip_prefix("revproxy:") {
        let Some(c) = &c else {
            anyhow::bail!("Invalid revproxy: pick a certificate");
        };
        let old: Option<(Option<String>, i64)> =
            sqlx::query_as("SELECT cert_file, tls FROM revproxy_frontends WHERE name = ?")
                .bind(front)
                .fetch_optional(store.pool().map_err(e)?)
                .await
                .map_err(e)?;
        let Some(old) = old else {
            restore_use(store, target, before).await;
            anyhow::bail!("Invalid revproxy: no reverse proxy frontend named {front:?}");
        };
        sqlx::query("UPDATE revproxy_frontends SET cert_file = ?, tls = 1 WHERE name = ?")
            .bind(certmgr::cert_haproxy_path(c.id).display().to_string())
            .bind(front)
            .execute(store.pool().map_err(e)?)
            .await
            .map_err(e)?;
        Some(old)
    } else {
        None
    };
    let res = apply_target(state, target).await;
    match res {
        Ok(msg) => {
            let _ = store
                .audit(
                    "web",
                    "use",
                    "certificate",
                    Some(target),
                    &json!({"cert": c.as_ref().map(|c| &c.name), "ca": a.as_ref().map(|a| &a.name)}),
                )
                .await;
            Ok(json!({"ok": true, "target": target, "applied": msg}))
        }
        Err(err) => {
            restore_use(store, target, before).await;
            if let (Some(front), Some((file, tls))) =
                (target.strip_prefix("revproxy:"), old_cert_file)
            {
                let _ = sqlx::query(
                    "UPDATE revproxy_frontends SET cert_file = ?, tls = ? WHERE name = ?",
                )
                .bind(file)
                .bind(tls)
                .bind(front)
                .execute(store.pool().map_err(e)?)
                .await;
            }
            Err(err)
        }
    }
}

async fn restore_use(
    store: &ConfigStore,
    target: &str,
    before: Option<(Option<i64>, Option<i64>)>,
) {
    match before {
        Some((c, a)) => {
            let _ = sqlx::query(
                "INSERT INTO pki_uses (target, cert_id, ca_id, applied_at, detail) VALUES (?,?,?,?, '') \
                 ON CONFLICT(target) DO UPDATE SET cert_id=excluded.cert_id, ca_id=excluded.ca_id",
            )
            .bind(target)
            .bind(c)
            .bind(a)
            .bind(certmgr::now())
            .execute(store.pool().unwrap())
            .await;
        }
        None => {
            let _ = certmgr::clear_use(store, target).await;
        }
    }
}

/// Stop using a certificate for `target`.
pub async fn clear_use(state: &AppState, target: &str) -> anyhow::Result<Value> {
    certmgr::clear_use(&state.config_store, target)
        .await
        .map_err(e)?;
    if target.starts_with("revproxy:") || matches!(target, "openvpn" | "ipsec") {
        // the daemons keep what they have; only the web UI has a built-in fallback to go back to
        return Ok(
            json!({"ok": true, "applied": "nothing changes in the running service; it keeps its current certificate until you pick another"}),
        );
    }
    let msg = apply_target(state, target).await?;
    Ok(json!({"ok": true, "applied": msg}))
}

/// Hand the events the certificate code recorded to the notifier (the hooks the
/// admin configured decide who hears about them; nothing is configured by default).
pub async fn flush_events(state: &AppState) {
    deliver_events(&state.config_store).await;
}

/// Only the expiry check (the "check now" button).
pub async fn tick_expiry_only(state: &AppState) {
    if let Err(err) = certmgr::check_expiry(&state.config_store).await {
        tracing::warn!("certificates: expiry check: {err}");
    }
    deliver_events(&state.config_store).await;
}

async fn deliver_events(store: &Arc<ConfigStore>) {
    for (kind, subject, severity, detail) in certmgr::take_events() {
        telemetry::deliver(
            store.clone(),
            telemetry::Event {
                id: 0,
                ts: certmgr::now(),
                kind,
                subject,
                severity,
                detail,
            },
        )
        .await;
    }
}

/// One pass of the background task: expiry warnings, stale CRLs, ACME renewals.
pub async fn tick(state: &AppState) {
    let store = &state.config_store;
    if let Err(err) = certmgr::check_expiry(store).await {
        tracing::warn!("certificates: expiry check: {err}");
    }
    if let Ok(cas) = certmgr::list_cas(store).await {
        for c in cas.iter().filter(|c| c.has_key && c.status != "expired") {
            // regenerates a CRL older than half its validity
            if let Err(err) = certmgr::crl_pem(store, &c.id.to_string()).await {
                tracing::warn!("certificates: CRL of {}: {err}", c.name);
            }
        }
    }
    match acme::AcmeEnv::system(
        store,
        Arc::new(WebHooks {
            state: state.clone(),
        }),
    )
    .await
    {
        Ok(env) => {
            for (name, err) in acme::renew_due(store, &env).await {
                match err {
                    None => tracing::info!("ACME: renewed {name}"),
                    Some(err) => tracing::warn!("ACME: renewing {name} failed: {err}"),
                }
            }
        }
        Err(err) => tracing::warn!("ACME: {err}"),
    }
    deliver_events(store).await;
}

/// Background task (`PATRONUS_CERTS_TICK_SECS`, default 300 s).
pub fn spawn_task(state: AppState) {
    tokio::spawn(async move {
        let secs = std::env::var("PATRONUS_CERTS_TICK_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(300);
        // let the listeners come up first
        tokio::time::sleep(std::time::Duration::from_secs(secs.min(20))).await;
        let mut t = tokio::time::interval(std::time::Duration::from_secs(secs));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            tick(&state).await;
        }
    });
}
