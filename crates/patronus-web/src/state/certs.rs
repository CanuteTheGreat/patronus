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
use patronus_network::{acme, cert_apply, certmgr};
use serde_json::Value;
use std::sync::Arc;

/// What the web process does to the running system for the certificate code.
pub struct WebTargets {
    pub state: AppState,
}

#[async_trait]
impl cert_apply::Targets for WebTargets {
    async fn reapply(&self, name: &str) -> anyhow::Result<()> {
        self.state.lan.reapply(name).await.map(|_| ())
    }

    async fn reload_ipsec(&self) -> anyhow::Result<()> {
        self.state
            .tunnels
            .change(
                crate::state::tunnels::Kind::Ipsec,
                "use a managed certificate",
                |_s| async { Ok(()) },
            )
            .await
    }

    async fn save_web_tls(&self, cert: &str, key: &str) -> anyhow::Result<()> {
        self.state
            .lan
            .save_web(patronus_config::webui::WebInput {
                tls_cert: Some(cert.to_string()),
                tls_key: Some(key.to_string()),
                ..Default::default()
            })
            .await
    }

    fn wake_web(&self) {
        crate::tls::RELOAD.notify_one();
    }
}

/// Hooks for the ACME code (firewall re-apply for the HTTP-01 window, redeploying a renewed certificate).
pub struct WebHooks {
    pub state: AppState,
}

#[async_trait]
impl acme::Hooks for WebHooks {
    async fn firewall_changed(&self) -> CoreResult<()> {
        cert_apply::AcmeHooks {
            store: self.state.config_store.clone(),
            targets: Arc::new(WebTargets {
                state: self.state.clone(),
            }),
        }
        .firewall_changed()
        .await
    }

    async fn deployed(&self, cert_id: i64) -> Vec<String> {
        deploy(&self.state, cert_id).await
    }
}

fn targets(state: &AppState) -> WebTargets {
    WebTargets {
        state: state.clone(),
    }
}

/// Make everything that uses certificate `cert_id` take up its (changed) files.
pub async fn deploy(state: &AppState, cert_id: i64) -> Vec<String> {
    cert_apply::deploy(&state.config_store, &targets(state), cert_id).await
}

/// (Re)apply what `target` uses from the store. Returns a line for the log / UI.
pub async fn apply_target(state: &AppState, target: &str) -> anyhow::Result<String> {
    cert_apply::apply_target(&state.config_store, &targets(state), target).await
}

/// "Use for": validate, remember, apply; undo the record when applying fails.
pub async fn set_use(
    state: &AppState,
    target: &str,
    cert: &str,
    ca: &str,
) -> anyhow::Result<Value> {
    cert_apply::set_use(
        &state.config_store,
        &targets(state),
        "web",
        target,
        cert,
        ca,
    )
    .await
}

/// Stop using a certificate for `target`.
pub async fn clear_use(state: &AppState, target: &str) -> anyhow::Result<Value> {
    cert_apply::clear_use(&state.config_store, &targets(state), target).await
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

/// The command line's counterpart of [`flush_events`]: the events `patronus cert ...` recorded go to the same
/// hooks, and the call returns only when every hook has been tried (the process exits right after).
pub async fn flush_events_cli(store: &Arc<ConfigStore>) {
    for (kind, subject, severity, detail) in certmgr::take_events() {
        telemetry::deliver_wait(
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
