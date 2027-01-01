//! "Use for", deploy and ACME hooks of the certificate manager: making the services pick a managed
//! certificate up. One code for the web page and `patronus cert ...`; what differs between the two
//! processes (how a subsystem is re-applied, how the running web listener is woken) is behind
//! [`Targets`].

use crate::{acme, certmgr};
use async_trait::async_trait;
use patronus_config::ConfigStore;
use patronus_core::Result as CoreResult;
use serde_json::{json, Value};
use std::sync::Arc;

fn e(x: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{x}")
}

/// What the process around this code can do to the running system.
#[async_trait]
pub trait Targets: Send + Sync {
    /// Re-apply a subsystem from the store: `openvpn`, `revproxy` or `firewall`.
    async fn reapply(&self, name: &str) -> anyhow::Result<()>;
    /// Make IPsec load its credentials again.
    async fn reload_ipsec(&self) -> anyhow::Result<()>;
    /// Store the web UI's certificate and key (empty = back to the built-in one); the firewall
    /// opens the ports first, as for every change of the web settings.
    async fn save_web_tls(&self, cert: &str, key: &str) -> anyhow::Result<()>;
    /// Tell the running web listener to read its certificate now (a process that is not the web
    /// service cannot: the listener looks again within 10 seconds on its own).
    fn wake_web(&self) {}
}

/// The ACME hooks over [`Targets`].
pub struct AcmeHooks {
    pub store: Arc<ConfigStore>,
    pub targets: Arc<dyn Targets>,
}

#[async_trait]
impl acme::Hooks for AcmeHooks {
    async fn firewall_changed(&self) -> CoreResult<()> {
        // a missing firewall applier (tests) is not an error; a failing one is
        match self.targets.reapply("firewall").await {
            Ok(_) => Ok(()),
            Err(err) if err.to_string().contains("not built into this binary") => Ok(()),
            Err(err) => Err(patronus_core::Error::Firewall(err.to_string())),
        }
    }

    async fn deployed(&self, cert_id: i64) -> Vec<String> {
        deploy(&self.store, self.targets.as_ref(), cert_id).await
    }
}

/// Make everything that uses certificate `cert_id` take up its (changed) files.
pub async fn deploy(store: &Arc<ConfigStore>, t: &dyn Targets, cert_id: i64) -> Vec<String> {
    let mut done = Vec::new();
    let uses = match certmgr::list_uses(store).await {
        Ok(u) => u,
        Err(err) => {
            tracing::warn!("certificates: {err}");
            return done;
        }
    };
    for u in uses.iter().filter(|u| u["cert_id"] == json!(cert_id)) {
        let target = u["target"].as_str().unwrap_or_default();
        match apply_target(store, t, target).await {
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
pub async fn apply_target(
    store: &Arc<ConfigStore>,
    t: &dyn Targets,
    target: &str,
) -> anyhow::Result<String> {
    let used = certmgr::use_of(store, target).await.map_err(e)?;
    match target {
        "web" => {
            let (c, k) = match used.and_then(|u| u.0) {
                Some(id) => (
                    certmgr::cert_fullchain_path(id).display().to_string(),
                    certmgr::cert_key_path(id).display().to_string(),
                ),
                None => (String::new(), String::new()),
            };
            t.save_web_tls(&c, &k).await?;
            t.wake_web();
            Ok(if c.is_empty() {
                "web UI: back to the built-in certificate".to_string()
            } else {
                "web UI: the listeners reload the certificate (no restart)".to_string()
            })
        }
        "openvpn" => {
            t.reapply("openvpn").await?;
            Ok("OpenVPN server: configuration re-applied and the daemon reloaded".into())
        }
        "ipsec" => {
            t.reload_ipsec().await?;
            Ok("IPsec: swanctl credentials reloaded".into())
        }
        x if x.starts_with("revproxy:") => {
            t.reapply("revproxy").await?;
            Ok(format!("reverse proxy ({}): HAProxy reloaded", &x[9..]))
        }
        x => anyhow::bail!("unknown target {x}"),
    }
}

/// "Use for": validate, remember, apply; undo the record when applying fails.
pub async fn set_use(
    store: &Arc<ConfigStore>,
    t: &dyn Targets,
    actor: &str,
    target: &str,
    cert: &str,
    ca: &str,
) -> anyhow::Result<Value> {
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
    let res = apply_target(store, t, target).await;
    match res {
        Ok(msg) => {
            let _ = store
                .audit(
                    actor,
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
pub async fn clear_use(
    store: &Arc<ConfigStore>,
    t: &dyn Targets,
    target: &str,
) -> anyhow::Result<Value> {
    certmgr::clear_use(store, target).await.map_err(e)?;
    if target.starts_with("revproxy:") || matches!(target, "openvpn" | "ipsec") {
        // the daemons keep what they have; only the web UI has a built-in fallback to go back to
        return Ok(
            json!({"ok": true, "applied": "nothing changes in the running service; it keeps its current certificate until you pick another"}),
        );
    }
    let msg = apply_target(store, t, target).await?;
    Ok(json!({"ok": true, "applied": msg}))
}
