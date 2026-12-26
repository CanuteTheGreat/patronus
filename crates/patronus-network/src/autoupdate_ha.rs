//! The production [`HaPort`]: the HA settings and applier of this node, the peer's update mark
//! read over HTTPS (curl, peer key pinned, the API key on stdin never on the command line, as the
//! HA config sync does), and the confirmed hand-over of `ha_maint` before the active node is
//! touched.
//!
//! How a node reads its peer: `GET <peer>/api/ha/update-mark` with the operator API key stored
//! under `update.ha_peer_key` (made on the PEER, entered here) and the peer's TLS key pin from the
//! HA sync settings. Without the key, the pin or an answer the node "cannot see its peer" and does
//! nothing automatic (`ha_decide`).

#![cfg(feature = "ha")]

use crate::autoupdate::{HaPort, HaRole, HaView, Mark, K_HA_PEER_KEY};
use crate::ha;
use crate::ha_maint::{self, MaintenanceSetter, SystemNode};
use crate::lan::LanEnv;
use patronus_config::{Applier, ConfigStore};
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

/// `db`: the store file (a second handle is opened for the maintenance procedure, whose status
/// poll needs an owned store).
pub struct SystemHa {
    pub db: std::path::PathBuf,
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The curl config for reading the peer's mark.
pub fn curl_config(url: &str, pin: &str, key: &str) -> String {
    format!(
        "url = {}\nsilent\nshow-error\ninsecure\npinnedpubkey = {}\nmax-time = 10\nheader = {}\n",
        quote(url),
        quote(pin),
        quote(&format!("Authorization: Bearer {key}"))
    )
}

fn read_peer(url: &str, pin: &str, key: &str) -> Option<Mark> {
    let mut c = Command::new("curl")
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    c.stdin
        .take()?
        .write_all(curl_config(url, pin, key).as_bytes())
        .ok()?;
    let out = c.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    serde_json::from_value(v.get("mark").cloned().unwrap_or(v)).ok()
}

struct Setter<'a> {
    store: &'a ConfigStore,
}

#[async_trait::async_trait]
impl MaintenanceSetter for Setter<'_> {
    async fn set(&self, on: bool, auto: bool) -> anyhow::Result<()> {
        ha::save_settings(
            self.store,
            &ha::SettingsInput {
                maintenance: Some(on),
                maintenance_auto: Some(auto),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        ha::HaApplier::new(LanEnv::system())
            .apply(self.store)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(())
    }
}

async fn ha_status(store: &ConfigStore) -> anyhow::Result<Value> {
    ha::HaApplier::new(LanEnv::system())
        .status(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

#[async_trait::async_trait(?Send)]
impl HaPort for SystemHa {
    async fn view(&self, store: &ConfigStore) -> HaView {
        let Ok(s) = ha::settings(store).await else {
            return HaView::single();
        };
        if !s.enabled {
            return HaView::single();
        }
        let role = match ha_status(store)
            .await
            .ok()
            .and_then(|v| v["state"].as_str().map(str::to_string))
            .as_deref()
        {
            Some("MASTER") => HaRole::Master,
            Some("BACKUP") => HaRole::Backup,
            _ => HaRole::Unknown,
        };
        let sync = crate::ha_sync::sync_settings(store).await.ok();
        let base = sync
            .as_ref()
            .and_then(|y| crate::ha_sync::peer_base(y, s.peer.as_deref()));
        let pin = sync.as_ref().and_then(|y| y.peer_pin.clone());
        let key = store
            .load_system_config(K_HA_PEER_KEY)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let peer = match (base, pin) {
            (Some(b), Some(p)) if !key.trim().is_empty() => {
                let url = format!("{}/api/ha/update-mark", b.trim_end_matches('/'));
                let key = key.trim().to_string();
                tokio::task::spawn_blocking(move || read_peer(&url, &p, &key))
                    .await
                    .ok()
                    .flatten()
            }
            _ => None,
        };
        HaView {
            configured: true,
            role,
            peer,
        }
    }

    async fn enter_maintenance(&self, store: &ConfigStore) -> Result<(), String> {
        self.maint(store, true).await
    }

    async fn leave_maintenance(&self, store: &ConfigStore) -> Result<(), String> {
        self.maint(store, false).await
    }
    async fn selftest(&self, store: &ConfigStore) -> Option<Vec<String>> {
        let s = crate::ha_sync::sync_settings(store).await.ok()?;
        if !(s.v2 && s.accept) {
            return None;
        }
        let t = crate::ha_sync::run_selftest(store, &crate::ha_sync::SysEnv, "update")
            .await
            .ok()?;
        Some(failing_checks(&t))
    }
}

impl SystemHa {
    async fn maint(&self, store: &ConfigStore, enter: bool) -> Result<(), String> {
        let owned = std::sync::Arc::new(
            ConfigStore::open(&self.db)
                .await
                .map_err(|e| format!("opening the store: {e}"))?,
        );
        let setter = Setter { store };
        let st = {
            let o = owned.clone();
            move || {
                let o = o.clone();
                Box::pin(async move { ha_status(&o).await })
                    as std::pin::Pin<
                        Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send>,
                    >
            }
        };
        let node = SystemNode {
            store,
            status: &st,
            setter: &setter,
        };
        if enter {
            ha_maint::enter(&node, false, true, "automatic update", &|_| {})
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        } else {
            ha_maint::leave(&node, "automatic update", &|_| {})
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }
}

/// The required checks of a self-test report that failed, as one line each, without the
/// configuration-equals-owner check (see [`HaPort::selftest`]).
pub fn failing_checks(t: &crate::ha_sync::SelfTest) -> Vec<String> {
    t.checks
        .iter()
        .filter(|c| !c.ok && c.required && c.name != "configuration")
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_goes_on_stdin_config_never_on_argv() {
        let c = curl_config(
            "https://10.0.0.3/api/ha/update-mark",
            "sha256//abc=",
            "pat_secret",
        );
        assert!(c.contains("pinnedpubkey = \"sha256//abc=\""));
        assert!(c.contains("Authorization: Bearer pat_secret"));
        assert!(c.contains("url = \"https://10.0.0.3/api/ha/update-mark\""));
    }
}
