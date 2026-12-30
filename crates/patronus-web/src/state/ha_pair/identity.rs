use super::{AppState, Link};
use anyhow::{ensure, Context, Result};
use patronus_network::{ha, lan};
use rand::RngCore;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(super) struct Identity {
    mac: String,
    secret: String,
    vips: Vec<ha::Vip>,
}

impl Identity {
    pub(super) async fn local(state: &AppState) -> Result<Self> {
        let store = &state.config_store;
        let wan = store.interfaces_with_role("wan").await?;
        ensure!(wan.len() == 1, "Pairing needs one WAN interface.");
        let device = lan::check_iface_spec(&wan[0])?;
        let mac = std::fs::read_to_string(format!("/sys/class/net/{device}/address"))?
            .trim()
            .to_string();
        let mut bytes = [0; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let secret = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let vips = ha::list_vips(store)
            .await?
            .into_iter()
            .filter(|v| v.enabled && v.mode == "carp")
            .collect();
        let identity = Self { mac, secret, vips };
        identity.validate()?;
        Ok(identity)
    }

    fn validate(&self) -> Result<()> {
        lan::check_mac(&self.mac)?;
        ensure!(
            self.secret.len() == 64 && self.secret.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid gate secret"
        );
        let first = self
            .vips
            .first()
            .context("Set up the shared gateway address on the owner before pairing.")?;
        ensure!(
            self.vips.iter().all(|v| v.interface == "@lan"
                && v.vrid == first.vrid
                && v.mode == "carp"
                && v.enabled),
            "Use one VRRP ID for all shared LAN addresses."
        );
        Ok(())
    }

    pub(super) async fn prepare(&self, state: &AppState, owner: bool) -> Result<()> {
        self.validate()?;
        if owner {
            return Ok(());
        }
        let store = &state.config_store;
        let existing = ha::list_vips(store).await?;
        ensure!(
            existing
                .iter()
                .filter(|v| v.enabled && v.mode == "carp")
                .all(|v| self.vips.iter().any(|x| x.address == v.address
                    && x.vrid == v.vrid
                    && x.interface == v.interface)),
            "Standby has conflicting shared addresses."
        );
        for v in &self.vips {
            if !existing
                .iter()
                .any(|x| x.enabled && x.mode == "carp" && x.address == v.address)
            {
                let input = ha::VipInput {
                    name: Some(v.name.clone()),
                    interface: Some("@lan".into()),
                    address: Some(v.address.clone()),
                    vrid: Some(v.vrid),
                    mode: Some("carp".into()),
                    enabled: Some(true),
                    description: v.description.clone(),
                };
                ha::save_vip(store, None, &input).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn activate(
        &self,
        state: &AppState,
        link: &Link,
        owner: bool,
        peer: &str,
        host: &str,
    ) -> Result<()> {
        let store = &state.config_store;
        lan::delete_setting(store, "ha.pair.retire").await?;
        let local = format!("{}:7001", link.local);
        let remote = format!("{}:7001", link.peer);
        for (name, value) in [
            ("ha.gate.peer_node", host),
            ("ha.gate.shared_mac", &self.mac),
            ("ha.gate.secret", &self.secret),
            ("ha.gate.sync_local", &local),
            ("ha.gate.sync_peer", &remote),
            ("ha.gate", "1"),
            ("ha.v2", "1"),
        ] {
            lan::set_setting(store, name, value).await?;
        }
        let input = ha::SettingsInput {
            enabled: Some(true),
            priority: Some(if owner { 150 } else { 100 }),
            preempt: Some(!owner),
            peer: Some(peer.into()),
            sync: Some(true),
            sync_interface: Some(link.dev.clone()),
            sync_peer: Some(link.peer.to_string()),
            standby: Some("off".into()),
            ..Default::default()
        };
        ha::save_settings(store, &input).await?;
        state.firewall.apply_rules().await?;
        state.lan.reapply("ha-v2").await?;
        state
            .system
            .apply_standby_change(store)
            .await
            .map_err(anyhow::Error::msg)?;
        Ok(())
    }
}
