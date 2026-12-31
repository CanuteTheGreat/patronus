//! The change step of the LAN services (DHCP, DNS, ...), shared by the web UI
//! and the `patronus` command line: validate -> snapshot (config revision +
//! lane-table copy) -> write the store -> run the affected appliers -> on
//! failure restore the lane's tables, re-apply the previous config and return
//! the error. One source: the web handlers (`patronus-web` `LanManager`) and
//! `patronus dhcp ...` both call these methods, only the `actor` written to
//! the history and the audit log differs (`web` / `cli`).

use crate::lan;
use patronus_config::{Applier, ConfigStore};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::Mutex;

pub struct LanOps {
    pub store: Arc<ConfigStore>,
    pub appliers: BTreeMap<&'static str, Arc<dyn Applier>>,
    pub edit: Mutex<()>,
    /// Who changes things: `web` or `cli` (config history and audit log).
    pub actor: &'static str,
}

fn e(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

impl LanOps {
    /// Real appliers: through `patronus applyd` when it runs, else local.
    pub fn new(store: Arc<ConfigStore>, actor: &'static str) -> Self {
        let v = lan::appliers()
            .into_iter()
            .map(crate::applyd::RemoteApplier::wrap)
            .collect();
        Self::with_appliers(store, v, actor)
    }

    /// Custom appliers (tests).
    pub fn with_appliers(
        store: Arc<ConfigStore>,
        v: Vec<Arc<dyn Applier>>,
        actor: &'static str,
    ) -> Self {
        Self {
            store,
            appliers: v.into_iter().map(|a| (a.name(), a)).collect(),
            edit: Mutex::new(()),
            actor,
        }
    }

    /// Also drive the firewall after changes that need firewall rules.
    pub fn with_firewall(mut self, fw: Arc<dyn Applier>) -> Self {
        self.appliers.insert("firewall", fw);
        self
    }

    pub fn store(&self) -> &ConfigStore {
        &self.store
    }

    /// Live status of one subsystem (`dhcp`, `dns`, `ntp`, `ddns`).
    pub async fn status(&self, name: &str) -> anyhow::Result<Value> {
        match self.appliers.get(name) {
            Some(a) => a.status(&self.store).await.map_err(e),
            None => Ok(Value::Null),
        }
    }

    /// Open a change set: a config revision and a copy of the lane tables.
    pub async fn begin(&self, what: &str) -> anyhow::Result<Value> {
        self.store
            .snapshot(self.actor, &format!("before {what}"))
            .await
            .map_err(e)?;
        lan::snapshot_tables(&self.store).await.map_err(e)
    }

    /// Run `names` after a store write; undo the write on failure.
    pub async fn commit(&self, what: &str, snap: Value, names: &[&str]) -> anyhow::Result<()> {
        let mut failure = None;
        for n in names {
            if let Some(a) = self.appliers.get(n) {
                if let Err(err) = a.apply(&self.store).await {
                    failure = Some(format!("{err}"));
                    break;
                }
            }
        }
        match failure {
            None => {
                let _ = self
                    .store
                    .audit(self.actor, "update", "lan", Some(what), &Value::Null)
                    .await;
                Ok(())
            }
            Some(msg) => {
                if let Err(re) = lan::restore_tables(&self.store, &snap).await {
                    tracing::error!("could not undo {what} after a failed apply: {re}");
                }
                for n in names {
                    if let Some(a) = self.appliers.get(n) {
                        if let Err(re) = a.apply(&self.store).await {
                            tracing::warn!("re-applying the previous {n} config: {re}");
                        }
                    }
                }
                Err(anyhow::anyhow!("{msg}"))
            }
        }
    }

    /// Re-apply a subsystem from the store (the "Apply" / "Update now" buttons).
    pub async fn reapply(&self, name: &str) -> anyhow::Result<Vec<String>> {
        let _g = self.edit.lock().await;
        let a = self
            .appliers
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("{name} is not built into this binary"))?;
        let r = a.apply(&self.store).await.map_err(e)?;
        Ok(r.applied.into_iter().chain(r.warnings).collect())
    }
}

// ---------------------------------------------------------------------------
// Feature pages (`patronus_network::svc`): syslog, NetFlow, IGMP proxy, NAT64, L2TP, IDS, ...
// One change step for the web (`/api/svc/<slug>`) and `patronus service <slug> ...`.
// ---------------------------------------------------------------------------

/// Appliers to run after a change to feature `slug`: its own, plus the
/// firewall (auto rules) and DNS (DNS64) where the feature needs them.
pub fn svc_appliers(spec: &crate::svc::Spec) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    if !spec.applier.is_empty() {
        v.push(spec.applier);
    }
    // Kea DDNS: Kea's own config carries the dhcp-ddns block
    if spec.slug == "kea-ddns" {
        v.push("dhcp");
    }
    if matches!(
        spec.slug,
        "igmp"
            | "mdns"
            | "nat64"
            | "l2tp"
            | "upnp"
            | "openvpn"
            | "proxy"
            | "revproxy"
            | "ids"
            | "frr"
            | "edge"
            | "vrf"
            | "guest"
    ) {
        v.push("firewall");
    }
    if spec.slug == "nat64" {
        v.push("dns");
    }
    v
}

impl LanOps {
    pub fn svc_model(slug: &str) -> anyhow::Result<Arc<dyn crate::svc::Svc>> {
        crate::svc::find(slug).ok_or_else(|| {
            anyhow::anyhow!("no {slug} in this build (rebuild with the matching USE flag)")
        })
    }

    /// Settings, rows, schema and the live status of the applier.
    pub async fn svc_overview(&self, slug: &str) -> anyhow::Result<Value> {
        let m = Self::svc_model(slug)?;
        let spec = m.spec();
        let mut v = m.get(&self.store).await.map_err(e)?;
        v["schema"] = crate::svc::schema(spec);
        v["status"] = if spec.applier.is_empty() {
            Value::Null
        } else {
            self.status(spec.applier).await.unwrap_or(Value::Null)
        };
        Ok(v)
    }

    pub async fn svc_put(&self, slug: &str, body: Value) -> anyhow::Result<()> {
        let m = Self::svc_model(slug)?;
        let _g = self.edit.lock().await;
        let snap = self.begin(&format!("change {slug} settings")).await?;
        m.put(&self.store, &body).await.map_err(e)?;
        self.commit(&format!("{slug} settings"), snap, &svc_appliers(m.spec()))
            .await
    }

    pub async fn svc_save_row(
        &self,
        slug: &str,
        coll: &str,
        id: Option<i64>,
        body: Value,
    ) -> anyhow::Result<i64> {
        let m = Self::svc_model(slug)?;
        let _g = self.edit.lock().await;
        let snap = self.begin(&format!("change {slug} {coll}")).await?;
        let id = m.save_row(&self.store, coll, id, &body).await.map_err(e)?;
        self.commit(&format!("{slug} {coll}"), snap, &svc_appliers(m.spec()))
            .await?;
        Ok(id)
    }

    pub async fn svc_delete_row(&self, slug: &str, coll: &str, id: i64) -> anyhow::Result<()> {
        let m = Self::svc_model(slug)?;
        let _g = self.edit.lock().await;
        let snap = self.begin(&format!("delete a {slug} row")).await?;
        m.delete_row(&self.store, coll, id).await.map_err(e)?;
        self.commit(&format!("{slug} {coll}"), snap, &svc_appliers(m.spec()))
            .await
    }

    /// A button of the page. The caller adds anything that is only the web's (the guest QR code).
    pub async fn svc_action(&self, slug: &str, name: &str, body: Value) -> anyhow::Result<Value> {
        let m = Self::svc_model(slug)?;
        if !m.action_applies(name) {
            return m.action(&self.store, name, &body).await.map_err(e);
        }
        // a button that changes stored settings: snapshot, act, apply, undo on failure
        let _g = self.edit.lock().await;
        let snap = self.begin(&format!("{slug} {name}")).await?;
        let out = m.action(&self.store, name, &body).await.map_err(e)?;
        self.commit(&format!("{slug} {name}"), snap, &svc_appliers(m.spec()))
            .await?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// DHCP
// ---------------------------------------------------------------------------

#[cfg(feature = "dhcp")]
mod dhcp_impl {
    use super::*;
    use crate::{dhcp, dhcp6, ra};

    impl LanOps {
        pub async fn dhcp_overview(&self) -> anyhow::Result<Value> {
            let s = &*self.store;
            let (backend, ra_backend) = dhcp::backend_settings(s).await.map_err(e)?;
            Ok(serde_json::json!({
                "settings": {
                    "backend": backend,
                    "ra_backend": ra_backend,
                },
                "pools": dhcp::list_pools(s).await.map_err(e)?,
                "dhcp6": dhcp6::list(s).await.map_err(e)?,
                "ra": ra::list(s).await.map_err(e)?,
                "relays": dhcp::list_relays(s).await.map_err(e)?,
                "status": self.status("dhcp").await?,
                "defaults": dhcp::form_defaults(),
            }))
        }

        pub async fn set_dhcp_backends(
            &self,
            backend: Option<String>,
            ra_backend: Option<String>,
        ) -> anyhow::Result<()> {
            let b = backend
                .map(|v| dhcp::check_backend_setting(&v, dhcp::BACKENDS))
                .transpose()
                .map_err(e)?;
            let r = ra_backend
                .map(|v| dhcp::check_backend_setting(&v, dhcp::RA_BACKENDS))
                .transpose()
                .map_err(e)?;
            let _g = self.edit.lock().await;
            let snap = self.begin("change DHCP backend").await?;
            if let Some(b) = b {
                lan::set_setting(&self.store, "dhcp.backend", &b)
                    .await
                    .map_err(e)?;
            }
            if let Some(r) = r {
                lan::set_setting(&self.store, "dhcp.ra_backend", &r)
                    .await
                    .map_err(e)?;
            }
            self.commit("DHCP backend", snap, &["dhcp"]).await
        }

        pub async fn save_pool(&self, id: Option<i64>, i: dhcp::PoolInput) -> anyhow::Result<i64> {
            let p = i.validate().map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("DHCP pool on {}", p.interface);
            let snap = self.begin(&what).await?;
            let id = dhcp::upsert_pool(&self.store, id, &p).await.map_err(e)?;
            // a pool also makes the router that network's resolver and opens DHCP/DNS to it in the firewall
            self.commit(&what, snap, &["dhcp", "dns", "firewall"])
                .await?;
            Ok(id)
        }

        pub async fn delete_pool(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DHCP pool {id}");
            let snap = self.begin(&what).await?;
            dhcp::delete_pool(&self.store, id).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp", "dns", "firewall"]).await
        }

        pub async fn add_static(&self, pool_id: i64, i: dhcp::StaticInput) -> anyhow::Result<i64> {
            let pool = dhcp::get_pool(&self.store, pool_id)
                .await
                .map_err(e)?
                .ok_or_else(|| anyhow::anyhow!("DHCP pool {pool_id} not found"))?;
            let m = i.validate(&pool).map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("static mapping {} -> {}", m.mac, m.ip);
            let snap = self.begin(&what).await?;
            let id = dhcp::add_static(&self.store, &m).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await?;
            Ok(id)
        }

        pub async fn save_static(&self, id: i64, i: dhcp::StaticInput) -> anyhow::Result<()> {
            let pools = dhcp::list_pools(&self.store).await.map_err(e)?;
            let pool = pools
                .into_iter()
                .find(|p| p.static_mappings.iter().any(|m| m.id == id))
                .ok_or_else(|| anyhow::anyhow!("static mapping {id} not found"))?;
            let m = i.validate(&pool).map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("static mapping {} -> {}", m.mac, m.ip);
            let snap = self.begin(&what).await?;
            dhcp::update_static(&self.store, id, &m).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await
        }

        pub async fn delete_static(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete static mapping {id}");
            let snap = self.begin(&what).await?;
            dhcp::delete_static(&self.store, id).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await
        }

        pub async fn save_dhcp6(
            &self,
            id: Option<i64>,
            i: dhcp6::Dhcp6Input,
        ) -> anyhow::Result<i64> {
            let p = i.validate().map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("DHCPv6 pool on {}", p.interface);
            let snap = self.begin(&what).await?;
            let id = dhcp6::upsert(&self.store, id, &p).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await?;
            Ok(id)
        }

        pub async fn delete_dhcp6(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DHCPv6 pool {id}");
            let snap = self.begin(&what).await?;
            dhcp6::delete(&self.store, id).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await
        }

        pub async fn save_ra(&self, id: Option<i64>, i: ra::RaInput) -> anyhow::Result<i64> {
            let r = i.validate().map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("router advertisements on {}", r.interface);
            let snap = self.begin(&what).await?;
            let id = ra::upsert(&self.store, id, &r).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await?;
            Ok(id)
        }

        pub async fn delete_ra(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete RA config {id}");
            let snap = self.begin(&what).await?;
            ra::delete(&self.store, id).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await
        }

        pub async fn save_relay(
            &self,
            id: Option<i64>,
            i: dhcp::RelayInput,
        ) -> anyhow::Result<i64> {
            let r = i.validate().map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("DHCP relay on {}", r.interface);
            let snap = self.begin(&what).await?;
            let id = dhcp::upsert_relay(&self.store, id, &r).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await?;
            Ok(id)
        }

        pub async fn delete_relay(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DHCP relay {id}");
            let snap = self.begin(&what).await?;
            dhcp::delete_relay(&self.store, id).await.map_err(e)?;
            self.commit(&what, snap, &["dhcp"]).await
        }
    }
}

// moved from the web: one change step for page and command
#[cfg(feature = "dns")]
mod dns_impl {
    use super::*;
    use crate::{ddns, dns};

    impl LanOps {
        pub async fn dns_overview(&self) -> anyhow::Result<Value> {
            let s = &*self.store;
            Ok(serde_json::json!({
                "settings": dns::settings(s).await.map_err(e)?,
                "hosts": dns::list_hosts(s).await.map_err(e)?,
                "domains": dns::list_domains(s).await.map_err(e)?,
                "blocklist": dns::list_blocked(s).await.map_err(e)?,
                "status": self.status("dns").await?,
            }))
        }

        pub async fn save_dns_settings(&self, i: dns::DnsSettingsInput) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let snap = self.begin("change DNS settings").await?;
            dns::save_settings(&self.store, &i).await.map_err(e)?;
            // the DNS server handed out by DHCP/RA follows the DNS mode; DNS on
            // extra interfaces (dns.interfaces) opens port 53 there (firewall)
            self.commit("DNS settings", snap, &["dns", "dhcp", "firewall"])
                .await
        }

        pub async fn add_host(&self, i: dns::HostInput) -> anyhow::Result<i64> {
            let h = i.validate().map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("DNS host override {}.{}", h.hostname, h.domain);
            let snap = self.begin(&what).await?;
            let id = dns::add_host(&self.store, &h).await.map_err(e)?;
            self.commit(&what, snap, &["dns"]).await?;
            Ok(id)
        }

        pub async fn add_domain(&self, i: dns::DomainInput) -> anyhow::Result<i64> {
            let d = i.validate().map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("DNS domain override {}", d.domain);
            let snap = self.begin(&what).await?;
            let id = dns::add_domain(&self.store, &d).await.map_err(e)?;
            self.commit(&what, snap, &["dns"]).await?;
            Ok(id)
        }

        pub async fn add_blocked(&self, i: dns::BlockInput) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let what = format!("DNSBL entry {}", i.domain.trim());
            let snap = self.begin(&what).await?;
            let id = dns::add_blocked(&self.store, &i).await.map_err(e)?;
            self.commit(&what, snap, &["dns"]).await?;
            Ok(id)
        }

        // ---- DNS filtering (docs/DNS-FILTERING.md) ----

        pub async fn dns_filter_overview(&self) -> anyhow::Result<Value> {
            let env = crate::lan::LanEnv::system();
            let set = dns::settings(&self.store).await.map_err(e)?;
            let mode = set.effective_mode(&env).to_string();
            crate::dnsfilter::overview(&self.store, &env, &mode)
                .await
                .map_err(e)
        }

        pub async fn dns_filter_add_list(
            &self,
            i: crate::dnsfilter::ListInput,
        ) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let what = format!(
                "DNS filter list {}",
                i.catalog.clone().or(i.name.clone()).unwrap_or_default()
            );
            let snap = self.begin(&what).await?;
            let id = crate::dnsfilter::add_list(&self.store, &i)
                .await
                .map_err(e)?;
            // the first download happens in this apply
            crate::dnsfilter::request_refresh(&self.store, Some(id))
                .await
                .map_err(e)?;
            self.commit(&what, snap, &["dns"]).await?;
            Ok(id)
        }

        pub async fn dns_filter_update_list(
            &self,
            id: i64,
            i: crate::dnsfilter::ListInput,
        ) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("DNS filter list {id}");
            let snap = self.begin(&what).await?;
            crate::dnsfilter::update_list(&self.store, id, &i)
                .await
                .map_err(e)?;
            if i.enabled == Some(true) || i.url.is_some() || i.auth_key.is_some() {
                let _ = crate::dnsfilter::request_refresh(&self.store, Some(id)).await;
            }
            self.commit(&what, snap, &["dns"]).await
        }

        pub async fn dns_filter_delete_list(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DNS filter list {id}");
            let snap = self.begin(&what).await?;
            crate::dnsfilter::delete_list(&self.store, id)
                .await
                .map_err(e)?;
            self.commit(&what, snap, &["dns"]).await
        }

        /// Download now (one list or all), then re-apply.
        pub async fn dns_filter_refresh(&self, id: Option<i64>) -> anyhow::Result<Vec<String>> {
            crate::dnsfilter::request_refresh(&self.store, id)
                .await
                .map_err(e)?;
            self.reapply("dns").await
        }

        pub async fn dns_filter_save_settings(
            &self,
            i: crate::dnsfilter::FilterSettingsInput,
        ) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let snap = self.begin("DNS filter settings").await?;
            crate::dnsfilter::save_filter_settings(&self.store, &i)
                .await
                .map_err(e)?;
            self.commit("DNS filter settings", snap, &["dns"]).await
        }

        pub async fn dns_filter_add_allow(
            &self,
            i: crate::dnsfilter::AllowInput,
        ) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let what = format!("DNS allow list entry {}", i.pattern.trim());
            let snap = self.begin(&what).await?;
            let id = crate::dnsfilter::add_allow(&self.store, &i)
                .await
                .map_err(e)?;
            self.commit(&what, snap, &["dns"]).await?;
            Ok(id)
        }

        pub async fn dns_filter_delete_allow(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DNS allow list entry {id}");
            let snap = self.begin(&what).await?;
            crate::dnsfilter::delete_allow(&self.store, id)
                .await
                .map_err(e)?;
            self.commit(&what, snap, &["dns"]).await
        }

        pub async fn delete_dns(&self, table: &str, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DNS {table} entry {id}");
            let snap = self.begin(&what).await?;
            dns::delete_row(&self.store, table, id).await.map_err(e)?;
            self.commit(&what, snap, &["dns"]).await
        }

        pub async fn ddns_overview(&self) -> anyhow::Result<Value> {
            let clients: Vec<Value> = ddns::list(&self.store)
                .await
                .map_err(e)?
                .iter()
                .map(|c| {
                    let mut v = c.public();
                    v["key"] = Value::from(c.key());
                    v
                })
                .collect();
            Ok(serde_json::json!({
                "clients": clients,
                "status": self.status("ddns").await?,
            }))
        }

        pub async fn save_ddns(&self, id: Option<i64>, i: ddns::DdnsInput) -> anyhow::Result<i64> {
            let old = match id {
                Some(id) => Some(
                    ddns::get(&self.store, id)
                        .await
                        .map_err(e)?
                        .ok_or_else(|| anyhow::anyhow!("DDNS client {id} not found"))?,
                ),
                None => None,
            };
            let c = i.validate(old.as_ref()).map_err(e)?;
            let _g = self.edit.lock().await;
            let what = format!("DDNS client {}", c.hostname);
            let snap = self.begin(&what).await?;
            let id = ddns::upsert(&self.store, id, &c).await.map_err(e)?;
            self.commit(&what, snap, &["ddns"]).await?;
            Ok(id)
        }

        pub async fn delete_ddns(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DDNS client {id}");
            let snap = self.begin(&what).await?;
            ddns::delete(&self.store, id).await.map_err(e)?;
            self.commit(&what, snap, &["ddns"]).await
        }

        /// "Update now": force every client to update on this apply.
        pub async fn ddns_update_now(&self) -> anyhow::Result<Vec<String>> {
            ddns::request_force(&self.store).await.map_err(e)?;
            self.reapply("ddns").await
        }
    }
}

// moved from the web: one change step for page and command
#[cfg(feature = "ntp")]
mod ntp_impl {
    use super::*;
    use crate::ntp;

    impl LanOps {
        pub async fn ntp_overview(&self) -> anyhow::Result<Value> {
            Ok(serde_json::json!({
                "settings": ntp::settings(&self.store).await.map_err(e)?,
                "status": self.status("ntp").await?,
            }))
        }

        pub async fn save_ntp(&self, i: ntp::NtpInput) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let snap = self.begin("change NTP settings").await?;
            ntp::save_settings(&self.store, &i).await.map_err(e)?;
            // DHCP hands out the router as NTP server when it serves time
            self.commit("NTP settings", snap, &["ntp", "dhcp"]).await
        }
    }
}

// moved from the web: one change step for page and command
#[cfg(feature = "qos")]
mod qos_impl {
    use super::*;
    use crate::shaping;

    impl LanOps {
        pub async fn qos_overview(&self) -> anyhow::Result<Value> {
            Ok(serde_json::json!({
                "shapers": shaping::list(&self.store).await.map_err(e)?,
                "status": self.status("qos").await?,
            }))
        }

        pub async fn save_shaper(
            &self,
            id: Option<i64>,
            i: shaping::ShaperInput,
        ) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let snap = self.begin("change traffic shaping").await?;
            let id = shaping::save(&self.store, id, &i).await.map_err(e)?;
            self.commit("traffic shaping", snap, &["qos"]).await?;
            Ok(id)
        }

        pub async fn delete_shaper(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let snap = self.begin("delete a shaper").await?;
            shaping::delete(&self.store, id).await.map_err(e)?;
            self.commit("traffic shaping", snap, &["qos"]).await
        }
    }
}

#[cfg(all(feature = "dns", feature = "segmentation"))]
mod dnspol_impl {
    use super::*;

    impl LanOps {
        /// Policies with their effective lists, devices with the policy that answers them and how.
        pub async fn dnspol_overview(&self) -> anyhow::Result<serde_json::Value> {
            let env = crate::lan::LanEnv::system();
            let set = crate::dns::settings(&self.store).await.map_err(e)?;
            let mode = set.effective_mode(&env).to_string();
            crate::dnspolicy::overview(&self.store, &env, &mode)
                .await
                .map_err(e)
        }

        /// What a name resolves to for a device/address/policy, and why.
        pub async fn dnspol_test(
            &self,
            t: crate::dnspolicy::Target,
            name: &str,
            qtype: &str,
        ) -> anyhow::Result<serde_json::Value> {
            let env = crate::lan::LanEnv::system();
            crate::dnspolicy::explain(&self.store, &env, &t, name, qtype)
                .await
                .map_err(e)
        }

        /// The policy of every device that has none.
        pub async fn dnspol_set_default(&self, policy: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = "default DNS policy";
            let before = crate::seg_dns::default_policy(&self.store)
                .await
                .map_err(e)?;
            let snap = self.begin(what).await?;
            crate::seg_dns::set_default_policy(&self.store, policy)
                .await
                .map_err(e)?;
            if let Err(err) = self.commit(what, snap, &["dns"]).await {
                let _ = crate::seg_dns::set_default_policy(&self.store, before.id).await;
                return Err(err);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use patronus_config::{ApplyReport, Phase};
    use sqlx::Row;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Fake(AtomicBool);
    #[async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "dhcp"
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            if self.0.load(Ordering::SeqCst) {
                return Err(patronus_core::Error::Config("Invalid config".into()));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    async fn audit_users(store: &ConfigStore) -> Vec<String> {
        sqlx::query("SELECT user FROM audit_log WHERE entity_type = 'lan' ORDER BY id")
            .fetch_all(store.pool().unwrap())
            .await
            .unwrap()
            .iter()
            .map(|r| r.get::<String, _>(0))
            .collect()
    }

    /// The change step is the same for the web and the command line; only the name in the
    /// audit log differs.
    #[tokio::test]
    async fn the_actor_is_recorded_in_the_audit_log() {
        for actor in ["web", "cli"] {
            let store = Arc::new(ConfigStore::open_in_memory().await.unwrap());
            let fake = Arc::new(Fake(AtomicBool::new(false)));
            let ops = LanOps::with_appliers(store.clone(), vec![fake], actor);
            let snap = ops.begin("test change").await.unwrap();
            ops.commit("test change", snap, &["dhcp"]).await.unwrap();
            assert_eq!(audit_users(&store).await, vec![actor.to_string()]);
        }
    }

    #[tokio::test]
    async fn a_refused_apply_is_an_error_and_is_not_audited() {
        let store = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        let fake = Arc::new(Fake(AtomicBool::new(true)));
        let ops = LanOps::with_appliers(store.clone(), vec![fake], "cli");
        let snap = ops.begin("test change").await.unwrap();
        let e = ops
            .commit("test change", snap, &["dhcp"])
            .await
            .unwrap_err();
        assert!(e.to_string().contains("Invalid config"), "{e}");
        assert!(audit_users(&store).await.is_empty());
        assert!(ops
            .reapply("nothere")
            .await
            .unwrap_err()
            .to_string()
            .contains("not built into this binary"));
    }
}
