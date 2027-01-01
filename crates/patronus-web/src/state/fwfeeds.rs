//! Self-filling firewall aliases in the web process (lane B): the refresh
//! task, the GeoIP database settings and the threat-intelligence feed
//! list. The parsing, capping and rules live in `patronus_firewall::feeds`;
//! this adds the live nft set swap (or a full apply when the swap cannot
//! run), the audit trail and the shapes the API returns.

use super::firewall::FirewallManager;
use patronus_firewall::aliases::{self, Alias};
use patronus_firewall::feeds::{self, Fetcher, Outcome};
use std::sync::Arc;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub use patronus_firewall::feed_admin::{
    GeoAlias, GeoCountry, GeoOverview, HardeningBody, ThreatBody, ThreatFeed, ThreatOverview,
};

impl FirewallManager {
    /// Use another source of list bytes (tests).
    pub fn set_fetcher(&self, f: Arc<dyn Fetcher>) {
        *self.fetcher.write().expect("fetcher lock") = f;
    }

    /// After an alias was saved: if it fills itself, fetch it now (in the
    /// background; the periodic task would also pick it up within a minute).
    pub fn spawn_refresh(fw: Arc<FirewallManager>, name: String) {
        tokio::spawn(async move {
            let a = aliases::get_alias(&fw.store, &name).await.ok().flatten();
            let has = a.as_ref().map(|a| a.source.is_some()).unwrap_or(false);
            if has {
                if let Err(e) = fw.refresh_feeds(Some(vec![name.clone()])).await {
                    tracing::warn!("refresh of alias {name}: {e}");
                }
            }
            if a.is_some_and(|a| !patronus_firewall::fqdn::names_of(&a.entries).is_empty()) {
                if let Err(e) = fw.refresh_fqdn(Some(vec![name.clone()]), false).await {
                    tracing::warn!("name lookup of alias {name}: {e}");
                }
            }
        });
    }

    fn fetcher(&self) -> Arc<dyn Fetcher> {
        self.fetcher.read().expect("fetcher lock").clone()
    }

    /// Resolve the host names of aliases now (`None` = every alias, only
    /// the names that are due unless `force`). Changed sets are swapped
    /// into nft in one transaction each, like [`Self::refresh_feeds`]; a
    /// failed lookup leaves the old set alone.
    pub async fn refresh_fqdn(
        &self,
        only: Option<Vec<String>>,
        force: bool,
    ) -> anyhow::Result<Vec<patronus_firewall::fqdn::FqdnOutcome>> {
        use patronus_firewall::fqdn;
        let settings = fqdn::load_settings(&self.store).await.map_err(Self::e)?;
        let r = self.name_resolver(&settings);
        let outcomes = fqdn::refresh_fqdn(&self.store, r.as_ref(), only.as_deref(), now(), force)
            .await
            .map_err(Self::e)?;
        let changed: Vec<&Alias> = outcomes.iter().filter_map(|o| o.changed.as_ref()).collect();
        if changed.is_empty() {
            return Ok(outcomes);
        }
        let _g = self.edit.lock().await;
        let mut need_push = false;
        for a in &changed {
            let script = aliases::update_sets_script(a).map_err(Self::e)?;
            if let Err(e) = patronus_firewall::nftables::execute_nft_script(&script) {
                tracing::warn!("live update of alias {} failed ({e}); re-applying", a.name);
                need_push = true;
            }
        }
        if need_push {
            self.push().await?;
        }
        for o in &outcomes {
            if let Some(a) = &o.changed {
                self.audit(
                    "refresh",
                    "alias",
                    &a.name,
                    serde_json::json!({ "names": o.lines }),
                )
                .await;
            }
        }
        Ok(outcomes)
    }

    fn name_resolver(
        &self,
        s: &patronus_firewall::fqdn::FqdnSettings,
    ) -> Arc<dyn patronus_firewall::fqdn::Resolver> {
        match self
            .name_resolver_override
            .read()
            .expect("resolver lock")
            .clone()
        {
            Some(r) => r,
            None => Arc::new(patronus_firewall::fqdn::StubResolver::from_settings(s)),
        }
    }

    /// Use another source of answers (tests).
    pub fn set_name_resolver(&self, r: Arc<dyn patronus_firewall::fqdn::Resolver>) {
        *self.name_resolver_override.write().expect("resolver lock") = Some(r);
    }

    /// Refresh aliases now (`None` = whatever is due). Entries that
    /// changed are swapped into the live nft sets in one transaction each
    /// (no ruleset reload); if that cannot run, or a threat feed changed
    /// from empty to filled (its rules appear), the ruleset is re-applied.
    pub async fn refresh_feeds(&self, only: Option<Vec<String>>) -> anyhow::Result<Vec<Outcome>> {
        let f = self.fetcher();
        let outcomes = feeds::refresh_due(&self.store, f.as_ref(), only.as_deref(), now())
            .await
            .map_err(Self::e)?;
        let changed: Vec<&Alias> = outcomes.iter().filter_map(|o| o.changed.as_ref()).collect();
        if changed.is_empty() {
            return Ok(outcomes);
        }
        let _g = self.edit.lock().await;
        let mut need_push = false;
        for a in &changed {
            // a threat feed whose rules did not exist yet needs a full render
            let first_fill = a
                .source
                .as_ref()
                .map(|s| s.kind == feeds::KIND_THREAT)
                .unwrap_or(false)
                && a.source.as_ref().and_then(|s| s.last_count).unwrap_or(0) == 0;
            let script = aliases::update_sets_script(a).map_err(Self::e)?;
            match patronus_firewall::nftables::execute_nft_script(&script) {
                Ok(_) if !first_fill => {}
                Ok(_) => need_push = true,
                Err(e) => {
                    tracing::warn!("live update of alias {} failed ({e}); re-applying", a.name);
                    need_push = true;
                }
            }
        }
        if need_push {
            self.push().await?;
        }
        for a in &changed {
            self.audit(
                "refresh",
                "alias",
                &a.name,
                serde_json::json!({ "entries": a.entries.len() }),
            )
            .await;
        }
        Ok(outcomes)
    }

    // ---------------- settings shared with the command line (patronus_firewall::feed_admin) ----------------

    pub async fn wan_guard(&self) -> anyhow::Result<patronus_firewall::wanguard::WanGuard> {
        self.admin().wan_guard().await
    }

    pub async fn set_wan_guard(
        &self,
        g: patronus_firewall::wanguard::WanGuard,
    ) -> anyhow::Result<()> {
        let _gl = self.edit.lock().await;
        self.admin().set_wan_guard(g).await?;
        self.note_pushed().await
    }

    pub async fn hardening(&self) -> anyhow::Result<serde_json::Value> {
        self.admin().hardening().await
    }

    pub async fn set_hardening(&self, b: HardeningBody) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        self.admin().set_hardening(b).await?;
        self.note_pushed().await
    }

    pub async fn geoip_overview(&self) -> anyhow::Result<GeoOverview> {
        self.admin().geoip_overview().await
    }

    pub async fn set_geoip_config(&self, db_url: &str, refresh_days: u64) -> anyhow::Result<()> {
        self.admin().set_geoip_config(db_url, refresh_days).await
    }

    /// Which country does the downloaded database say `ip` is in?
    pub async fn geoip_lookup(&self, ip: std::net::IpAddr) -> anyhow::Result<Option<String>> {
        self.admin().geoip_lookup(ip).await
    }

    pub async fn threat_overview(&self) -> anyhow::Result<ThreatOverview> {
        self.admin().threat_overview().await
    }

    pub async fn set_threat_max_total(&self, n: u64) -> anyhow::Result<()> {
        self.admin().set_threat_max_total(n).await
    }

    /// Create or change a threat feed (`ti_<id>` alias with a threat
    /// source) and apply the ruleset.
    pub async fn set_threat_feed(&self, id: &str, b: ThreatBody) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        self.admin().set_threat_feed(id, b).await?;
        self.note_pushed().await
    }

    pub async fn delete_threat_feed(&self, id: &str) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        self.admin().delete_threat_feed(id).await?;
        self.note_pushed().await
    }

    /// Re-download the GeoIP database now and re-evaluate every GeoIP alias.
    pub async fn refresh_geoip(&self) -> anyhow::Result<Vec<Outcome>> {
        let f = self.fetcher();
        feeds::refresh_geoip_db(&self.store, f.as_ref(), true, now())
            .await
            .map_err(Self::e)?;
        let names: Vec<String> = aliases::load_aliases(&self.store)
            .await
            .map_err(Self::e)?
            .into_iter()
            .filter(|a| a.source.as_ref().map(|s| s.kind.as_str()) == Some(feeds::KIND_GEOIP))
            .map(|a| a.name)
            .collect();
        self.refresh_feeds(Some(names)).await
    }

    // ---------------- log viewer settings ----------------

    pub async fn log_default_deny(&self) -> anyhow::Result<bool> {
        Ok(self
            .store
            .load_system_config(feeds::CFG_LOG_DEFAULT_DENY)
            .await
            .map_err(Self::e)?
            .map(|v| v != "0")
            .unwrap_or(true))
    }

    /// Packets per second of default-deny logging that reach the log.
    pub async fn log_default_deny_rate(&self) -> anyhow::Result<u32> {
        Ok(self
            .store
            .load_system_config(feeds::CFG_LOG_DEFAULT_DENY_RATE)
            .await
            .map_err(Self::e)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(5))
    }

    /// Log (rate limited) what the default policy drops.
    pub async fn set_log_default_deny(&self, on: bool, rate: Option<u32>) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        let old = self.log_default_deny().await?;
        let old_rate = self
            .store
            .load_system_config(feeds::CFG_LOG_DEFAULT_DENY_RATE)
            .await
            .map_err(Self::e)?;
        self.snapshot("default-deny logging".into()).await?;
        self.store
            .save_system_config(feeds::CFG_LOG_DEFAULT_DENY, if on { "1" } else { "0" })
            .await
            .map_err(Self::e)?;
        if let Some(r) = rate {
            self.store
                .save_system_config(feeds::CFG_LOG_DEFAULT_DENY_RATE, &r.to_string())
                .await
                .map_err(Self::e)?;
        }
        if let Err(e) = self.push().await {
            let _ = self
                .store
                .save_system_config(feeds::CFG_LOG_DEFAULT_DENY, if old { "1" } else { "0" })
                .await;
            if let Some(o) = old_rate {
                let _ = self
                    .store
                    .save_system_config(feeds::CFG_LOG_DEFAULT_DENY_RATE, &o)
                    .await;
            }
            return Err(e);
        }
        self.audit(
            "update",
            "firewall-log",
            "default-deny",
            serde_json::json!({ "enabled": on }),
        )
        .await;
        Ok(())
    }
}

/// Background task: refresh whatever is due, once a minute
/// (`PATRONUS_FEEDS_TICK_SECS` overrides, for tests).
pub fn spawn_feed_task(fw: Arc<FirewallManager>) {
    let secs = std::env::var("PATRONUS_FEEDS_TICK_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| *s > 0)
        .unwrap_or(60);
    // host names: the TTL logic decides what is due; the pass itself is cheap
    let fw2 = fw.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            t.tick().await;
            match fw2.refresh_fqdn(None, false).await {
                Ok(o) => {
                    for x in o {
                        for l in x.lines {
                            if x.ok {
                                tracing::info!("alias {}: {l}", x.alias);
                            } else {
                                tracing::warn!("alias {}: {l}", x.alias);
                            }
                        }
                    }
                }
                Err(e) => tracing::error!("alias name lookup failed: {e}"),
            }
        }
    });
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(secs));
        loop {
            t.tick().await;
            match fw.refresh_feeds(None).await {
                Ok(o) => {
                    for x in o {
                        if x.ok {
                            tracing::info!("alias {}: {}", x.alias, x.status);
                        } else {
                            tracing::warn!("alias {}: {}", x.alias, x.status);
                        }
                    }
                }
                Err(e) => tracing::error!("alias refresh failed: {e}"),
            }
        }
    });
}
