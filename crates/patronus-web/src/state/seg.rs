//! Device segmentation, lane 3: per-device/group DNS policy (mutations with
//! undo through the LAN manager), the DNS query-log collector and the
//! parental time-limit ticker + "time's up" page server.

use patronus_config::ConfigStore;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// DNS policies (feature `dns`: needs the unbound applier)
// ---------------------------------------------------------------------------

#[cfg(feature = "dns")]
mod dns_impl {
    use super::*;
    use crate::state::lan::LanManager;
    use std::sync::Mutex;

    fn e(e: patronus_core::Error) -> anyhow::Error {
        anyhow::anyhow!("{e}")
    }
    use patronus_network::seg_dns;

    impl LanManager {
        /// Policies with their effective lists, devices with the policy that answers them and how.
        pub async fn dnspol_overview(&self) -> anyhow::Result<serde_json::Value> {
            let env = patronus_network::lan::LanEnv::system();
            let set = patronus_network::dns::settings(&self.store)
                .await
                .map_err(e)?;
            let mode = set.effective_mode(&env).to_string();
            patronus_network::dnspolicy::overview(&self.store, &env, &mode)
                .await
                .map_err(e)
        }

        /// What a name resolves to for a device/address/policy, and why.
        pub async fn dnspol_test(
            &self,
            t: patronus_network::dnspolicy::Target,
            name: &str,
            qtype: &str,
        ) -> anyhow::Result<serde_json::Value> {
            let env = patronus_network::lan::LanEnv::system();
            patronus_network::dnspolicy::explain(&self.store, &env, &t, name, qtype)
                .await
                .map_err(e)
        }

        /// The policy of every device that has none.
        pub async fn dnspol_set_default(&self, policy: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = "default DNS policy";
            let before = seg_dns::default_policy(&self.store).await.map_err(e)?;
            let snap = self.begin(what).await?;
            seg_dns::set_default_policy(&self.store, policy)
                .await
                .map_err(e)?;
            if let Err(err) = self.commit(what, snap, &["dns"]).await {
                let _ = seg_dns::set_default_policy(&self.store, before.id).await;
                return Err(err);
            }
            Ok(())
        }
    }

    /// Follow the devices: when a lease changes hands or an IPv6 address shows up for a device of a
    /// group with a DNS policy, re-map it. The resolver re-reads its config and keeps its cache
    /// (`unbound-control reload_keep_cache`), no restart. Changes are batched: at most one re-read
    /// per `PATRONUS_DNSMAP_MIN_SECS` (default 10).
    pub fn spawn_dns_client_mapper(store: Arc<ConfigStore>, lan: Arc<LanManager>) {
        tokio::spawn(async move {
            let secs = std::env::var("PATRONUS_DNSMAP_TICK_SECS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|s| *s > 0)
                .unwrap_or(5);
            let min_gap = std::env::var("PATRONUS_DNSMAP_MIN_SECS")
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(10);
            let mut t = tokio::time::interval(std::time::Duration::from_secs(secs));
            let env = patronus_network::lan::LanEnv::system();
            let (mut last_apply, mut pending) = (0i64, false);
            let mut last_err = String::new();
            loop {
                t.tick().await;
                // nothing assigned: nothing to follow (and no `ip neigh` every few seconds)
                if !patronus_network::dnspolicy::policies_differ(&store).await && !pending {
                    continue;
                }
                match patronus_network::dnspolicy::refresh_map(&store, &env).await {
                    Ok(changed) => {
                        last_err.clear();
                        pending |= changed;
                    }
                    Err(err) => {
                        if last_err != err.to_string() {
                            tracing::error!("DNS client map: {err}");
                            last_err = err.to_string();
                        }
                        continue;
                    }
                }
                let now = chrono::Utc::now().timestamp();
                if pending && now - last_apply >= min_gap {
                    pending = false;
                    last_apply = now;
                    if let Err(err) = lan.reapply("dns").await {
                        tracing::warn!("DNS client map re-apply: {err}");
                    }
                }
            }
        });
    }

    /// Last collector pass (for the status card).
    pub static LAST_INGEST: Mutex<Option<(i64, seg_dns::IngestStats)>> = Mutex::new(None);

    /// Tail the unbound query log into the store (and prune it) for ever.
    pub fn spawn_dns_log_collector(store: Arc<ConfigStore>) {
        tokio::spawn(async move {
            let secs = std::env::var("PATRONUS_DNSLOG_TICK_SECS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|s| *s > 0)
                .unwrap_or(5);
            let mut t = tokio::time::interval(std::time::Duration::from_secs(secs));
            let mut last_prune = 0i64;
            let mut last_err = String::new();
            loop {
                t.tick().await;
                let path = seg_dns::log_path();
                match seg_dns::ingest(&store, &path).await {
                    Ok(st) => {
                        last_err.clear();
                        if st.lines > 0 {
                            if let Ok(mut g) = LAST_INGEST.lock() {
                                *g = Some((chrono::Utc::now().timestamp(), st));
                            }
                        }
                    }
                    Err(err) => {
                        if last_err != err.to_string() {
                            tracing::error!("DNS query log: {err}");
                            last_err = err.to_string();
                        }
                    }
                }
                let now = chrono::Utc::now().timestamp();
                if now - last_prune >= 600 {
                    last_prune = now;
                    if let Err(err) = seg_dns::prune(&store, now, 200_000).await {
                        tracing::error!("DNS query log prune: {err}");
                    }
                }
            }
        });
    }
}

#[cfg(feature = "dns")]
pub use dns_impl::{spawn_dns_client_mapper, spawn_dns_log_collector, LAST_INGEST};

// ---------------------------------------------------------------------------
// parental time limits
// ---------------------------------------------------------------------------

/// Flows with byte counters: `/proc/net/nf_conntrack` when the kernel has it
/// (CONFIG_NF_CONNTRACK_PROCFS is off in newer kernels), else
/// `conntrack -L -o extended` (the same fallback as the insights page).
fn read_conntrack() -> String {
    if let Ok(t) = std::fs::read_to_string("/proc/net/nf_conntrack") {
        return t;
    }
    std::process::Command::new("conntrack")
        .args(["-L", "-o", "extended"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Test handshake for the injectable clock: with `PATRONUS_FAKE_TIME_FILE`
/// set, the ticker publishes the number of COMPLETED ticks in
/// `<that file>.ack` (atomically). A scenario that moves the clock or
/// generates traffic waits until the counter has advanced by two (the tick in
/// flight may have read conntrack before the traffic, the next one cannot
/// have), so it never has to guess with a sleep. No effect without the
/// fake clock.
fn publish_tick_ack(seq: u64) {
    if let Some(f) = std::env::var_os(patronus_firewall::schedule::FAKE_TIME_ENV) {
        let mut ack = f;
        ack.push(".ack");
        let ack = std::path::PathBuf::from(ack);
        let tmp = ack.with_extension("ack.tmp");
        if std::fs::write(&tmp, seq.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, &ack);
        }
    }
}

/// Minute ticker: account active time from conntrack, decide, move device
/// addresses in and out of the nft sets (`patronus_firewall::seg_time`).
pub fn spawn_time_ticker(store: Arc<ConfigStore>) {
    tokio::spawn(async move {
        let secs = std::env::var("PATRONUS_TIME_TICK_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|s| *s > 0)
            .unwrap_or(5);
        let mut t = tokio::time::interval(std::time::Duration::from_secs(secs));
        let mut ticker = patronus_firewall::seg_time::TimeTicker::new();
        let mut last_err = String::new();
        let mut last_prune = 0i64;
        let mut seq = 0u64;
        loop {
            t.tick().await;
            let ct = tokio::task::spawn_blocking(read_conntrack)
                .await
                .unwrap_or_default();
            let at = patronus_firewall::schedule::now();
            match ticker.tick(&store, at, &ct, true).await {
                Ok(_) => last_err.clear(),
                Err(err) => {
                    if last_err != err.to_string() {
                        tracing::error!("time limits: {err}");
                        last_err = err.to_string();
                    }
                }
            }
            let now = chrono::Utc::now().timestamp();
            if now - last_prune >= 3600 {
                last_prune = now;
                let _ = patronus_firewall::seg_time::prune_usage(&store, at, 60).await;
            }
            seq += 1;
            publish_tick_ack(seq);
        }
    });
}

/// The plain-HTTP "time's up" / grace page (patronus-captiveportal).
pub fn spawn_timeup_portal(store: Arc<ConfigStore>) {
    tokio::spawn(async move {
        let port = patronus_firewall::seg_time::portal_port(&store).await;
        let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
        if let Err(err) = patronus_captiveportal::timeup::serve(store, addr).await {
            tracing::error!("time's-up page on {addr}: {err}");
        }
    });
}
