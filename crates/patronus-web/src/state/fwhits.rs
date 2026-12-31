//! Hit counters per firewall / NAT rule. The store side (stored rows, `advance`, `read`, `reset`) is
//! `patronus_firewall::hit_store`, shared with `patronus firewall rule hits`; the sampler that reads the
//! nft counters every few seconds runs here, in the web service. Read by `GET /api/firewall/rules/hits`.

use patronus_config::ConfigStore;
use patronus_firewall::hits;
use std::sync::Arc;

pub use patronus_firewall::hit_store::{advance, for_rule, read, record, reset, Hit, Stored};

/// How often the counters are read.
pub const SAMPLE_SECS: u64 = 5;

/// Sample the live counters every few seconds. Quiet when nft is not there.
pub fn spawn_sampler(store: Arc<ConfigStore>) {
    if std::env::var("PATRONUS_FWHITS")
        .map(|v| v == "0")
        .unwrap_or(false)
    {
        return;
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(SAMPLE_SECS));
        loop {
            tick.tick().await;
            let doc = tokio::task::spawn_blocking(hits::read_live).await;
            let Ok(Ok(doc)) = doc else { continue };
            let totals = hits::parse(&doc);
            if let Err(e) = record(&store, &totals, chrono::Utc::now().timestamp()).await {
                tracing::debug!("firewall hit counters: {e}");
            }
        }
    });
}
