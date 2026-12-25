//! Hit counters per firewall / NAT rule: a sampler turns the nft counters
//! (which restart at 0 with every apply) into cumulative totals and records
//! when a counter last moved. Read by `GET /api/firewall/rules/hits`.
//! Table `fw_hits` (migration 0120, NON_CONFIG).

use patronus_config::db::PoolWriteExt as _;
use patronus_config::ConfigStore;
use patronus_firewall::hits::{self, Count, Tag};
use serde::Serialize;
use sqlx::Row;
use std::collections::BTreeMap;
use std::sync::Arc;

/// How often the counters are read.
pub const SAMPLE_SECS: u64 = 5;

/// One stored row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stored {
    pub packets: u64,
    pub bytes: u64,
    pub raw_packets: u64,
    pub raw_bytes: u64,
    pub last_hit: Option<i64>,
    pub since: i64,
}

/// What the API shows for one rule.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Hit {
    pub packets: u64,
    pub bytes: u64,
    pub last_hit: Option<i64>,
    pub since: i64,
}

/// Fold a fresh nft reading into the stored row. A reading below the last one
/// means the counter restarted (a re-apply): the whole new value is new traffic.
pub fn advance(prev: Option<&Stored>, raw: Count, now: i64) -> Stored {
    let mut s = prev.cloned().unwrap_or(Stored {
        since: now,
        ..Default::default()
    });
    let (dp, db) = if raw.packets >= s.raw_packets && raw.bytes >= s.raw_bytes {
        (raw.packets - s.raw_packets, raw.bytes - s.raw_bytes)
    } else {
        (raw.packets, raw.bytes)
    };
    s.packets += dp;
    s.bytes += db;
    if dp > 0 {
        s.last_hit = Some(now);
    }
    s.raw_packets = raw.packets;
    s.raw_bytes = raw.bytes;
    s
}

/// Record one sample of the live counters.
pub async fn record(
    store: &ConfigStore,
    totals: &BTreeMap<Tag, Count>,
    now: i64,
) -> anyhow::Result<()> {
    let pool = store.pool()?;
    let rows = sqlx::query(
        "SELECT tag, packets, bytes, raw_packets, raw_bytes, last_hit, since FROM fw_hits",
    )
    .fetch_all(pool)
    .await?;
    let mut have: BTreeMap<String, Stored> = BTreeMap::new();
    for r in rows {
        have.insert(
            r.get::<String, _>(0),
            Stored {
                packets: r.get::<i64, _>(1) as u64,
                bytes: r.get::<i64, _>(2) as u64,
                raw_packets: r.get::<i64, _>(3) as u64,
                raw_bytes: r.get::<i64, _>(4) as u64,
                last_hit: r.get::<Option<i64>, _>(5),
                since: r.get::<i64, _>(6),
            },
        );
    }
    let mut tx = pool.begin_write().await?;
    for (tag, raw) in totals {
        let key = tag.key();
        let next = advance(have.get(&key), *raw, now);
        if have.get(&key) == Some(&next) {
            continue;
        }
        sqlx::query(
            "INSERT INTO fw_hits (tag, packets, bytes, raw_packets, raw_bytes, last_hit, since)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(tag) DO UPDATE SET packets = excluded.packets, bytes = excluded.bytes,
               raw_packets = excluded.raw_packets, raw_bytes = excluded.raw_bytes,
               last_hit = excluded.last_hit",
        )
        .bind(&key)
        .bind(next.packets as i64)
        .bind(next.bytes as i64)
        .bind(next.raw_packets as i64)
        .bind(next.raw_bytes as i64)
        .bind(next.last_hit)
        .bind(next.since)
        .execute(&mut *tx)
        .await?;
    }
    // a rule that no longer exists in the ruleset takes its row with it (ids are reused)
    for key in have.keys() {
        if !totals.keys().any(|t| &t.key() == key) {
            sqlx::query("DELETE FROM fw_hits WHERE tag = ?")
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Everything stored, by tag key.
pub async fn read(store: &ConfigStore) -> anyhow::Result<BTreeMap<String, Hit>> {
    let rows = sqlx::query("SELECT tag, packets, bytes, last_hit, since FROM fw_hits")
        .fetch_all(store.pool()?)
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.get::<String, _>(0),
                Hit {
                    packets: r.get::<i64, _>(1) as u64,
                    bytes: r.get::<i64, _>(2) as u64,
                    last_hit: r.get::<Option<i64>, _>(3),
                    since: r.get::<i64, _>(4),
                },
            )
        })
        .collect())
}

/// The hit numbers of a filter or NAT rule (a port forward shows the traffic
/// of its forward accept when it has one).
pub fn for_rule(all: &BTreeMap<String, Hit>, id: u64, nat: bool) -> Option<Hit> {
    if nat {
        all.get(&format!("n{id}f"))
            .or_else(|| all.get(&format!("n{id}")))
            .cloned()
    } else {
        all.get(&id.to_string()).cloned()
    }
}

/// Forget every counter (the "Reset" button).
pub async fn reset(store: &ConfigStore) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM fw_hits")
        .execute(store.pool()?)
        .await?;
    Ok(())
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn c(p: u64, b: u64) -> Count {
        Count {
            packets: p,
            bytes: b,
        }
    }

    #[test]
    fn a_restart_of_the_nft_counter_keeps_the_total() {
        let a = advance(None, c(10, 1000), 100);
        assert_eq!((a.packets, a.last_hit, a.since), (10, Some(100), 100));
        let b = advance(Some(&a), c(10, 1000), 105);
        assert_eq!(
            (b.packets, b.last_hit),
            (10, Some(100)),
            "idle: last hit stays"
        );
        let d = advance(Some(&b), c(14, 1400), 110);
        assert_eq!((d.packets, d.bytes, d.last_hit), (14, 1400, Some(110)));
        // re-apply: the nft counter is back near 0
        let e = advance(Some(&d), c(3, 300), 115);
        assert_eq!((e.packets, e.bytes, e.last_hit), (17, 1700, Some(115)));
        let f = advance(Some(&e), c(0, 0), 120);
        assert_eq!((f.packets, f.last_hit), (17, Some(115)));
    }

    #[test]
    fn a_rule_never_hit_has_no_last_hit() {
        let a = advance(None, c(0, 0), 50);
        assert_eq!((a.packets, a.last_hit, a.since), (0, None, 50));
    }
}
