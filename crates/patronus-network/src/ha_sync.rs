//! HA configuration sync (lane G, phase 2): settings and history.
//!
//! The primary pushes selected sections of its configuration (see
//! `patronus_config::hasync`) over HTTPS to the backup with a dedicated API key; the backup merges
//! them into its own configuration, applies them through its normal appliers (rolling back on a
//! refusal) and answers with the result, which the primary shows. Settings are `ha.cfgsync.*`
//! keys of `lan_settings` (declarative config: export, plan, apply, API, HA page); each push /
//! receive leaves a row in `ha_sync_history` (measured, not configuration, pruned to
//! `history_keep`).

use crate::lan::{self, db_err, invalid, now};
use patronus_config::hasync::SECTIONS;
use patronus_config::store::ConfigStore;
use patronus_core::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::BTreeMap;

pub const DEFAULT_CHECK_SECS: u32 = 20;
pub const DEFAULT_RETRY_SECS: u32 = 60;
/// The target restores the whole configuration inside the push request (about 20 s on an idle lab router, longer on a busy one): a
/// shorter limit makes the owner report "cannot reach the peer" while the peer is still applying.
pub const DEFAULT_TIMEOUT_SECS: u32 = 120;
pub const DEFAULT_HISTORY_KEEP: u32 = 200;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SyncSettings {
    /// this node is the source: it pushes its configuration to the peer
    pub push: bool,
    /// this node is a target: it accepts pushes made with an operator API key
    pub accept: bool,
    /// `https://host[:port]` of the peer's web UI; empty = `https://<ha.peer>`
    pub peer_url: Option<String>,
    /// `sha256//<base64>` pin of the peer's TLS public key (shown on the peer's HA page)
    pub peer_pin: Option<String>,
    /// operator API key created on the peer for this purpose (never returned by the API)
    #[serde(skip)]
    pub api_key: String,
    /// seconds between looks for a changed configuration
    pub check_secs: u32,
    /// seconds before a failed push is tried again
    pub retry_secs: u32,
    /// seconds a push may take
    pub timeout_secs: u32,
    /// history rows kept
    pub history_keep: u32,
    /// switched-on sections
    pub sections: Vec<String>,
    /// sync v2 (whole configuration, generation + hash, self-test). OFF by default until the whole HA
    /// redesign is proven: with it off, nothing in this module changes what a current user sees.
    pub v2: bool,
}

impl Default for SyncSettings {
    fn default() -> Self {
        Self {
            push: false,
            accept: false,
            peer_url: None,
            peer_pin: None,
            api_key: String::new(),
            check_secs: DEFAULT_CHECK_SECS,
            retry_secs: DEFAULT_RETRY_SECS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            history_keep: DEFAULT_HISTORY_KEEP,
            sections: SECTIONS.iter().map(|s| s.name.to_string()).collect(),
            v2: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncInput {
    #[serde(default)]
    pub push: Option<bool>,
    #[serde(default)]
    pub accept: Option<bool>,
    #[serde(default)]
    pub peer_url: Option<String>,
    #[serde(default)]
    pub peer_pin: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub check_secs: Option<u32>,
    #[serde(default)]
    pub retry_secs: Option<u32>,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
    #[serde(default)]
    pub history_keep: Option<u32>,
    /// section name -> on/off
    #[serde(default)]
    pub sections: Option<BTreeMap<String, bool>>,
    #[serde(default)]
    pub v2: Option<bool>,
}

fn opt(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn ranged(v: Option<String>, lo: u32, hi: u32, d: u32) -> u32 {
    v.and_then(|v| v.parse().ok())
        .filter(|v| (lo..=hi).contains(v))
        .unwrap_or(d)
}

pub async fn sync_settings(store: &ConfigStore) -> Result<SyncSettings> {
    let m = lan::settings_with_prefix(store, "ha.cfgsync.").await?;
    let g = |k: &str| m.get(&format!("ha.cfgsync.{k}")).cloned();
    let d = SyncSettings::default();
    Ok(SyncSettings {
        push: g("push").is_some_and(|v| lan::flag(&v)),
        accept: g("accept").is_some_and(|v| lan::flag(&v)),
        peer_url: opt(g("peer_url")),
        peer_pin: opt(g("peer_pin")),
        api_key: g("api_key").unwrap_or_default(),
        check_secs: ranged(g("check_secs"), 5, 3600, d.check_secs),
        retry_secs: ranged(g("retry_secs"), 10, 3600, d.retry_secs),
        timeout_secs: ranged(g("timeout_secs"), 5, 600, d.timeout_secs),
        history_keep: ranged(g("history_keep"), 10, 10000, d.history_keep),
        v2: g("v2").is_some_and(|v| lan::flag(&v)),
        sections: SECTIONS
            .iter()
            .filter(|s| {
                g(&format!("section.{}", s.name))
                    .map(|v| lan::flag(&v))
                    .unwrap_or(true)
            })
            .map(|s| s.name.to_string())
            .collect(),
    })
}

/// `https://host[:port]` only (no path, query or credentials).
pub fn check_peer_url(s: &str) -> Result<String> {
    let s = s.trim().trim_end_matches('/');
    let rest = s
        .strip_prefix("https://")
        .ok_or_else(|| invalid(format!("peer URL {s:?}: must start with https://")))?;
    let ok = !rest.is_empty()
        && rest.len() <= 253
        && !rest.contains(['/', '?', '#', '@', ' ', '"', '\\'])
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if !ok {
        return Err(invalid(format!(
            "peer URL {s:?}: https://host or https://host:port"
        )));
    }
    Ok(format!("https://{rest}"))
}

/// `sha256//` + 44 base64 characters.
pub fn check_pin(s: &str) -> Result<String> {
    let s = s.trim();
    let b = s
        .strip_prefix("sha256//")
        .ok_or_else(|| invalid(format!("peer pin {s:?}: sha256//<base64>")))?;
    if b.len() != 44
        || !b
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    {
        return Err(invalid(format!(
            "peer pin {s:?}: sha256//<44 base64 characters>"
        )));
    }
    Ok(s.to_string())
}

fn check_key(s: &str) -> Result<String> {
    let s = s.trim();
    if s.len() < 8 || s.len() > 200 || !s.chars().all(|c| c.is_ascii_graphic()) {
        return Err(invalid("API key: the token shown when the key was created"));
    }
    Ok(s.to_string())
}

pub async fn save_sync_settings(store: &ConfigStore, i: &SyncInput) -> Result<SyncSettings> {
    let mut s = sync_settings(store).await?;
    if let Some(v) = i.push {
        s.push = v;
    }
    if let Some(v) = i.accept {
        s.accept = v;
    }
    if let Some(v) = i.v2 {
        s.v2 = v;
    }
    if let Some(v) = &i.peer_url {
        s.peer_url = if v.trim().is_empty() {
            None
        } else {
            Some(check_peer_url(v)?)
        };
    }
    if let Some(v) = &i.peer_pin {
        s.peer_pin = if v.trim().is_empty() {
            None
        } else {
            Some(check_pin(v)?)
        };
    }
    if let Some(v) = &i.api_key {
        s.api_key = if v.trim().is_empty() {
            String::new()
        } else {
            check_key(v)?
        };
    }
    for (what, v, lo, hi, dst) in [
        ("check interval", i.check_secs, 5, 3600, &mut s.check_secs),
        ("retry delay", i.retry_secs, 10, 3600, &mut s.retry_secs),
        ("timeout", i.timeout_secs, 5, 600, &mut s.timeout_secs),
        (
            "history length",
            i.history_keep,
            10,
            10000,
            &mut s.history_keep,
        ),
    ] {
        if let Some(v) = v {
            if !(lo..=hi).contains(&v) {
                return Err(invalid(format!("{what}: {lo}-{hi}")));
            }
            *dst = v;
        }
    }
    if let Some(m) = &i.sections {
        for (name, on) in m {
            if !SECTIONS.iter().any(|s| s.name == name) {
                return Err(invalid(format!(
                    "sync section {name:?}: one of {}",
                    SECTIONS
                        .iter()
                        .map(|s| s.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            s.sections.retain(|n| n != name);
            if *on {
                s.sections.push(name.clone());
            }
        }
    }
    if s.push && crate::ha_standby::passive(store).await {
        return Err(invalid(
            "this node is a passive standby: it receives the configuration and is never a sync source (set HA standby to off first)",
        ));
    }
    if s.push && s.accept {
        return Err(invalid(
            "a node either pushes its configuration or accepts it, not both (the two would overwrite each other)",
        ));
    }
    if s.push && s.api_key.is_empty() {
        return Err(invalid(
            "pushing needs the peer's API key (create an operator key on the peer)",
        ));
    }
    if s.push && s.peer_pin.is_none() {
        return Err(invalid(
            "pushing needs the peer's TLS pin (shown on the peer's HA page): the API key is never sent to an unverified server",
        ));
    }
    let on = |b: bool| (b as u8).to_string();
    let mut kv = vec![
        ("ha.cfgsync.push".to_string(), on(s.push)),
        ("ha.cfgsync.accept".into(), on(s.accept)),
        (
            "ha.cfgsync.peer_url".into(),
            s.peer_url.clone().unwrap_or_default(),
        ),
        (
            "ha.cfgsync.peer_pin".into(),
            s.peer_pin.clone().unwrap_or_default(),
        ),
        ("ha.cfgsync.api_key".into(), s.api_key.clone()),
        ("ha.cfgsync.v2".into(), on(s.v2)),
        ("ha.cfgsync.check_secs".into(), s.check_secs.to_string()),
        ("ha.cfgsync.retry_secs".into(), s.retry_secs.to_string()),
        ("ha.cfgsync.timeout_secs".into(), s.timeout_secs.to_string()),
        ("ha.cfgsync.history_keep".into(), s.history_keep.to_string()),
    ];
    for sec in SECTIONS {
        kv.push((
            format!("ha.cfgsync.section.{}", sec.name),
            on(s.sections.iter().any(|n| n == sec.name)),
        ));
    }
    for (k, v) in kv {
        lan::set_setting(store, &k, &v).await?;
    }
    Ok(s)
}

/// The peer's base URL: the setting, else `https://<ha.peer>`.
pub fn peer_base(s: &SyncSettings, ha_peer: Option<&str>) -> Option<String> {
    if let Some(u) = &s.peer_url {
        return Some(u.clone());
    }
    ha_peer.map(|p| {
        if p.contains(':') {
            format!("https://[{p}]")
        } else {
            format!("https://{p}")
        }
    })
}

// ---------------------------------------------------------------------------
// history
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HistoryRow {
    pub id: i64,
    pub ts: i64,
    pub direction: String,
    pub peer: String,
    pub sections: String,
    pub ok: bool,
    pub message: String,
    pub duration_ms: i64,
    pub config_hash: String,
}

#[allow(clippy::too_many_arguments)]
pub async fn record(
    store: &ConfigStore,
    direction: &str,
    peer: &str,
    sections: &[String],
    ok: bool,
    message: &str,
    duration_ms: i64,
    config_hash: &str,
) -> Result<()> {
    let keep = sync_settings(store).await?.history_keep;
    let pool = store.pool()?;
    sqlx::query(
        "INSERT INTO ha_sync_history (ts, direction, peer, sections, ok, message, duration_ms, config_hash)
         VALUES (?,?,?,?,?,?,?,?)",
    )
    .bind(now())
    .bind(direction)
    .bind(peer)
    .bind(sections.join(","))
    .bind(ok as i64)
    .bind(message.chars().take(2000).collect::<String>())
    .bind(duration_ms)
    .bind(config_hash)
    .execute(pool)
    .await
    .map_err(db_err("record sync"))?;
    sqlx::query(
        "DELETE FROM ha_sync_history WHERE id NOT IN (SELECT id FROM ha_sync_history ORDER BY id DESC LIMIT ?)",
    )
    .bind(i64::from(keep))
    .execute(pool)
    .await
    .map_err(db_err("prune sync history"))?;
    Ok(())
}

pub async fn history(store: &ConfigStore, limit: i64) -> Result<Vec<HistoryRow>> {
    let rows = sqlx::query(
        "SELECT id, ts, direction, peer, sections, ok, message, duration_ms, config_hash
         FROM ha_sync_history ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(store.pool()?)
    .await
    .map_err(db_err("read sync history"))?;
    Ok(rows
        .iter()
        .map(|r| HistoryRow {
            id: r.get(0),
            ts: r.get(1),
            direction: r.get(2),
            peer: r.get(3),
            sections: r.get(4),
            ok: r.get::<i64, _>(5) != 0,
            message: r.get(6),
            duration_ms: r.get(7),
            config_hash: r.get(8),
        })
        .collect())
}

/// What the HA page shows: last push, last receive, and whether the last push failed.
pub async fn status(store: &ConfigStore) -> Result<Value> {
    let h = history(store, 50).await?;
    let last = |dir: &str| h.iter().find(|r| r.direction == dir).cloned();
    let last_ok = |dir: &str| h.iter().find(|r| r.direction == dir && r.ok).cloned();
    Ok(json!({
        "last_push": last("push"),
        "last_push_ok": last_ok("push"),
        "last_receive": last("receive"),
        "recent": h.into_iter().take(10).collect::<Vec<_>>(),
    }))
}

/// Hash of the last successful push (what the peer is known to have), if any.
pub async fn last_pushed_hash(store: &ConfigStore) -> Result<Option<String>> {
    let r = sqlx::query(
        "SELECT config_hash FROM ha_sync_history WHERE direction='push' AND ok=1 ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(store.pool()?)
    .await
    .map_err(db_err("read sync history"))?;
    Ok(r.map(|r| r.get(0)))
}

// ---------------------------------------------------------------------------
// v2: generation, applied state, self-test (redesign 2.2.G)
// ---------------------------------------------------------------------------

/// Small key/value state of the sync (table `ha_sync_state`, measured, never exported).
pub async fn state_get(store: &ConfigStore, key: &str) -> Result<Option<String>> {
    let r = sqlx::query("SELECT value FROM ha_sync_state WHERE key = ?")
        .bind(key)
        .fetch_optional(store.pool()?)
        .await
        .map_err(db_err("read sync state"))?;
    Ok(r.map(|r| r.get(0)))
}

/// Several state values in ONE statement (one pool connection instead of one per key), in the order of `keys`.
pub async fn state_get_many(store: &ConfigStore, keys: &[&str]) -> Result<Vec<Option<String>>> {
    // a fixed statement: the keys travel as ONE bound JSON list
    let list = serde_json::to_string(keys).unwrap_or_else(|_| "[]".into());
    let rows = sqlx::query(
        "SELECT key, value FROM ha_sync_state WHERE key IN (SELECT value FROM json_each(?))",
    )
    .bind(list)
    .fetch_all(store.pool()?)
    .await
    .map_err(db_err("read sync state"))?;
    let found: std::collections::HashMap<String, String> =
        rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    Ok(keys.iter().map(|k| found.get(*k).cloned()).collect())
}

pub async fn state_set(store: &ConfigStore, key: &str, value: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO ha_sync_state (key, value, updated_at) VALUES (?,?,?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(value)
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(db_err("write sync state"))?;
    Ok(())
}

/// A received configuration is being restored right now (between `begin_applying` and `end_applying`): the store holds a mix of the
/// old and the new document, so a self-test would read it as "changed after it was applied" (flaky red under load, bench PM Dec 28).
/// A marker older than `APPLYING_MAX_S` is a crashed apply and ignored.
pub const APPLYING_MAX_S: i64 = 300;

pub async fn begin_applying(store: &ConfigStore) -> Result<()> {
    state_set(store, "applying", &now().to_string()).await
}

pub async fn end_applying(store: &ConfigStore) -> Result<()> {
    state_clear(store, "applying").await
}

pub async fn applying(store: &ConfigStore) -> Result<bool> {
    Ok(applying_in(state_get(store, "applying").await?.as_deref()))
}

fn applying_in(v: Option<&str>) -> bool {
    v.and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|t| now() - t < APPLYING_MAX_S)
}

fn parsed<T: serde::de::DeserializeOwned>(v: &Option<String>) -> Option<T> {
    v.as_deref().and_then(|v| serde_json::from_str(v).ok())
}

pub async fn state_clear(store: &ConfigStore, key: &str) -> Result<()> {
    sqlx::query("DELETE FROM ha_sync_state WHERE key = ?")
        .bind(key)
        .execute(store.pool()?)
        .await
        .map_err(db_err("clear sync state"))?;
    Ok(())
}

/// The source's generation for a document with `hash`: the stored one while the hash is unchanged, the
/// next one when it changed. Monotone for the life of the store (a restored store restarts it; the
/// target then sees an older generation than it holds and refuses, see [`generation_verdict`]).
pub async fn next_generation(store: &ConfigStore, hash: &str) -> Result<i64> {
    let gen: i64 = state_get(store, "generation")
        .await?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let last = state_get(store, "source_hash").await?.unwrap_or_default();
    if gen > 0 && last == hash {
        return Ok(gen);
    }
    let gen = gen + 1;
    state_set(store, "generation", &gen.to_string()).await?;
    state_set(store, "source_hash", hash).await?;
    Ok(gen)
}

/// What a target has taken: the document the last successful receive carried.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    pub generation: i64,
    pub hash: String,
    pub schema: i64,
    pub at: i64,
    /// hash of every table of the received document (so a red self-test says WHICH tables changed); empty for older records
    #[serde(default)]
    pub tables: std::collections::BTreeMap<String, String>,
}

pub async fn applied(store: &ConfigStore) -> Result<Option<Applied>> {
    Ok(state_get(store, "applied")
        .await?
        .and_then(|v| serde_json::from_str(&v).ok()))
}

pub async fn record_applied(store: &ConfigStore, a: &Applied) -> Result<()> {
    state_set(
        store,
        "applied",
        &serde_json::to_string(a).unwrap_or_default(),
    )
    .await
}

/// A target never goes back to an older generation of the same source (a delayed or replayed push):
/// `Err(reason)` when `incoming` is older than what it holds.
pub fn generation_verdict(
    held: Option<&Applied>,
    incoming: i64,
) -> std::result::Result<(), String> {
    match held {
        Some(h) if incoming < h.generation => Err(format!(
            "generation {incoming} is older than generation {} already applied here (a delayed push or a restored source); \
             nothing was changed",
            h.generation
        )),
        _ => Ok(()),
    }
}

/// Why the source stopped pushing (a peer that refused the schema): shown on the HA page, cleared by the
/// next accepted push. Pausing is not an error: the pair keeps running, the source just stops retrying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paused {
    pub since: i64,
    pub code: String,
    pub reason: String,
}

pub async fn paused(store: &ConfigStore) -> Result<Option<Paused>> {
    Ok(state_get(store, "paused")
        .await?
        .and_then(|v| serde_json::from_str(&v).ok()))
}

pub async fn set_paused(store: &ConfigStore, p: Option<&Paused>) -> Result<()> {
    match p {
        Some(p) => {
            state_set(
                store,
                "paused",
                &serde_json::to_string(p).unwrap_or_default(),
            )
            .await
        }
        None => state_clear(store, "paused").await,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    /// a failed required check makes the whole result red; the others are shown only
    pub required: bool,
    pub detail: String,
}

/// The standby's report about itself: what it holds, whether that equals what the owner sent, and whether
/// it could take over (the checks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfTest {
    pub ts: i64,
    /// `apply` | `timer` | `manual`
    pub trigger: String,
    pub generation: i64,
    pub applied_hash: String,
    pub local_hash: String,
    pub hash_match: bool,
    pub schema: i64,
    pub version: String,
    pub ok: bool,
    pub checks: Vec<Check>,
}

/// Everything the self-test reads from the machine, so tests can fake it.
pub trait Env: Send + Sync {
    fn free_mb(&self, path: &str) -> Option<u64>;
    /// `Some(true)` when the Patronus firewall table is loaded; `None` when nft cannot be asked
    fn firewall_loaded(&self) -> Option<bool>;
}

pub struct SysEnv;

impl Env for SysEnv {
    fn free_mb(&self, path: &str) -> Option<u64> {
        let c = std::ffi::CString::new(path).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64) / 1024 / 1024)
    }
    fn firewall_loaded(&self) -> Option<bool> {
        let o = std::process::Command::new("nft")
            .args(["list", "tables"])
            .output()
            .ok()?;
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).contains("table inet patronus"))
    }
}

/// Free space a standby needs on `/` and on the state directory before it counts as able to take over
/// (`PATRONUS_SELFTEST_MIN_FREE_MB` overrides it, for tests).
pub fn min_free_mb() -> u64 {
    std::env::var("PATRONUS_SELFTEST_MIN_FREE_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200)
}

/// Run the checks now and store the report. Required checks: the configuration here is exactly the one
/// that was last received (hash of this node's own export equals the applied hash), the store accepts a
/// write, there is free space, the schema window holds. Shown only: the firewall table is loaded, the
/// package version.
pub async fn run_selftest(store: &ConfigStore, env: &dyn Env, trigger: &str) -> Result<SelfTest> {
    use patronus_config::hasync_v2 as v2;
    let mut checks = Vec::new();
    let mut add = |name: &str, ok: bool, required: bool, detail: String| {
        checks.push(Check {
            name: name.into(),
            ok,
            required,
            detail,
        });
    };
    let held = applied(store).await?;
    let local_doc = v2::export_whole(store).await?;
    let local = v2::whole_hash(&local_doc);
    let (gen, want, schema) = held
        .as_ref()
        .map(|a| (a.generation, a.hash.clone(), a.schema))
        .unwrap_or((0, String::new(), 0));
    let hash_match = held.is_some() && local == want;
    add(
        "configuration",
        hash_match,
        true,
        match (&held, hash_match) {
            (None, _) => "no configuration has been received from the owner yet".into(),
            (Some(a), true) => format!("identical to the owner's generation {}", a.generation),
            (Some(a), false) => {
                let mine = v2::table_hashes(&local_doc);
                let mut t: Vec<&str> = mine
                    .keys()
                    .chain(a.tables.keys())
                    .filter(|k| mine.get(*k) != a.tables.get(*k))
                    .map(String::as_str)
                    .collect();
                t.sort_unstable();
                t.dedup();
                format!(
                    "differs from what was received at generation {}: the configuration here was changed after it was applied{}",
                    a.generation,
                    if t.is_empty() {
                        String::new()
                    } else {
                        format!(" (tables: {})", t.join(", "))
                    }
                )
            }
        },
    );
    add(
        "schema",
        held.is_none() || (v2::SCHEMA_OLDEST..=v2::SCHEMA).contains(&schema),
        true,
        format!(
            "this build reads schema {} to {}{}",
            v2::SCHEMA_OLDEST,
            v2::SCHEMA,
            if held.is_some() {
                format!(", the applied document is {schema}")
            } else {
                String::new()
            }
        ),
    );
    let probe = format!("{}", now());
    let w = state_set(store, "write_probe", &probe).await;
    add(
        "store_writable",
        w.is_ok(),
        true,
        match &w {
            Ok(()) => "the configuration store accepts a write".into(),
            Err(e) => format!("the configuration store refused a write: {e}"),
        },
    );
    let need = min_free_mb();
    for path in ["/", "/var/lib/patronus"] {
        if let Some(f) = env.free_mb(path) {
            add(
                &format!("disk {path}"),
                f >= need,
                true,
                format!("{f} MiB free, {need} MiB needed"),
            );
        }
    }
    match env.firewall_loaded() {
        Some(l) => add(
            "firewall",
            l,
            false,
            if l {
                "the Patronus firewall table is loaded".into()
            } else {
                "the Patronus firewall table is not loaded".into()
            },
        ),
        None => add("firewall", true, false, "nft could not be asked".into()),
    }
    let ok = checks.iter().all(|c| c.ok || !c.required);
    let t = SelfTest {
        ts: now(),
        trigger: trigger.into(),
        generation: gen,
        applied_hash: want,
        local_hash: local,
        hash_match,
        schema,
        version: env!("CARGO_PKG_VERSION").into(),
        ok,
        checks,
    };
    state_set(
        store,
        "selftest",
        &serde_json::to_string(&t).unwrap_or_default(),
    )
    .await?;
    Ok(t)
}

pub async fn last_selftest(store: &ConfigStore) -> Result<Option<SelfTest>> {
    Ok(state_get(store, "selftest")
        .await?
        .and_then(|v| serde_json::from_str(&v).ok()))
}

/// What the HA page of either node shows about v2 sync.
pub async fn v2_status(store: &ConfigStore) -> Result<Value> {
    // one statement for all seven state keys (it was one pool connection each)
    let v = state_get_many(
        store,
        &[
            "generation",
            "peer_selftest",
            "source_hash",
            "applied",
            "selftest",
            "applying",
            "paused",
        ],
    )
    .await?;
    let gen: i64 = v[0].as_deref().and_then(|v| v.parse().ok()).unwrap_or(0);
    let peer: Option<Value> = parsed(&v[1]);
    let source_hash = v[2].clone();
    let applied: Option<Applied> = parsed(&v[3]);
    let selftest: Option<SelfTest> = parsed(&v[4]);
    let applying = applying_in(v[5].as_deref());
    let paused: Option<Paused> = parsed(&v[6]);
    Ok(json!({
        "source_generation": gen,
        "source_hash": source_hash,
        "applied": applied,
        "selftest": selftest,
        "applying": applying,
        "selftest_state": if applying { "pending" } else { selftest_state(applied.as_ref(), selftest.as_ref()) },
        "peer_selftest": peer,
        "peer_selftest_state": peer_selftest_state(peer.as_ref(), gen, source_hash.as_deref()),
        "paused": paused,
    }))
}

/// What the self-test of THIS node says, in words a reader (and a test) can rely on: `none` (nothing applied yet, nothing to test),
/// `pending` (a configuration was applied and its self-test has not finished: `selftest` is null or still the one of an older
/// generation: NOT red), `ok` or `red`.
pub fn selftest_state(applied: Option<&Applied>, st: Option<&SelfTest>) -> &'static str {
    match (applied, st) {
        (None, None) => "none",
        (Some(_), None) => "pending",
        (Some(a), Some(t)) if t.generation != a.generation => "pending",
        (_, Some(t)) if t.ok => "ok",
        (_, Some(_)) => "red",
    }
}

/// The same for the peer's report as the source last read it: `unknown` (never read), `behind` (the report is about an older
/// generation or hash than the source holds now: read it again, it says nothing about the current configuration), `ok` or `red`.
pub fn peer_selftest_state(
    peer: Option<&Value>,
    source_gen: i64,
    source_hash: Option<&str>,
) -> &'static str {
    let Some(p) = peer else {
        return "unknown";
    };
    let gen = p["generation"].as_i64().unwrap_or(-1);
    let hash = p["applied_hash"].as_str().unwrap_or_default();
    if gen != source_gen || source_hash.is_none_or(|h| h != hash) {
        return "behind";
    }
    if p["ok"] == true {
        "ok"
    } else {
        "red"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> (tempfile::TempDir, ConfigStore) {
        let d = tempfile::tempdir().unwrap();
        let s = ConfigStore::open(d.path().join("c.db")).await.unwrap();
        (d, s)
    }

    const PIN: &str = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[tokio::test]
    async fn a_selftest_that_has_not_run_is_pending_not_red() {
        let a = Applied {
            generation: 3,
            hash: "h".into(),
            schema: 2,
            at: 1,
            tables: Default::default(),
        };
        let t = |generation, ok| SelfTest {
            ts: 5,
            trigger: "apply".into(),
            generation,
            applied_hash: "h".into(),
            local_hash: "h".into(),
            hash_match: ok,
            schema: 2,
            version: "x".into(),
            ok,
            checks: vec![],
        };
        assert_eq!(selftest_state(None, None), "none");
        assert_eq!(selftest_state(Some(&a), None), "pending");
        assert_eq!(
            selftest_state(Some(&a), Some(&t(2, true))),
            "pending",
            "the report of an older generation"
        );
        assert_eq!(selftest_state(Some(&a), Some(&t(3, true))), "ok");
        assert_eq!(selftest_state(Some(&a), Some(&t(3, false))), "red");
        let p = |g: i64, h: &str, ok: bool| json!({"generation": g, "applied_hash": h, "ok": ok});
        assert_eq!(peer_selftest_state(None, 3, Some("h")), "unknown");
        assert_eq!(
            peer_selftest_state(Some(&p(2, "h0", true)), 3, Some("h")),
            "behind"
        );
        assert_eq!(
            peer_selftest_state(Some(&p(3, "h", true)), 3, Some("h")),
            "ok"
        );
        assert_eq!(
            peer_selftest_state(Some(&p(3, "h", false)), 3, Some("h")),
            "red"
        );
        assert_eq!(
            peer_selftest_state(Some(&p(3, "h", true)), 3, None),
            "behind"
        );
    }

    #[tokio::test]
    async fn a_passive_standby_is_never_a_sync_source() {
        let (_d, s) = store().await;
        crate::lan::set_setting(&s, crate::ha_standby::KEY, crate::ha_standby::PASSIVE)
            .await
            .unwrap();
        let e = save_sync_settings(
            &s,
            &SyncInput {
                push: Some(true),
                api_key: Some("pat_abcdefgh".into()),
                peer_pin: Some(PIN.into()),
                peer_url: Some("https://192.168.50.3/".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("passive standby"), "{e}");
        assert!(!sync_settings(&s).await.unwrap().push);
        // receiving is fine
        let ok = save_sync_settings(
            &s,
            &SyncInput {
                accept: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(ok.accept && !ok.push);
    }

    #[tokio::test]
    async fn defaults_round_trip_and_validation() {
        let (_d, s) = store().await;
        let d = sync_settings(&s).await.unwrap();
        assert!(!d.push && !d.accept && d.sections.len() == SECTIONS.len());
        let e = save_sync_settings(
            &s,
            &SyncInput {
                push: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("API key"), "{e}");
        let e = save_sync_settings(
            &s,
            &SyncInput {
                push: Some(true),
                api_key: Some("pat_abcdefgh".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("pin"), "{e}");
        let ok = save_sync_settings(
            &s,
            &SyncInput {
                push: Some(true),
                api_key: Some("pat_abcdefgh".into()),
                peer_pin: Some(PIN.into()),
                peer_url: Some("https://192.168.50.3/".into()),
                sections: Some(BTreeMap::from([("nat".to_string(), false)])),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(ok.push && !ok.sections.contains(&"nat".to_string()));
        assert_eq!(ok.peer_url.as_deref(), Some("https://192.168.50.3"));
        let back = sync_settings(&s).await.unwrap();
        assert_eq!(back, ok);
        // both roles on one node are refused
        let e = save_sync_settings(
            &s,
            &SyncInput {
                accept: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("not both"), "{e}");
        assert!(save_sync_settings(
            &s,
            &SyncInput {
                check_secs: Some(1),
                ..Default::default()
            }
        )
        .await
        .is_err());
        assert!(save_sync_settings(
            &s,
            &SyncInput {
                sections: Some(BTreeMap::from([("interfaces".to_string(), true)])),
                ..Default::default()
            }
        )
        .await
        .is_err());
    }

    #[test]
    fn url_and_pin_checks() {
        assert!(check_peer_url("http://x").is_err());
        assert!(check_peer_url("https://a/b").is_err());
        assert!(check_peer_url("https://u@a").is_err());
        assert_eq!(
            check_peer_url("https://fw2.lan:8443/").unwrap(),
            "https://fw2.lan:8443"
        );
        assert!(check_pin("sha256//short").is_err());
        assert!(check_pin(PIN).is_ok());
        let sset = SyncSettings::default();
        assert_eq!(
            peer_base(&sset, Some("10.0.0.3")).as_deref(),
            Some("https://10.0.0.3")
        );
        assert_eq!(
            peer_base(&sset, Some("fd00::3")).as_deref(),
            Some("https://[fd00::3]")
        );
        assert_eq!(peer_base(&sset, None), None);
    }

    #[tokio::test]
    async fn history_is_pruned_and_reports_the_last_good_push() {
        let (_d, s) = store().await;
        save_sync_settings(
            &s,
            &SyncInput {
                history_keep: Some(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for i in 0..15 {
            record(
                &s,
                "push",
                "p",
                &["nat".into()],
                i % 2 == 0,
                "m",
                5,
                &format!("h{i}"),
            )
            .await
            .unwrap();
        }
        assert_eq!(history(&s, 100).await.unwrap().len(), 10);
        assert_eq!(last_pushed_hash(&s).await.unwrap().as_deref(), Some("h14"));
        record(&s, "push", "p", &[], false, "the peer refused", 5, "")
            .await
            .unwrap();
        assert_eq!(last_pushed_hash(&s).await.unwrap().as_deref(), Some("h14"));
        let st = status(&s).await.unwrap();
        assert_eq!(st["last_push"]["ok"], false);
        assert_eq!(st["last_push_ok"]["config_hash"], "h14");
    }
    struct FakeEnv {
        free: u64,
        fw: Option<bool>,
    }
    impl Env for FakeEnv {
        fn free_mb(&self, _: &str) -> Option<u64> {
            Some(self.free)
        }
        fn firewall_loaded(&self) -> Option<bool> {
            self.fw
        }
    }

    #[tokio::test]
    async fn generation_only_moves_when_the_document_changes() {
        let (_d, s) = store().await;
        assert_eq!(next_generation(&s, "h1").await.unwrap(), 1);
        assert_eq!(
            next_generation(&s, "h1").await.unwrap(),
            1,
            "same hash, same generation"
        );
        assert_eq!(next_generation(&s, "h2").await.unwrap(), 2);
        assert_eq!(
            next_generation(&s, "h1").await.unwrap(),
            3,
            "monotone, never reused"
        );
    }

    #[test]
    fn an_older_generation_is_refused_with_a_reason() {
        let held = Applied {
            generation: 7,
            hash: "x".into(),
            schema: 2,
            at: 1,
            tables: Default::default(),
        };
        assert!(generation_verdict(Some(&held), 7).is_ok());
        assert!(generation_verdict(Some(&held), 8).is_ok());
        assert!(generation_verdict(None, 1).is_ok());
        let e = generation_verdict(Some(&held), 6).unwrap_err();
        assert!(
            e.contains("older") && e.contains("nothing was changed"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn a_restore_in_progress_is_pending_not_red_and_a_crashed_one_expires() {
        let (_d, s) = store().await;
        assert!(!applying(&s).await.unwrap());
        begin_applying(&s).await.unwrap();
        assert!(applying(&s).await.unwrap());
        assert_eq!(v2_status(&s).await.unwrap()["selftest_state"], "pending");
        end_applying(&s).await.unwrap();
        assert!(!applying(&s).await.unwrap());
        // a marker left by a crash does not hold the status forever
        state_set(&s, "applying", &(now() - APPLYING_MAX_S - 1).to_string())
            .await
            .unwrap();
        assert!(!applying(&s).await.unwrap());
    }

    #[tokio::test]
    async fn selftest_is_red_until_the_owners_configuration_is_here_and_equal() {
        use patronus_config::hasync_v2 as v2;
        let (_d, s) = store().await;
        let env = FakeEnv {
            free: 5000,
            fw: Some(true),
        };
        let t = run_selftest(&s, &env, "timer").await.unwrap();
        assert!(!t.ok && !t.hash_match, "nothing received yet: {t:?}");
        assert!(t.checks.iter().any(|c| c.name == "configuration" && !c.ok));
        // the owner's document arrives and is applied: record what was applied
        let h = v2::whole_hash(&v2::export_whole(&s).await.unwrap());
        record_applied(
            &s,
            &Applied {
                generation: 4,
                hash: h.clone(),
                schema: 2,
                at: now(),
                tables: Default::default(),
            },
        )
        .await
        .unwrap();
        let t = run_selftest(&s, &env, "apply").await.unwrap();
        assert!(t.ok && t.hash_match && t.generation == 4, "{t:?}");
        assert_eq!(last_selftest(&s).await.unwrap().unwrap(), t);
        // someone edits the standby by hand: the hash no longer matches
        crate::lan::set_setting(&s, "dns.mode", "local")
            .await
            .unwrap();
        let t = run_selftest(&s, &env, "timer").await.unwrap();
        assert!(!t.ok && !t.hash_match);
        let c = t.checks.iter().find(|c| c.name == "configuration").unwrap();
        assert!(
            c.detail.contains("changed after it was applied"),
            "{}",
            c.detail
        );
        // the standby's own ha.* keys never count as a difference
        record_applied(
            &s,
            &Applied {
                generation: 4,
                hash: v2::whole_hash(&v2::export_whole(&s).await.unwrap()),
                schema: 2,
                at: now(),
                tables: Default::default(),
            },
        )
        .await
        .unwrap();
        crate::lan::set_setting(&s, "ha.priority", "90")
            .await
            .unwrap();
        assert!(run_selftest(&s, &env, "timer").await.unwrap().ok);
    }

    #[tokio::test]
    async fn selftest_fails_on_a_full_disk_but_not_on_a_missing_firewall_table() {
        use patronus_config::hasync_v2 as v2;
        let (_d, s) = store().await;
        let h = v2::whole_hash(&v2::export_whole(&s).await.unwrap());
        record_applied(
            &s,
            &Applied {
                generation: 1,
                hash: h,
                schema: 2,
                at: now(),
                tables: Default::default(),
            },
        )
        .await
        .unwrap();
        let full = run_selftest(
            &s,
            &FakeEnv {
                free: 3,
                fw: Some(true),
            },
            "timer",
        )
        .await
        .unwrap();
        assert!(!full.ok, "{full:?}");
        assert!(full
            .checks
            .iter()
            .any(|c| c.name.starts_with("disk") && !c.ok));
        let nofw = run_selftest(
            &s,
            &FakeEnv {
                free: 5000,
                fw: Some(false),
            },
            "timer",
        )
        .await
        .unwrap();
        assert!(
            nofw.ok,
            "the firewall line is shown, not required: {nofw:?}"
        );
        assert!(nofw
            .checks
            .iter()
            .any(|c| c.name == "firewall" && !c.ok && !c.required));
    }

    #[tokio::test]
    async fn pausing_is_remembered_and_cleared() {
        let (_d, s) = store().await;
        assert!(paused(&s).await.unwrap().is_none());
        let p = Paused {
            since: 5,
            code: "schema_too_new".into(),
            reason: "update the peer".into(),
        };
        set_paused(&s, Some(&p)).await.unwrap();
        assert_eq!(paused(&s).await.unwrap(), Some(p));
        set_paused(&s, None).await.unwrap();
        assert!(paused(&s).await.unwrap().is_none());
        let st = v2_status(&s).await.unwrap();
        assert_eq!(st["source_generation"], 0);
    }
}
