//! HA configuration sync, web side (lane G phase 2, docs/HA-MAINTENANCE.md).
//!
//! Source node: a background task looks every `ha.cfgsync.check_secs` whether the switched-on
//! sections changed and pushes them (`POST /api/ha/sync/receive` on the peer) with curl: HTTPS,
//! the peer's public key pinned (`--pinnedpubkey`, so the API key is never sent to a server that
//! is not the peer), the key and the body on stdin. Target node: `receive` merges the sections into
//! its own configuration and applies it through `SystemManager::restore` (revision kept, undone
//! and re-applied when an applier refuses), then answers with the result; the source records it.

#![cfg(feature = "ha")]

use crate::state::AppState;
use patronus_config::{hasync, hasync_v2, ConfigStore};
use patronus_network::{ha, ha_sync};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicI64, Ordering};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64(data: &[u8]) -> String {
    let mut o = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                o.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for ch in s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=') {
        let v = B64.iter().position(|b| *b == ch)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// One DER element at the start of `d`: (tag, content, whole element length).
fn tlv(d: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *d.first()?;
    let l0 = *d.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for b in d.get(2..2 + n)? {
            l = (l << 8) | *b as usize;
        }
        (l, 2 + n)
    };
    let content = d.get(hdr..hdr + len)?;
    Some((tag, content, hdr + len))
}

/// `sha256//<base64>` pin (curl's `--pinnedpubkey`) of the first certificate in a PEM.
pub fn spki_pin(pem: &str) -> Option<String> {
    let b = pem.split("-----BEGIN CERTIFICATE-----").nth(1)?;
    let b = b.split("-----END CERTIFICATE-----").next()?;
    let der = unb64(b)?;
    let (_, cert, _) = tlv(&der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut rest = tbs;
    // optional [0] version, then serial, signature, issuer, validity, subject
    let (t, _, n) = tlv(rest)?;
    if t == 0xA0 {
        rest = &rest[n..];
    }
    for _ in 0..5 {
        let (_, _, n) = tlv(rest)?;
        rest = &rest[n..];
    }
    let (t, _, n) = tlv(rest)?;
    if t != 0x30 {
        return None;
    }
    Some(format!("sha256//{}", b64(&Sha256::digest(&rest[..n]))))
}

/// This node's own pin (what the other node's settings need).
pub async fn own_pin(state: &AppState) -> Option<String> {
    own_pin_store(&state.config_store).await
}

/// [`own_pin`] from the store alone (`patronus ha sync status`).
pub async fn own_pin_store(store: &ConfigStore) -> Option<String> {
    let w = patronus_config::webui::resolve(Some(store)).await;
    let path = if w.tls_cert.is_empty() {
        crate::tls::default_tls_dir().join("cert.pem")
    } else {
        std::path::PathBuf::from(&w.tls_cert)
    };
    spki_pin(&std::fs::read_to_string(path).ok()?)
}

pub fn hash_of(doc: &Value) -> String {
    Sha256::digest(hasync::canonical(doc).as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug)]
pub struct Pushed {
    pub sections: Vec<String>,
    pub hash: String,
    pub unchanged: bool,
    pub message: String,
}

/// A refusal that is part of the protocol, not a failure: the HTTP status and body the route sends and the
/// source reads (`code` is `schema_too_new`, `schema_too_old`, `generation_old`, `roles_missing`, `v2_off`).
#[derive(Debug)]
pub struct SyncRefusal {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub body: Value,
}

impl std::fmt::Display for SyncRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SyncRefusal {}

/// The source stopped pushing because the peer cannot read its schema (yet). Not a failure.
#[derive(Debug)]
pub struct PausedPush(pub String);

impl std::fmt::Display for PausedPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sync paused: {}", self.0)
    }
}

impl std::error::Error for PausedPush {}

fn refusal(status: u16, code: &str, message: String, extra: Value) -> SyncRefusal {
    let mut body = json!({"ok": false, "error": message, "code": code});
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    SyncRefusal {
        status,
        code: code.into(),
        message,
        body,
    }
}

/// Seconds between looks at a paused peer (is it updated now?).
const PAUSE_PROBE_SECS: i64 = 120;

/// What the peer's answer to a push means (pure, so it is unit-tested without a network).
#[derive(Debug, PartialEq)]
pub enum Reply {
    Applied {
        message: String,
        selftest: Option<Value>,
    },
    /// the peer cannot read our schema (yet): stop pushing, it is not a failure
    Pause {
        code: String,
        reason: String,
    },
    Failed(String),
}

pub fn interpret(code: u16, text: &str) -> Reply {
    let j: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    if (200..300).contains(&code) {
        return Reply::Applied {
            message: j["message"].as_str().unwrap_or("applied").to_string(),
            selftest: j.get("selftest").filter(|v| !v.is_null()).cloned(),
        };
    }
    if code == 409
        && matches!(
            j["code"].as_str(),
            Some("schema_too_new" | "schema_too_old")
        )
    {
        return Reply::Pause {
            code: j["code"].as_str().unwrap_or_default().into(),
            reason: j["error"]
                .as_str()
                .unwrap_or("the peer cannot read this schema")
                .into(),
        };
    }
    Reply::Failed(format!(
        "the peer refused (HTTP {code}): {}",
        j["error"].as_str().unwrap_or(text.trim())
    ))
}

fn quote(s: &str) -> String {
    crate::state::telemetry::curl_quote(s)
}

/// curl with the config on stdin; returns (HTTP status, body).
async fn curl(cfg: String) -> anyhow::Result<(u16, String)> {
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new("curl")
        .args(["-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("cannot run curl: {e}"))?;
    if let Some(mut si) = child.stdin.take() {
        si.write_all(cfg.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        let e = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!(
            "{}",
            if e.is_empty() {
                format!("curl failed ({})", out.status)
            } else {
                e
            }
        );
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", &text));
    Ok((code.trim().parse().unwrap_or(0), body.to_string()))
}

fn host_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Push the switched-on sections now. `force` pushes even when nothing changed since the last
/// good push. Every attempt is recorded in the history; a refusal by the peer is an `Err` with
/// the peer's own words.
pub async fn push(state: &AppState, force: bool) -> anyhow::Result<Pushed> {
    push_store(&state.config_store, force).await
}

/// What a push would send now: the section list and the hash of the document (`patronus ha sync
/// push-now --dry-run`), and whether the peer already has it.
#[derive(Debug)]
pub struct Plan {
    pub peer: String,
    pub sections: Vec<String>,
    pub hash: String,
    pub already_pushed: bool,
}

pub async fn plan_store(store: &ConfigStore) -> anyhow::Result<Plan> {
    let s = ha_sync::sync_settings(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let hs = ha::settings(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let peer = ha_sync::peer_base(&s, hs.peer.as_deref()).ok_or_else(|| {
        anyhow::anyhow!("Invalid: no peer address (set the peer URL or the HA peer)")
    })?;
    let doc = hasync::export_sections(store, &s.sections)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let hash = hash_of(&doc);
    let already_pushed = ha_sync::last_pushed_hash(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .as_deref()
        == Some(hash.as_str());
    Ok(Plan {
        peer,
        sections: s.sections,
        hash,
        already_pushed,
    })
}

/// [`push`] from the store alone: the CLI and the background pusher share this code.
pub async fn push_store(store: &ConfigStore, force: bool) -> anyhow::Result<Pushed> {
    let s = ha_sync::sync_settings(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let hs = ha::settings(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let base = ha_sync::peer_base(&s, hs.peer.as_deref()).ok_or_else(|| {
        anyhow::anyhow!("Invalid: no peer address (set the peer URL or the HA peer)")
    })?;
    let pin = s
        .peer_pin
        .clone()
        .ok_or_else(|| anyhow::anyhow!("Invalid: no peer TLS pin"))?;
    if s.api_key.is_empty() {
        anyhow::bail!("Invalid: no API key for the peer");
    }
    // v2: the whole configuration with a generation; v1 (default): the switched-on sections
    let (doc, hash, generation) = if s.v2 {
        let doc = hasync_v2::export_whole(store)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let hash = hasync_v2::whole_hash(&doc);
        let generation = ha_sync::next_generation(store, &hash)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        (doc, hash, Some(generation))
    } else {
        let doc = hasync::export_sections(store, &s.sections)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let hash = hash_of(&doc);
        (doc, hash, None)
    };
    let paused = ha_sync::paused(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(p) = &paused {
        // paused: look again only now and then (the peer refused our schema); `force` always tries
        let last = ha_sync::state_get(store, "paused_probe")
            .await
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        let now = chrono::Utc::now().timestamp();
        if !force && now - last < PAUSE_PROBE_SECS {
            return Err(PausedPush(p.reason.clone()).into());
        }
        let _ = ha_sync::state_set(store, "paused_probe", &now.to_string()).await;
    }
    if !force
        && paused.is_none()
        && ha_sync::last_pushed_hash(store)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .as_deref()
            == Some(hash.as_str())
    {
        return Ok(Pushed {
            sections: s.sections,
            hash,
            unchanged: true,
            message: "the peer already has this configuration".into(),
        });
    }
    let body = match generation {
        Some(g) => json!({"source": host_name(), "hash": hash, "generation": g,
            "schema": hasync_v2::SCHEMA, "version": env!("CARGO_PKG_VERSION"), "config": doc}),
        None => json!({"source": host_name(), "hash": hash, "config": doc}),
    }
    .to_string();
    let cfg = format!(
        "url = {}\nrequest = \"POST\"\nsilent\nshow-error\ninsecure\npinnedpubkey = {}\nmax-time = {}\n\
         user-agent = \"Patronus-HA-Sync/1.0\"\nheader = \"Content-Type: application/json\"\n\
         header = {}\nwrite-out = \"\\n%{{http_code}}\"\ndata-binary = {}\n",
        quote(&format!("{base}/api/ha/sync/receive")),
        quote(&pin),
        s.timeout_secs,
        quote(&format!("Authorization: Bearer {}", s.api_key)),
        quote(&body),
    );
    let t0 = std::time::Instant::now();
    let r = curl(cfg).await;
    let ms = t0.elapsed().as_millis() as i64;
    let reply = match r {
        Err(e) => Reply::Failed(format!("cannot reach the peer: {e}")),
        Ok((code, text)) => interpret(code, &text),
    };
    if let Reply::Applied { selftest, .. } = &reply {
        if let Some(st) = selftest {
            let _ = ha_sync::state_set(store, "peer_selftest", &st.to_string()).await;
        }
        let _ = ha_sync::set_paused(store, None).await;
    }
    let result: anyhow::Result<String> = match reply {
        Reply::Applied { message, .. } => Ok(message),
        Reply::Failed(m) => Err(anyhow::anyhow!("{m}")),
        Reply::Pause { code, reason } => {
            let again = paused.as_ref().is_some_and(|p| p.code == code);
            let since = paused
                .as_ref()
                .map_or(chrono::Utc::now().timestamp(), |p| p.since);
            let _ = ha_sync::set_paused(
                store,
                Some(&ha_sync::Paused {
                    since,
                    code: code.clone(),
                    reason: reason.clone(),
                }),
            )
            .await;
            if !again {
                // one history row when the pause starts, not one per probe
                let _ = ha_sync::record(
                    store,
                    "push",
                    &base,
                    &s.sections,
                    false,
                    &format!("paused: {reason}"),
                    ms,
                    "",
                )
                .await;
            }
            return Err(PausedPush(reason).into());
        }
    };
    let (ok, msg) = match &result {
        Ok(m) => (true, m.clone()),
        Err(e) => (false, e.to_string()),
    };
    let _ = ha_sync::record(
        store,
        "push",
        &base,
        &s.sections,
        ok,
        &msg,
        ms,
        if ok { &hash } else { "" },
    )
    .await;
    let kind = if ok { "info" } else { "warning" };
    let e = crate::state::telemetry::Event {
        id: 0,
        ts: chrono::Utc::now().timestamp(),
        kind: "ha_sync".into(),
        subject: base.clone(),
        severity: kind.into(),
        detail: if ok {
            format!("configuration pushed ({}): {msg}", s.sections.join(", "))
        } else {
            format!("configuration push failed: {msg}")
        },
    };
    let _ = crate::state::telemetry::record(store, &e).await;
    result.map(|message| Pushed {
        sections: s.sections,
        hash,
        unchanged: false,
        message,
    })
}

/// The target side: merge, apply, keep a revision, undo on refusal. Returns the message for the
/// source. Errors are the reason the pushed configuration was NOT applied.
pub async fn receive(state: &AppState, body: &Value) -> anyhow::Result<String> {
    let store = &state.config_store;
    let s = ha_sync::sync_settings(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let source = body["source"].as_str().unwrap_or("peer").to_string();
    let t0 = std::time::Instant::now();
    let done = |ok: bool, msg: String, secs: Vec<String>, hash: String| {
        let store = store.clone();
        let source = source.clone();
        async move {
            let _ = ha_sync::record(
                &store,
                "receive",
                &source,
                &secs,
                ok,
                &msg,
                t0.elapsed().as_millis() as i64,
                &hash,
            )
            .await;
            let e = crate::state::telemetry::Event {
                id: 0,
                ts: chrono::Utc::now().timestamp(),
                kind: "ha_sync".into(),
                subject: source,
                severity: if ok { "info" } else { "warning" }.into(),
                detail: if ok {
                    format!("configuration received: {msg}")
                } else {
                    format!("configuration from the peer NOT applied: {msg}")
                },
            };
            let _ = crate::state::telemetry::record(&store, &e).await;
        }
    };
    if !s.accept {
        anyhow::bail!(
            "this node does not accept pushed configuration (HA configuration sync is off here)"
        );
    }
    if s.push {
        anyhow::bail!("this node is itself a sync source (it pushes its configuration)");
    }
    let cfg = body
        .get("config")
        .ok_or_else(|| anyhow::anyhow!("Invalid sync request: no 'config'"))?;
    if cfg.get("whole").is_some() || cfg.get("schema").is_some() {
        return receive_v2(state, &s, body, cfg).await;
    }
    let secs: Vec<String> = cfg["sections"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let hash = body["hash"].as_str().unwrap_or_default().to_string();
    let r: anyhow::Result<String> = async {
        let local = store
            .export_json()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let merged = hasync::merge(&local, cfg).map_err(|e| anyhow::anyhow!("{e}"))?;
        // nothing different: no revision, no re-apply
        let mine = hasync::export_sections(store, &secs)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if hasync::canonical(&mine) == hasync::canonical(cfg) {
            return Ok("already up to date".to_string());
        }
        let notes = state
            .system
            .restore(store, &merged, &format!("HA sync from {source}"))
            .await?;
        Ok(format!(
            "applied {} ({} step(s))",
            secs.join(", "),
            notes.len()
        ))
    }
    .await;
    match &r {
        Ok(m) => done(true, m.clone(), secs, hash).await,
        Err(e) => done(false, e.to_string(), secs, String::new()).await,
    }
    r
}

/// Run the standby self-test now and keep the report (what the HA page and the peer read).
pub async fn selftest_now(store: &ConfigStore, trigger: &str) -> anyhow::Result<ha_sync::SelfTest> {
    ha_sync::run_selftest(store, &ha_sync::SysEnv, trigger)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Target side of sync v2: the whole configuration of the owner. Every refusal happens BEFORE anything is
/// changed and says why (`SyncRefusal`); after an apply the node records what it holds (generation, hash)
/// and runs its self-test, so the answer already says whether it is in sync.
async fn receive_v2(
    state: &AppState,
    s: &ha_sync::SyncSettings,
    body: &Value,
    cfg: &Value,
) -> anyhow::Result<String> {
    let store = &state.config_store;
    let source = body["source"].as_str().unwrap_or("peer").to_string();
    let t0 = std::time::Instant::now();
    let generation = body["generation"].as_i64().unwrap_or(0);
    let claimed = body["hash"].as_str().unwrap_or_default().to_string();
    let log = |ok: bool, msg: String, hash: String| {
        let store = store.clone();
        let source = source.clone();
        let ms = t0.elapsed().as_millis() as i64;
        async move {
            let _ = ha_sync::record(
                &store,
                "receive",
                &source,
                &["whole configuration".to_string()],
                ok,
                &msg,
                ms,
                &hash,
            )
            .await;
            let e = crate::state::telemetry::Event {
                id: 0,
                ts: chrono::Utc::now().timestamp(),
                kind: "ha_sync".into(),
                subject: source,
                severity: if ok { "info" } else { "warning" }.into(),
                detail: if ok {
                    format!("configuration received: {msg}")
                } else {
                    format!("configuration from the peer NOT applied: {msg}")
                },
            };
            let _ = crate::state::telemetry::record(&store, &e).await;
        }
    };
    let refuse = |status: u16, code: &str, msg: String, extra: Value| {
        anyhow::Error::new(refusal(status, code, msg, extra))
    };
    if !s.v2 {
        let m =
            "this node has HA sync v2 switched off (it reads the section sync only)".to_string();
        log(false, m.clone(), String::new()).await;
        return Err(refuse(409, "v2_off", m, json!({})));
    }
    // 1. the schema window: nothing else is looked at before it
    if let Err(r) = hasync_v2::check_schema(cfg) {
        log(false, format!("refused: {}", r.message), String::new()).await;
        return Err(anyhow::Error::new(SyncRefusal {
            status: 409,
            code: r.code.into(),
            message: r.message.clone(),
            body: {
                let mut b = r.body();
                b["ok"] = json!(false);
                b
            },
        }));
    }
    // 2. never back to an older generation
    let held = ha_sync::applied(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Err(m) = ha_sync::generation_verdict(held.as_ref(), generation) {
        log(false, format!("refused: {m}"), String::new()).await;
        return Err(refuse(
            409,
            "generation_old",
            m,
            json!({"held_generation": held.map(|h| h.generation)}),
        ));
    }
    let local = store
        .export_json()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // 3. every role the document names exists here
    let miss = hasync_v2::missing_roles(&local, cfg);
    if !miss.is_empty() {
        let m = format!(
            "this node has no interface with the role {}: assign it here first (nothing was changed)",
            miss.join(", ")
        );
        log(false, format!("refused: {m}"), String::new()).await;
        return Err(refuse(
            422,
            "roles_missing",
            m,
            json!({"missing_roles": miss}),
        ));
    }
    let schema = hasync_v2::check_schema(cfg).unwrap_or(hasync_v2::SCHEMA);
    let r: anyhow::Result<String> = async {
        let merged = hasync_v2::merge_whole(&local, cfg).map_err(|e| anyhow::anyhow!("{e}"))?;
        let mine = hasync_v2::whole_hash(&hasync_v2::whole_from_export(&local));
        let want = if claimed.is_empty() {
            hasync_v2::whole_hash(cfg)
        } else {
            claimed.clone()
        };
        if mine == want {
            return Ok("already up to date".to_string());
        }
        let _ = ha_sync::begin_applying(store).await;
        let restored = state
            .system
            .restore(
                store,
                &merged,
                &format!("HA sync from {source} (generation {generation})"),
            )
            .await;
        let notes = restored?;
        Ok(format!(
            "applied generation {generation} ({} step(s))",
            notes.len()
        ))
    }
    .await;
    // the new generation is recorded below (or the apply failed): the marker goes in both cases, after `applied` is written
    match r {
        Ok(m) => {
            let hash = if claimed.is_empty() {
                hasync_v2::whole_hash(cfg)
            } else {
                claimed
            };
            let _ = ha_sync::record_applied(
                store,
                &ha_sync::Applied {
                    generation,
                    hash: hash.clone(),
                    schema,
                    at: chrono::Utc::now().timestamp(),
                    tables: hasync_v2::table_hashes(cfg),
                },
            )
            .await;
            let _ = ha_sync::end_applying(store).await;
            log(true, m.clone(), hash).await;
            if let Ok(t) = selftest_now(store, "apply").await {
                if !t.ok {
                    tracing::warn!(
                        "HA sync: self-test after applying generation {generation} is red"
                    );
                }
            }
            Ok(m)
        }
        Err(e) => {
            let _ = ha_sync::end_applying(store).await;
            log(false, e.to_string(), String::new()).await;
            Err(e)
        }
    }
}

/// Read the peer's self-test report (the source side): HTTPS, pinned key, API key on stdin.
pub async fn read_peer_selftest(store: &ConfigStore) -> anyhow::Result<Value> {
    let s = ha_sync::sync_settings(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let hs = ha::settings(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let base = ha_sync::peer_base(&s, hs.peer.as_deref())
        .ok_or_else(|| anyhow::anyhow!("Invalid: no peer address"))?;
    let pin = s
        .peer_pin
        .clone()
        .ok_or_else(|| anyhow::anyhow!("Invalid: no peer TLS pin"))?;
    if s.api_key.is_empty() {
        anyhow::bail!("Invalid: no API key for the peer");
    }
    let cfg = format!(
        "url = {}\nsilent\nshow-error\ninsecure\npinnedpubkey = {}\nmax-time = {}\n\
         user-agent = \"Patronus-HA-Sync/1.0\"\nheader = {}\nwrite-out = \"\\n%{{http_code}}\"\n",
        quote(&format!("{base}/api/ha/sync/selftest")),
        quote(&pin),
        s.timeout_secs,
        quote(&format!("Authorization: Bearer {}", s.api_key)),
    );
    let (code, text) = curl(cfg).await?;
    let j: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if !(200..300).contains(&code) {
        anyhow::bail!(
            "the peer answered HTTP {code}: {}",
            j["error"].as_str().unwrap_or(text.trim())
        );
    }
    if let Some(st) = j.get("selftest").filter(|v| !v.is_null()) {
        let _ = ha_sync::state_set(store, "peer_selftest", &st.to_string()).await;
    }
    Ok(j)
}

/// Every 60 s (sync v2 only): a target runs its own self-test; a source reads its peer's.
pub fn spawn_selftest(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(selftest_secs())).await;
            let Ok(s) = ha_sync::sync_settings(&state.config_store).await else {
                continue;
            };
            if !s.v2 {
                continue;
            }
            if s.accept {
                // a configuration is being restored: the store is half old, half new; the apply runs its own self-test when it is done
                if ha_sync::applying(&state.config_store)
                    .await
                    .unwrap_or(false)
                {
                    continue;
                }
                if let Err(e) = selftest_now(&state.config_store, "timer").await {
                    tracing::warn!("HA self-test: {e}");
                }
            } else if s.push && !s.api_key.is_empty() {
                if let Err(e) = read_peer_selftest(&state.config_store).await {
                    tracing::debug!("HA self-test of the peer: {e}");
                }
            }
        }
    });
}

/// The self-test period; `PATRONUS_SELFTEST_SECS` shortens it for tests only.
pub fn selftest_secs() -> u64 {
    std::env::var("PATRONUS_SELFTEST_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v >= 1)
        .unwrap_or(60)
}

static LAST_ATTEMPT: AtomicI64 = AtomicI64::new(0);

/// The source node's background task: push when the switched-on sections changed.
pub fn spawn_pusher(state: AppState) {
    tokio::spawn(async move {
        loop {
            let s = match ha_sync::sync_settings(&state.config_store).await {
                Ok(s) => s,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                    continue;
                }
            };
            let wait = u64::from(s.check_secs);
            if s.push && !s.api_key.is_empty() {
                let now = chrono::Utc::now().timestamp();
                let last = LAST_ATTEMPT.load(Ordering::Relaxed);
                let failed_recently = last != 0
                    && now - last < i64::from(s.retry_secs)
                    && ha_sync::status(&state.config_store)
                        .await
                        .map(|v| v["last_push"]["ok"] == false)
                        .unwrap_or(false);
                if !failed_recently {
                    match push(&state, false).await {
                        Ok(p) if p.unchanged => {}
                        Ok(_) => LAST_ATTEMPT.store(now, Ordering::Relaxed),
                        Err(e) if e.downcast_ref::<PausedPush>().is_some() => {
                            tracing::debug!("HA sync: {e}");
                        }
                        Err(e) => {
                            LAST_ATTEMPT.store(now, Ordering::Relaxed);
                            tracing::warn!("HA sync: {e}");
                        }
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        }
    });
}

/// What `GET /api/ha/sync/selftest` answers and `patronus ha selftest show` prints: this node's last self-test
/// report, what it holds (generation, hash), the schema window it reads and its version.
pub async fn selftest_report(store: &ConfigStore) -> anyhow::Result<serde_json::Value> {
    use patronus_config::hasync_v2;
    let mut v = ha_sync::v2_status(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    v["schema"] =
        serde_json::json!({"oldest": hasync_v2::SCHEMA_OLDEST, "newest": hasync_v2::SCHEMA});
    v["version"] = serde_json::json!(env!("CARGO_PKG_VERSION"));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for d in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            &[0xff, 0xfe, 0x00, 0x10],
        ] {
            assert_eq!(unb64(&b64(d)).unwrap(), d);
        }
        assert_eq!(b64(b"Man"), "TWFu");
        assert_eq!(b64(b"Ma"), "TWE=");
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn pin_matches_the_public_key_of_a_generated_certificate() {
        let c = rcgen::generate_simple_self_signed(vec!["fw.lan".to_string()]).unwrap();
        let pem = c.serialize_pem().unwrap();
        let spki = c.get_key_pair().public_key_der();
        let pin = spki_pin(&pem).unwrap();
        assert!(pin.starts_with("sha256//") && pin.len() == 8 + 44, "{pin}");
        // the SPKI of the cert is the key pair's public key DER (rcgen: SubjectPublicKeyInfo)
        let want = format!("sha256//{}", b64(&Sha256::digest(&spki)));
        assert_eq!(pin, want);
        assert!(spki_pin("not a cert").is_none());
    }

    #[test]
    fn hash_ignores_key_order() {
        assert_eq!(
            hash_of(&json!({"a":1,"b":[1,2]})),
            hash_of(&serde_json::from_str::<Value>(r#"{"b":[1,2],"a":1}"#).unwrap())
        );
    }
    #[test]
    fn the_peers_answer_is_read_as_applied_paused_or_failed() {
        let ok = interpret(
            200,
            r#"{"ok":true,"message":"applied generation 3","selftest":{"ok":true}}"#,
        );
        assert_eq!(
            ok,
            Reply::Applied {
                message: "applied generation 3".into(),
                selftest: Some(json!({"ok":true}))
            }
        );
        // a v1 peer answers without a self-test
        assert!(matches!(
            interpret(200, r#"{"ok":true,"message":"applied nat"}"#),
            Reply::Applied { selftest: None, .. }
        ));
        let p = interpret(
            409,
            r#"{"ok":false,"code":"schema_too_new","error":"update this node first"}"#,
        );
        assert_eq!(
            p,
            Reply::Pause {
                code: "schema_too_new".into(),
                reason: "update this node first".into()
            }
        );
        // other 409s (an older generation, sync v2 off) are real refusals, not a pause
        assert!(
            matches!(interpret(409, r#"{"code":"generation_old","error":"older"}"#), Reply::Failed(m) if m.contains("older"))
        );
        assert!(matches!(interpret(422, "not json"), Reply::Failed(m) if m.contains("422")));
    }
}
