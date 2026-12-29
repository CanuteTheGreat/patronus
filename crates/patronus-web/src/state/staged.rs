//! Staged apply: changes collected on the server, reviewed as a readable
//! difference, applied as ONE configuration generation, checked, and rolled back by
//! themselves unless confirmed.
//!
//! The pieces here are the store of the collected requests (table `staged_changes`,
//! migration 0125), the shadow run (replay against a scratch copy of the
//! configuration with every applier switched off), the conflict and risk analysis
//! and the post-apply checks. The routes are in `routes/api/staged.rs`.

use patronus_config::gendiff;
use patronus_config::ConfigStore;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Largest request body that can be staged.
pub const MAX_BODY: usize = 1 << 20;
/// Most items one person can have waiting.
pub const MAX_ITEMS: i64 = 200;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Item {
    pub id: i64,
    pub username: String,
    pub seq: i64,
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: String,
    pub content_type: String,
    pub label: String,
    pub base_generation: Option<i64>,
    pub created_at: i64,
}

/// Which calls may be staged. The firewall first: everything under it renders
/// into one nft ruleset that the shadow run can replay without a side effect.
/// Fetches, probes and logs are not changes.
pub fn is_stageable(method: &str, path: &str) -> bool {
    if !matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
        return false;
    }
    let Some(rest) = path.strip_prefix("/api/firewall/") else {
        return false;
    };
    let never = [
        "aliases/refresh",
        "geoip/refresh",
        "geoip/lookup",
        "trace",
        "rules/hits/reset",
        "rules/apply",
    ];
    !(never.contains(&rest) || rest.starts_with("logs"))
}

/// A plain sentence for the list ("Add rule 'Allow SSH'").
pub fn label(method: &str, path: &str, body: &str) -> String {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let name = v
        .get("name")
        .or_else(|| v.get("description"))
        .and_then(Value::as_str)
        .map(|s| format!(" '{s}'"))
        .unwrap_or_default();
    let rest = path.strip_prefix("/api/firewall/").unwrap_or(path);
    let parts: Vec<&str> = rest.split('/').collect();
    let (area, id) = (parts.first().copied().unwrap_or(""), parts.get(1).copied());
    let noun = match area {
        "rules" => "firewall rule",
        "nat" => "port forward / NAT rule",
        "aliases" => "alias",
        "schedules" => "schedule",
        "mgmt-only" => "management-network-only setting",
        "ipv6" => "IPv6 allow setting",
        "wan-guard" => "WAN guard setting",
        "hardening" => "hardening setting",
        "geoip" => "country blocking",
        "threatintel" | "threatintel-budget" => "threat feed",
        other => other,
    };
    match (method, area, id) {
        ("POST", "rules", Some(i)) if parts.get(2) == Some(&"move") => {
            format!("Move firewall rule {i}")
        }
        ("PUT", "rules", Some("order")) => "Reorder the firewall rules".to_string(),
        ("POST", "rules", Some("allow-above")) => format!(
            "Allow traffic just above rule {}",
            v.get("above").and_then(Value::as_u64).unwrap_or(0)
        ),
        ("PUT", "rules", Some(i)) if parts.get(2) == Some(&"expiry") => {
            format!("Set when firewall rule {i} removes itself")
        }
        ("POST", _, None) => format!("Add {noun}{name}"),
        ("PUT", _, Some(i)) | ("PATCH", _, Some(i)) => format!("Change {noun} {i}{name}"),
        ("DELETE", _, Some(i)) => format!("Delete {noun} {i}"),
        ("PUT", _, None) => format!("Change the {noun}"),
        _ => format!("{method} {path}"),
    }
}

async fn pool(store: &ConfigStore) -> Result<&sqlx::SqlitePool, String> {
    store.pool().map_err(|e| e.to_string())
}

fn row_item(r: &sqlx::sqlite::SqliteRow) -> Item {
    Item {
        id: r.get("id"),
        username: r.get("username"),
        seq: r.get("seq"),
        method: r.get("method"),
        path: r.get("path"),
        query: r.get("query"),
        body: r.get("body"),
        content_type: r.get("content_type"),
        label: r.get("label"),
        base_generation: r.get("base_generation"),
        created_at: r.get("created_at"),
    }
}

pub async fn list(store: &ConfigStore, user: &str) -> Result<Vec<Item>, String> {
    let p = pool(store).await?;
    let rows = sqlx::query("SELECT * FROM staged_changes WHERE username = ? ORDER BY seq, id")
        .bind(user)
        .fetch_all(p)
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows.iter().map(row_item).collect())
}

pub async fn count(store: &ConfigStore, user: &str) -> Result<i64, String> {
    let p = pool(store).await?;
    let r = sqlx::query("SELECT COUNT(*) AS n FROM staged_changes WHERE username = ?")
        .bind(user)
        .fetch_one(p)
        .await
        .map_err(|e| e.to_string())?;
    Ok(r.get("n"))
}

#[allow(clippy::too_many_arguments)]
pub async fn add(
    store: &ConfigStore,
    user: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    content_type: &str,
) -> Result<Item, String> {
    if count(store, user).await? >= MAX_ITEMS {
        return Err(format!(
            "{MAX_ITEMS} changes are already waiting: apply or discard some first."
        ));
    }
    let p = pool(store).await?;
    let seq: i64 =
        sqlx::query("SELECT COALESCE(MAX(seq), 0) + 1 AS n FROM staged_changes WHERE username = ?")
            .bind(user)
            .fetch_one(p)
            .await
            .map_err(|e| e.to_string())?
            .get("n");
    let base = store.live_generation().await.ok().flatten().map(|g| g.id);
    let r = sqlx::query(
        "INSERT INTO staged_changes (username, seq, method, path, query, body, content_type, label, base_generation, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user)
    .bind(seq)
    .bind(method)
    .bind(path)
    .bind(query)
    .bind(body)
    .bind(content_type)
    .bind(label(method, path, body))
    .bind(base)
    .bind(chrono::Utc::now().timestamp())
    .execute(p)
    .await
    .map_err(|e| e.to_string())?;
    let id = r.last_insert_rowid();
    list(store, user)
        .await?
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| "staged item vanished".to_string())
}

pub async fn delete(store: &ConfigStore, user: &str, id: i64) -> Result<bool, String> {
    let p = pool(store).await?;
    let r = sqlx::query("DELETE FROM staged_changes WHERE username = ? AND id = ?")
        .bind(user)
        .bind(id)
        .execute(p)
        .await
        .map_err(|e| e.to_string())?;
    Ok(r.rows_affected() > 0)
}

pub async fn clear(store: &ConfigStore, user: &str) -> Result<u64, String> {
    let p = pool(store).await?;
    let r = sqlx::query("DELETE FROM staged_changes WHERE username = ?")
        .bind(user)
        .execute(p)
        .await
        .map_err(|e| e.to_string())?;
    Ok(r.rows_affected())
}

/// Put the user's items in the given order (ids not named keep their place after).
pub async fn reorder(store: &ConfigStore, user: &str, ids: &[i64]) -> Result<(), String> {
    let p = pool(store).await?;
    let have: BTreeSet<i64> = list(store, user).await?.iter().map(|i| i.id).collect();
    if ids.iter().any(|i| !have.contains(i)) {
        return Err("Unknown staged change in the order.".into());
    }
    for (n, id) in ids.iter().enumerate() {
        sqlx::query("UPDATE staged_changes SET seq = ? WHERE username = ? AND id = ?")
            .bind(n as i64 + 1)
            .bind(user)
            .bind(id)
            .execute(p)
            .await
            .map_err(|e| e.to_string())?;
    }
    let rest: Vec<i64> = list(store, user)
        .await?
        .iter()
        .filter(|i| !ids.contains(&i.id))
        .map(|i| i.id)
        .collect();
    for (n, id) in rest.iter().enumerate() {
        sqlx::query("UPDATE staged_changes SET seq = ? WHERE username = ? AND id = ?")
            .bind((ids.len() + n) as i64 + 1)
            .bind(user)
            .bind(id)
            .execute(p)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ------------------------------------------------------------------ shadow run

/// What one item did to the scratch copy.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub id: i64,
    pub label: String,
    pub status: u16,
    pub ok: bool,
    pub error: Option<String>,
    /// `[{table, key}]` rows this item added, changed or removed.
    pub touches: Vec<Value>,
}

pub struct Shadow {
    pub before: Value,
    pub after: Value,
    pub steps: Vec<Step>,
    pub keys: gendiff::KeyMap,
}

/// The `(table, key)` pairs a structured diff names.
pub fn touched(diff: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for t in diff
        .get("tables")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let table = t
            .get("table")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        for k in ["added", "removed", "changed"] {
            for r in t
                .get(k)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                if let Some(key) = r.get("key").and_then(Value::as_str) {
                    out.push((table.clone(), key.to_string()));
                }
            }
        }
    }
    out
}

/// Replay `items` against a scratch copy of the live configuration. Nothing that
/// reaches the kernel or a daemon runs (dry-run scope, no-op firewall applier).
pub async fn shadow_run(live: &ConfigStore, items: &[Item], actor: &str) -> Result<Shadow, String> {
    let keys = live.table_keys().await.map_err(|e| e.to_string())?;
    let before = live.export_json().await.map_err(|e| e.to_string())?;
    let scratch = std::sync::Arc::new(
        ConfigStore::open_in_memory()
            .await
            .map_err(|e| e.to_string())?,
    );
    scratch
        .import_checked(&before)
        .await
        .map_err(|e| e.to_string())?;
    let state = crate::AppState::new(
        scratch.clone(),
        std::sync::Arc::new(crate::state::firewall::DryApplier),
    )
    .await
    .map_err(|e| e.to_string())?;
    state.auth.syslogin.set_first_run_pending(false);
    let cookie = state
        .auth
        .session_store
        .create_session(1, actor.to_string(), crate::auth::UserRole::Admin)
        .await;
    let app = crate::routes::build_router(
        state.clone(),
        std::sync::Arc::new(crate::websocket::WsBroadcaster::new()),
    );
    let mut steps = Vec::new();
    let mut prev = scratch.export_json().await.map_err(|e| e.to_string())?;
    for it in items {
        let (status, text) = replay_on(
            &app,
            it,
            &format!("{}={cookie}", crate::auth::SESSION_COOKIE),
            None,
        )
        .await;
        let ok = (200..300).contains(&status);
        let now = scratch.export_json().await.map_err(|e| e.to_string())?;
        let d = gendiff::diff_docs(&prev, &now, &keys);
        prev = now;
        steps.push(Step {
            id: it.id,
            label: it.label.clone(),
            status,
            ok,
            error: (!ok).then(|| error_text(&text)),
            touches: touched(&d)
                .into_iter()
                .map(|(t, k)| json!({"table": t, "key": k}))
                .collect(),
        });
    }
    Ok(Shadow {
        before,
        after: prev,
        steps,
        keys,
    })
}

/// The `error` / `message` of a JSON answer, or the text.
pub fn error_text(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .or_else(|| v.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.chars().take(300).collect())
}

/// Send one staged call through a router; (status, body text). `peer` stands in
/// for the connection's address.
pub async fn replay_on(
    app: &axum::Router,
    it: &Item,
    cookie: &str,
    peer: Option<std::net::SocketAddr>,
) -> (u16, String) {
    use tower::ServiceExt;
    let uri = if it.query.is_empty() {
        it.path.clone()
    } else {
        format!("{}?{}", it.path, it.query)
    };
    let mut req = axum::http::Request::builder()
        .method(it.method.as_str())
        .uri(uri)
        .header("cookie", cookie)
        .header("content-type", it.content_type.as_str())
        .header(REPLAY_HEADER, "1")
        .body(axum::body::Body::from(it.body.clone()))
        .unwrap_or_default();
    if let Some(p) = peer {
        req.extensions_mut().insert(axum::extract::ConnectInfo(p));
    }
    // the router's error type is Infallible: an answer always comes back
    let Ok(res) = app.clone().oneshot(req).await;
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap_or_default();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Marks a call as a replay: the stage layer lets it through whatever it carries.
pub const REPLAY_HEADER: &str = "x-staged-replay";

// ------------------------------------------------------------------ review text

/// One line a person can read for every row the staged set changes.
pub fn sentences(diff: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for t in diff
        .get("tables")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let table = t.get("table").and_then(Value::as_str).unwrap_or("");
        let nice = nice_table(table);
        for r in t
            .get("added")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            if row_label(&r).contains("setup.completed") {
                continue; // a housekeeping flag, not something the person changed
            }
            out.push(format!("Adds {nice} {}", row_label(&r)));
        }
        for r in t
            .get("removed")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            out.push(format!("Removes {nice} {}", row_label(&r)));
        }
        for r in t
            .get("changed")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let fields: Vec<String> = r
                .get("fields")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter(|f| f.get("field").and_then(Value::as_str) != Some("updated_at"))
                .map(|f| {
                    let name = f.get("field").and_then(Value::as_str).unwrap_or("?");
                    if f.get("secret").is_some() {
                        format!("{name} (secret changed)")
                    } else {
                        format!("{name}: {} to {}", short(f.get("from")), short(f.get("to")))
                    }
                })
                .collect();
            out.push(format!(
                "Changes {nice} {}: {}",
                row_label(&r),
                fields.join(", ")
            ));
        }
    }
    out
}

fn short(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "nothing".into(),
        Some(Value::String(s)) if s.is_empty() => "empty".into(),
        Some(Value::String(s)) => format!("\"{}\"", s.chars().take(60).collect::<String>()),
        Some(o) => o.to_string().chars().take(60).collect(),
    }
}

fn row_label(r: &Value) -> String {
    r.get("label")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| r.get("key").and_then(Value::as_str))
        .map(|s| format!("'{s}'"))
        .unwrap_or_default()
}

fn nice_table(t: &str) -> &str {
    match t {
        "firewall_rules" => "firewall rule",
        "nat_rules" => "port forward / NAT rule",
        "firewall_aliases" | "fw_aliases" => "alias",
        "system_config" => "setting",
        other => other,
    }
}

// ------------------------------------------------------------------ conflicts

/// Items whose rows were changed by somebody else since they were staged.
/// `live` is the configuration now, `base` the one when the item was staged.
pub fn conflicts(
    items: &[Item],
    steps: &[Step],
    base_docs: &std::collections::BTreeMap<i64, Value>,
    live: &Value,
    keys: &gendiff::KeyMap,
    who: &dyn Fn(i64) -> String,
) -> Vec<Value> {
    let mut out = Vec::new();
    for (it, st) in items.iter().zip(steps) {
        let Some(bg) = it.base_generation else {
            continue;
        };
        let Some(base) = base_docs.get(&bg) else {
            continue;
        };
        let mine: BTreeSet<(String, String)> = st
            .touches
            .iter()
            .filter_map(|t| {
                Some((
                    t.get("table")?.as_str()?.to_string(),
                    t.get("key")?.as_str()?.to_string(),
                ))
            })
            .collect();
        let theirs = touched(&gendiff::diff_docs(base, live, keys));
        let hit: Vec<&(String, String)> = theirs.iter().filter(|t| mine.contains(*t)).collect();
        if !hit.is_empty() {
            out.push(json!({
                "item": it.id,
                "label": it.label,
                "rows": hit.iter().map(|(t, k)| json!({"table": t, "key": k})).collect::<Vec<_>>(),
                "changed_by": who(bg),
                "message": format!("{} changed the same thing after you staged this", who(bg)),
            }));
        }
    }
    out
}

// ------------------------------------------------------------------ risk

#[derive(Debug, Clone, Serialize)]
pub struct Risk {
    /// `yes`, `maybe` or `no`: could this cut the admin's own connection?
    pub level: &'static str,
    pub reasons: Vec<String>,
}

/// Facts about how the admin reaches the router.
#[derive(Debug, Clone, Serialize)]
pub struct PathFacts {
    pub peer: Option<IpAddr>,
    pub local: Option<IpAddr>,
    pub port: Option<u16>,
    pub iface: Option<String>,
    pub via: &'static str, // lan | vpn | wan | local | unknown
    /// What the running firewall does with the admin's connection now.
    pub trace: Option<Value>,
}

/// Decide from the real path of the session and what the set touches.
pub fn risk(path: &PathFacts, items: &[Item], steps: &[Step]) -> Risk {
    let mut reasons = Vec::new();
    let mut level = "no";
    let mut bump = |l: &'static str, why: String, level: &mut &'static str| {
        let rank = |x: &str| match x {
            "yes" => 2,
            "maybe" => 1,
            _ => 0,
        };
        if rank(l) > rank(level) {
            *level = l;
        }
        reasons.push(why);
    };
    let decider = path
        .trace
        .as_ref()
        .and_then(|t| t.get("decided_by"))
        .cloned()
        .unwrap_or(Value::Null);
    let decider_id = decider.get("id").and_then(Value::as_u64);
    let decider_kind = decider.get("kind").and_then(Value::as_str).unwrap_or("");
    for (it, st) in items.iter().zip(steps) {
        let rest = it.path.strip_prefix("/api/firewall/").unwrap_or("");
        let p: Vec<&str> = rest.split('/').collect();
        match (it.method.as_str(), p.first().copied(), p.get(1).copied()) {
            (_, Some("mgmt-only"), _) => bump(
                "yes",
                format!("{}: limits who may open the web page and SSH", it.label),
                &mut level,
            ),
            ("DELETE" | "PUT" | "PATCH", Some("rules"), Some(id)) if id != "order" => {
                if decider_id.is_some_and(|d| d.to_string() == id) {
                    bump(
                        "yes",
                        format!(
                            "{}: this is the rule that lets your own connection in ({} {})",
                            it.label,
                            describe(path),
                            via_text(path)
                        ),
                        &mut level,
                    );
                } else {
                    bump(
                        "maybe",
                        format!("{}: changes an existing rule", it.label),
                        &mut level,
                    );
                }
            }
            (_, Some("rules"), Some("order")) | (_, Some("rules"), Some(_))
                if it.path.ends_with("/move") || it.path.ends_with("/order") =>
            {
                bump(
                    "maybe",
                    format!(
                        "{}: a rule above the one that lets you in could now win",
                        it.label
                    ),
                    &mut level,
                )
            }
            ("POST", Some("rules"), None) => {
                let v: Value = serde_json::from_str(&it.body).unwrap_or(Value::Null);
                let act = v.get("action").and_then(Value::as_str).unwrap_or("accept");
                if act != "accept" {
                    bump(
                        "maybe",
                        format!("{}: a {act} rule could match your connection", it.label),
                        &mut level,
                    );
                }
            }
            (_, Some("hardening") | Some("wan-guard") | Some("geoip") | Some("threatintel"), _) => {
                bump(
                    "maybe",
                    format!("{}: filters traffic before the rules", it.label),
                    &mut level,
                )
            }
            (_, Some("nat"), _) => bump(
                "maybe",
                format!("{}: changes addresses on the way", it.label),
                &mut level,
            ),
            _ => {}
        }
        if !st.ok {
            bump(
                "maybe",
                format!(
                    "{}: does not apply cleanly ({})",
                    it.label,
                    st.error.clone().unwrap_or_default()
                ),
                &mut level,
            );
        }
    }
    if decider_kind == "default" && level != "no" {
        reasons.push("Your connection is allowed by the default policy, not by a rule.".into());
    }
    if path.via == "unknown" && level != "no" {
        reasons.push("The path of your session could not be worked out; treated with care.".into());
    }
    Risk { level, reasons }
}

fn describe(p: &PathFacts) -> String {
    match (p.peer, p.local, p.port) {
        (Some(a), Some(b), Some(c)) => format!("{a} to {b}:{c}"),
        _ => "your session".into(),
    }
}

fn via_text(p: &PathFacts) -> String {
    match (p.via, p.iface.as_deref()) {
        ("vpn", Some(i)) => format!("through the VPN {i}"),
        ("lan", Some(i)) => format!("from the LAN {i}"),
        ("wan", Some(i)) => format!("from the internet via {i}"),
        _ => String::new(),
    }
}

// ------------------------------------------------------------------ checks

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// The three questions after an apply: does the router answer, is the
/// internet reachable from it, does DNS work. Targets can be named with
/// `PATRONUS_CHECK_INTERNET` (host:port) and `PATRONUS_CHECK_DNS` (name) and
/// switched off with `off`.
pub async fn run_checks(web_port: u16) -> Vec<Check> {
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio::time::timeout;
    let mut out = Vec::new();
    let t = Duration::from_secs(4);
    let router = match timeout(t, TcpStream::connect(("127.0.0.1", web_port))).await {
        Ok(Ok(_)) => Check {
            name: "router",
            ok: true,
            detail: format!("the web service answers on port {web_port}"),
        },
        Ok(Err(e)) => Check {
            name: "router",
            ok: false,
            detail: format!("the web service does not answer: {e}"),
        },
        Err(_) => Check {
            name: "router",
            ok: false,
            detail: "the web service did not answer in time".into(),
        },
    };
    out.push(router);
    let net = std::env::var("PATRONUS_CHECK_INTERNET").unwrap_or_else(|_| "1.1.1.1:443".into());
    if net != "off" {
        let r = timeout(t, TcpStream::connect(net.clone())).await;
        out.push(match r {
            Ok(Ok(_)) => Check {
                name: "internet",
                ok: true,
                detail: format!("reached {net}"),
            },
            Ok(Err(e)) => Check {
                name: "internet",
                ok: false,
                detail: format!("could not reach {net}: {e}"),
            },
            Err(_) => Check {
                name: "internet",
                ok: false,
                detail: format!("{net} did not answer in time"),
            },
        });
    }
    let dns = std::env::var("PATRONUS_CHECK_DNS").unwrap_or_else(|_| "example.com".into());
    if dns != "off" {
        let r = timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((dns.as_str(), 443)),
        )
        .await;
        out.push(match r {
            Ok(Ok(a)) => {
                let n = a.count();
                Check {
                    name: "dns",
                    ok: n > 0,
                    detail: if n > 0 {
                        format!("{dns} resolves")
                    } else {
                        format!("{dns} has no address")
                    },
                }
            }
            Ok(Err(e)) => Check {
                name: "dns",
                ok: false,
                detail: format!("{dns} does not resolve: {e}"),
            },
            Err(_) => Check {
                name: "dns",
                ok: false,
                detail: format!("resolving {dns} timed out"),
            },
        });
    }
    out
}

/// Checks that passed before but fail now.
pub fn regressions(before: &[Check], after: &[Check]) -> Vec<Check> {
    after
        .iter()
        .filter(|a| !a.ok && before.iter().any(|b| b.name == a.name && b.ok))
        .cloned()
        .collect()
}

/// A debug-build failpoint: `PATRONUS_STAGED_FAILPOINT=<name>` kills the process
/// the way a crash would, to prove the timer brings the old configuration back.
pub fn failpoint(name: &str) {
    if cfg!(debug_assertions) && std::env::var("PATRONUS_STAGED_FAILPOINT").as_deref() == Ok(name) {
        tracing::error!("failpoint {name}: aborting");
        std::process::abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_firewall_changes_can_be_staged() {
        assert!(is_stageable("POST", "/api/firewall/rules"));
        assert!(is_stageable("DELETE", "/api/firewall/rules/7"));
        assert!(is_stageable("PUT", "/api/firewall/mgmt-only"));
        assert!(!is_stageable("GET", "/api/firewall/rules"));
        assert!(!is_stageable("POST", "/api/firewall/trace"));
        assert!(!is_stageable("DELETE", "/api/firewall/logs"));
        assert!(!is_stageable("POST", "/api/firewall/aliases/refresh"));
        assert!(!is_stageable("POST", "/api/interfaces/eth0/down"));
    }

    #[test]
    fn labels_read_like_sentences() {
        assert_eq!(
            label("POST", "/api/firewall/rules", r#"{"name":"Allow SSH"}"#),
            "Add firewall rule 'Allow SSH'"
        );
        assert_eq!(
            label("DELETE", "/api/firewall/rules/7", ""),
            "Delete firewall rule 7"
        );
        assert_eq!(
            label("PUT", "/api/firewall/mgmt-only", "{}"),
            "Change the management-network-only setting"
        );
    }

    #[test]
    fn a_check_that_passed_before_and_fails_now_is_a_regression() {
        let c = |n, ok| Check {
            name: n,
            ok,
            detail: String::new(),
        };
        let r = regressions(
            &[c("router", true), c("internet", false), c("dns", true)],
            &[c("router", true), c("internet", false), c("dns", false)],
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, "dns");
    }

    #[test]
    fn deleting_the_rule_that_lets_you_in_is_a_yes() {
        let facts = PathFacts {
            peer: Some("192.168.1.50".parse().unwrap()),
            local: Some("192.168.1.1".parse().unwrap()),
            port: Some(443),
            iface: Some("br-lan".into()),
            via: "lan",
            trace: Some(json!({"decided_by": {"kind": "rule", "id": 7}})),
        };
        let it = |m: &str, p: &str| Item {
            id: 1,
            username: "a".into(),
            seq: 1,
            method: m.into(),
            path: p.into(),
            query: String::new(),
            body: String::new(),
            content_type: String::new(),
            label: label(m, p, ""),
            base_generation: None,
            created_at: 0,
        };
        let st = Step {
            id: 1,
            label: String::new(),
            status: 200,
            ok: true,
            error: None,
            touches: vec![],
        };
        let r = risk(
            &facts,
            &[it("DELETE", "/api/firewall/rules/7")],
            std::slice::from_ref(&st),
        );
        assert_eq!(r.level, "yes");
        let r = risk(
            &facts,
            &[it("DELETE", "/api/firewall/rules/8")],
            std::slice::from_ref(&st),
        );
        assert_eq!(r.level, "maybe");
        let r = risk(&facts, &[it("POST", "/api/firewall/aliases")], &[st]);
        assert_eq!(r.level, "no");
    }
}
