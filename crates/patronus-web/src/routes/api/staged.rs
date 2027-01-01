//! Staged apply API. Contract: `agent-runs/patronus-staged-apply-20261222/api-staged.md`.
//!
//! `X-Stage: 1` on a firewall change stores it for the signed-in person (202);
//! `POST /api/staged/review` shows the difference without touching anything;
//! `POST /api/staged/apply` applies the whole set as one generation, armed with an
//! automatic rollback BEFORE the first change goes in, checks the result and puts the
//! old configuration back when a check that passed before now fails.

#![allow(clippy::result_large_err)]

use crate::auth::AuthUser;
use crate::state::staged::{self as st, Item, PathFacts};
use crate::state::AppState;
use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json,
};
use patronus_config::{gendiff, genfile};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

/// The finished router, so an apply can send the staged calls through the very same
/// layers (session, rights, handlers) a browser call goes through.
#[derive(Clone, Default)]
pub struct ReplayCell(pub Arc<OnceLock<axum::Router>>);

fn error(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

fn item_json(i: &Item) -> Value {
    json!({
        "id": i.id, "seq": i.seq, "method": i.method, "path": i.path, "query": i.query,
        "body": serde_json::from_str::<Value>(&i.body).unwrap_or(Value::String(i.body.clone())),
        "label": i.label, "base_generation": i.base_generation, "created_at": i.created_at,
    })
}

// ------------------------------------------------------------- the stage layer

/// `X-Stage: 1` on an allowed changing call: keep it, answer 202, change nothing.
pub async fn stage_layer(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let wants = req
        .headers()
        .get("x-stage")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !wants || req.headers().contains_key(st::REPLAY_HEADER) {
        return next.run(req).await;
    }
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    if !st::is_stageable(method.as_str(), &path) {
        return error(
            StatusCode::BAD_REQUEST,
            "This change cannot be collected for later yet; it applies at once. Send it without X-Stage.",
        );
    }
    let query = req.uri().query().unwrap_or("").to_string();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let (mut parts, body) = req.into_parts();
    let user = match <AuthUser as axum::extract::FromRequestParts<()>>::from_request_parts(
        &mut parts,
        &(),
    )
    .await
    {
        Ok(u) if u.session_id.is_empty() => {
            return error(
                StatusCode::BAD_REQUEST,
                "Collecting changes is for signed-in people. An API key applies changes at once.",
            )
        }
        Ok(u) => u.session.username,
        Err(_) => return error(StatusCode::UNAUTHORIZED, "authentication required"),
    };
    let bytes = match axum::body::to_bytes(body, st::MAX_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "The change is too large to collect.",
            )
        }
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match st::add(
        &state.config_store,
        &user,
        method.as_str(),
        &path,
        &query,
        &text,
        &content_type,
    )
    .await
    {
        Ok(item) => {
            let n = st::count(&state.config_store, &user).await.unwrap_or(0);
            (
                StatusCode::ACCEPTED,
                Json(json!({"staged": true, "item": item_json(&item), "count": n,
                    "message": "Collected. Nothing has changed yet: review and apply when ready."})),
            )
                .into_response()
        }
        Err(e) => error(StatusCode::CONFLICT, e),
    }
}

// ------------------------------------------------------------- helpers

async fn me(headers: &HeaderMap, state: &AppState) -> Result<(String, bool), Response> {
    let mut req = Request::new(Body::empty());
    *req.headers_mut() = headers.clone();
    req.extensions_mut()
        .insert(state.auth.session_store.clone());
    req.extensions_mut().insert(state.auth.api_keys.clone());
    let (mut parts, _) = req.into_parts();
    match <AuthUser as axum::extract::FromRequestParts<()>>::from_request_parts(&mut parts, &())
        .await
    {
        Ok(u) => Ok((u.session.username, u.session_id.is_empty())),
        Err(_) => Err(error(StatusCode::UNAUTHORIZED, "authentication required")),
    }
}

/// A signed-in person (API keys have no staged set).
async fn person(headers: &HeaderMap, state: &AppState) -> Result<String, Response> {
    let (u, key) = me(headers, state).await?;
    if key {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "The staged set belongs to a signed-in person.",
        ));
    }
    Ok(u)
}

fn is_vpn_iface(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if [
        "wg",
        "tun",
        "tap",
        "ppp",
        "xfrm",
        "ipsec",
        "vti",
        "gre",
        "ts",
        "tailscale",
        "zt",
    ]
    .iter()
    .any(|p| n.starts_with(p))
    {
        return true;
    }
    std::fs::read_to_string(format!("/sys/class/net/{name}/uevent"))
        .map(|u| u.contains("DEVTYPE=wireguard"))
        .unwrap_or(false)
}

/// `ip route get PEER`: (device, our source address).
fn route_to(peer: IpAddr) -> (Option<String>, Option<IpAddr>) {
    let mut c = std::process::Command::new("ip");
    if peer.is_ipv6() {
        c.arg("-6");
    }
    let out = c.args(["-j", "route", "get", &peer.to_string()]).output();
    let Ok(out) = out else { return (None, None) };
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let r = v.get(0).cloned().unwrap_or(Value::Null);
    (
        r.get("dev").and_then(Value::as_str).map(str::to_string),
        r.get("prefsrc")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok()),
    )
}

fn default_route_dev(v6: bool) -> Option<String> {
    let mut c = std::process::Command::new("ip");
    if v6 {
        c.arg("-6");
    }
    let out = c.args(["-j", "route", "show", "default"]).output().ok()?;
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    v.get(0)?.get("dev")?.as_str().map(str::to_string)
}

/// How the admin's session reaches the router: from the connection's own addresses.
fn path_facts(headers: &HeaderMap, authority: Option<&str>, peer: Option<SocketAddr>) -> PathFacts {
    // HTTP/2 carries the address in the URI's authority, HTTP/1.1 in Host
    let port = authority
        .or_else(|| headers.get("host").and_then(|h| h.to_str().ok()))
        .and_then(|h| h.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()))
        .or(Some(web_port()));
    // a dual-stack listener shows an IPv4 client as ::ffff:a.b.c.d
    let canonical = |ip: IpAddr| match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(a)),
        v4 => v4,
    };
    let Some(peer) = peer.map(|p| canonical(p.ip())) else {
        return PathFacts {
            peer: None,
            local: None,
            port,
            iface: None,
            via: "unknown",
            trace: None,
        };
    };
    if peer.is_loopback() {
        return PathFacts {
            peer: Some(peer),
            local: Some(peer),
            port,
            iface: Some("lo".into()),
            via: "local",
            trace: None,
        };
    }
    let (iface, local) = route_to(peer);
    let via = match iface.as_deref() {
        None => "unknown",
        Some(i) if is_vpn_iface(i) => "vpn",
        Some(i) if default_route_dev(peer.is_ipv6()).as_deref() == Some(i) => "wan",
        Some(_) => "lan",
    };
    PathFacts {
        peer: Some(peer),
        local,
        port,
        iface,
        via,
        trace: None,
    }
}

fn peer_of(req_ext: &axum::http::Extensions) -> Option<SocketAddr> {
    req_ext
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
}

async fn with_trace(state: &AppState, mut f: PathFacts) -> PathFacts {
    let (Some(src), Some(dst), Some(port)) = (f.peer, f.local, f.port) else {
        return f;
    };
    if f.via == "local" {
        return f;
    }
    let rules = state.firewall.list_rules().await.unwrap_or_default();
    let nat = state.firewall.list_nat_rules().await.unwrap_or_default();
    let req = crate::state::fwtrace::Request {
        src: src.to_string(),
        dst: dst.to_string(),
        proto: "tcp".into(),
        sport: None,
        dport: Some(port),
        iif: f.iface.clone(),
        scope: None,
    };
    let r = tokio::task::spawn_blocking(move || {
        crate::state::fwtrace::run_live(&req, &|_| None, &rules, &nat)
    })
    .await;
    f.trace = r.ok().and_then(Result::ok);
    f
}

fn who_changed(gens: &[patronus_config::generations::Generation], base: i64, me: &str) -> String {
    gens.iter()
        .filter(|g| g.id > base && g.actor != me && g.kind != "baseline")
        .min_by_key(|g| g.id)
        .map(|g| g.actor.clone())
        .unwrap_or_else(|| "Someone else".to_string())
}

struct Reviewed {
    items: Vec<Item>,
    shadow: st::Shadow,
    diff: Value,
    text: String,
    conflicts: Vec<Value>,
    risk: st::Risk,
    path: PathFacts,
}

async fn review_inner(
    state: &AppState,
    user: &str,
    headers: &HeaderMap,
    authority: Option<String>,
    peer: Option<SocketAddr>,
) -> Result<Reviewed, Response> {
    let items = st::list(&state.config_store, user)
        .await
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if items.is_empty() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Nothing is waiting: there are no collected changes.",
        ));
    }
    let store = state.config_store.clone();
    let u = user.to_string();
    let it2 = items.clone();
    let handle = tokio::runtime::Handle::current();
    let shadow = tokio::task::spawn_blocking(move || {
        handle.block_on(patronus_core::dryrun::scope(async move {
            st::shadow_run(&store, &it2, &u).await
        }))
    })
    .await
    .map_err(|e| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Review task failed: {e}"),
        )
    })?
    .map_err(|e| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not prepare the review: {e}"),
        )
    })?;
    let diff = gendiff::diff_docs(&shadow.before, &shadow.after, &shadow.keys);
    let ya = genfile::to_yaml(&shadow.before, &shadow.keys, false).unwrap_or_default();
    let yb = genfile::to_yaml(&shadow.after, &shadow.keys, false).unwrap_or_default();
    let text = gendiff::unified_diff(&ya, &yb, "now", "after your changes");
    // somebody else changed the same rows since a change was collected
    let gens = state.config_store.generations().await.unwrap_or_default();
    let mut base_docs = std::collections::BTreeMap::new();
    for it in &items {
        if let Some(b) = it.base_generation {
            if let std::collections::btree_map::Entry::Vacant(e) = base_docs.entry(b) {
                if let Ok(Some(d)) = state.config_store.generation_json(b).await {
                    e.insert(d);
                }
            }
        }
    }
    let uname = user.to_string();
    let conflicts = st::conflicts(
        &items,
        &shadow.steps,
        &base_docs,
        &shadow.before,
        &shadow.keys,
        &|b| who_changed(&gens, b, &uname),
    );
    let path = with_trace(state, path_facts(headers, authority.as_deref(), peer)).await;
    let risk = st::risk(&path, &items, &shadow.steps);
    Ok(Reviewed {
        items,
        shadow,
        diff,
        text,
        conflicts,
        risk,
        path,
    })
}

// ------------------------------------------------------------- routes

async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match person(&headers, &state).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st::list(&state.config_store, &user).await {
        Ok(items) => Json(json!({
            "count": items.len(),
            "items": items.iter().map(item_json).collect::<Vec<_>>(),
            "pending": state.config_store.pending().await.ok().flatten().map(|p| json!({
                "deadline": p.deadline, "actor": p.actor, "generation": p.generation, "previous": p.previous,
            })),
        }))
        .into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn count(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match person(&headers, &state).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st::count(&state.config_store, &user).await {
        Ok(n) => Json(json!({"count": n})).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn clear(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match person(&headers, &state).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st::clear(&state.config_store, &user).await {
        Ok(n) => Json(json!({"removed": n})).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let user = match person(&headers, &state).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st::delete(&state.config_store, &user, id).await {
        Ok(true) => Json(json!({"removed": 1})).into_response(),
        Ok(false) => error(
            StatusCode::NOT_FOUND,
            "That change is not in your collected set.",
        ),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct OrderBody {
    ids: Vec<i64>,
}

async fn order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<OrderBody>,
) -> Response {
    let user = match person(&headers, &state).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st::reorder(&state.config_store, &user, &b.ids).await {
        Ok(()) => list(State(state), headers).await,
        Err(e) => error(StatusCode::BAD_REQUEST, e),
    }
}

async fn path_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request<Body>,
) -> Response {
    if let Err(r) = me(&headers, &state).await {
        return r;
    }
    let f = with_trace(
        &state,
        path_facts(
            &headers,
            req.uri().authority().map(|a| a.to_string()).as_deref(),
            peer_of(req.extensions()),
        ),
    )
    .await;
    Json(json!(f)).into_response()
}

async fn review(State(state): State<AppState>, headers: HeaderMap, req: Request<Body>) -> Response {
    let user = match person(&headers, &state).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let peer = peer_of(req.extensions());
    let authority = req.uri().authority().map(|a| a.to_string());
    let r = match review_inner(&state, &user, &headers, authority, peer).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let failing = r.shadow.steps.iter().any(|s| !s.ok);
    let secs = if r.risk.level == "no" { 120 } else { 300 };
    Json(json!({
        "items": r.items.iter().map(item_json).collect::<Vec<_>>(),
        "steps": r.shadow.steps,
        "diff": r.diff,
        "changes": st::sentences(&r.diff),
        "text": r.text,
        "identical": r.diff.get("identical").cloned().unwrap_or(Value::Null),
        "conflicts": r.conflicts,
        "risk": r.risk,
        "path": r.path,
        "can_apply": !failing,
        "suggest": {"confirm_in_seconds": secs, "needs_confirm": true},
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct ApplyBody {
    #[serde(default)]
    confirm_in_seconds: Option<i64>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    force: bool,
}

fn web_port() -> u16 {
    std::env::var("PATRONUS_HTTPS_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(443)
}

/// Every `cookie` header field of the request, joined the way HTTP/1 sends them.
fn all_cookies(headers: &HeaderMap) -> String {
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|c| c.to_str().ok())
        .collect::<Vec<_>>()
        .join("; ")
}

async fn apply(State(state): State<AppState>, headers: HeaderMap, req: Request<Body>) -> Response {
    let user = match person(&headers, &state).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let peer = peer_of(req.extensions());
    let authority = req.uri().authority().map(|a| a.to_string());
    let cell = req.extensions().get::<ReplayCell>().cloned();
    let body: ApplyBody = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
        Ok(b) if b.is_empty() => ApplyBody::default(),
        Ok(b) => match serde_json::from_slice(&b) {
            Ok(v) => v,
            Err(e) => return error(StatusCode::BAD_REQUEST, format!("Invalid request: {e}")),
        },
        Err(_) => return error(StatusCode::BAD_REQUEST, "Invalid request"),
    };
    let store = state.config_store.clone();
    if !state.system.watchdog_available().await {
        return error(
            StatusCode::CONFLICT,
            "Cannot arm the automatic rollback: patronus applyd, which enforces the deadline, is not running. Nothing was changed.",
        );
    }
    if matches!(store.pending().await, Ok(Some(_))) {
        return error(
            StatusCode::CONFLICT,
            "A change is already waiting for Keep or Roll back. Decide on it first.",
        );
    }
    let Some(router) = cell.and_then(|c| c.0.get().cloned()) else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The router is not ready.",
        );
    };
    let r = match review_inner(&state, &user, &headers, authority, peer).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    if r.shadow.steps.iter().any(|s| !s.ok) {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(
                json!({"error": "One of the collected changes does not apply. Nothing was changed.",
                "steps": r.shadow.steps, "changes": st::sentences(&r.diff)}),
            ),
        )
            .into_response();
    }
    if !r.conflicts.is_empty() && !body.force {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "Somebody else changed the same things since you collected these. Review the conflicts, or apply anyway with force.",
                "conflicts": r.conflicts})),
        )
            .into_response();
    }
    if r.diff.get("identical") == Some(&Value::Bool(true)) {
        let _ = st::clear(&store, &user).await;
        return Json(json!({"applied": 0, "changed": false, "message": "These changes would not change anything; they were dropped."})).into_response();
    }
    let secs = body
        .confirm_in_seconds
        .unwrap_or(if r.risk.level == "no" { 120 } else { 300 });
    let message = body
        .message
        .as_deref()
        .map(|m| {
            m.chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
        })
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| format!("Staged apply: {} changes", r.items.len()));

    let before_checks = st::run_checks(web_port()).await;
    let prev = match store.snapshot(&user, "before staged apply").await {
        Ok(p) => p,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    // the rollback is armed BEFORE the first change goes in: a crash from here on is
    // undone by the timer (or the next boot), not by this process
    let pending = match store.arm_pending(prev, secs, &user).await {
        Ok(p) => p,
        Err(e) => {
            let m = e.to_string();
            let code = if m.contains("Invalid") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::CONFLICT
            };
            return error(code, m);
        }
    };
    st::failpoint("after_arm");
    // over HTTP/2 a browser sends every cookie as its own header field: take them all, or the replayed
    // change reaches the router without the session and every collected change fails with 401
    let cookie = all_cookies(&headers);
    let items = r.items.clone();
    let st2 = store.clone();
    let u2 = user.clone();
    // 1) every call goes into the configuration, none reaches the kernel (dry scope) and
    //    all of them are ONE generation (batch scope); 2) the whole result is applied once
    let replay = patronus_config::generations::ACTOR.scope(
        user.clone(),
        patronus_config::generations::BATCH.scope(
            (),
            patronus_core::dryrun::scope(async move {
                let mut steps = Vec::new();
                for (n, it) in items.iter().enumerate() {
                    let (status, text) = st::replay_on(&router, it, &cookie, peer).await;
                    let ok = (200..300).contains(&status);
                    steps.push(
                        json!({"id": it.id, "label": it.label, "status": status, "ok": ok,
                    "error": (!ok).then(|| st::error_text(&text))}),
                    );
                    if !ok {
                        return Err(steps);
                    }
                    if n == 0 {
                        st::failpoint("mid_replay");
                    }
                }
                let _ = (&st2, &u2);
                Ok(steps)
            }),
        ),
    );
    let replayed = replay.await;
    let _ = store.end_batch().await;
    let mut steps = match replayed {
        Ok(s) => s,
        Err(s) => {
            let _ = rollback(&state, &user, "a collected change failed").await;
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": "A collected change failed while applying. Everything was put back.",
                    "steps": s, "rolled_back": true})),
            )
                .into_response();
        }
    };
    st::failpoint("before_apply");
    let applied = patronus_config::generations::ACTOR
        .scope(user.clone(), state.system.apply_all_pub(&store))
        .await;
    st::failpoint("after_apply");
    if let Err(e) = applied {
        let _ = rollback(&state, &user, "the router refused the new configuration").await;
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error": format!("The router refused the new configuration ({e}). Everything was put back."),
                "steps": steps, "rolled_back": true})),
        )
            .into_response();
    }
    let finished = store.finish_armed().await;
    let p = match finished {
        Ok(Some(p)) => p,
        Ok(None) => {
            let _ = st::clear(&store, &user).await;
            return Json(json!({"applied": r.items.len(), "changed": false,
                "message": "Applied; the configuration did not change."}))
            .into_response();
        }
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = store.set_generation_message(p.generation, &message).await;
    // does the router still do its job?
    let after_checks = st::run_checks(web_port()).await;
    let bad = st::regressions(&before_checks, &after_checks);
    if !bad.is_empty() {
        let _ = rollback(&state, &user, "a check failed after applying").await;
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(
                json!({"error": "A check failed after applying, so everything was put back.",
                "failed_checks": bad, "checks": after_checks, "steps": steps, "rolled_back": true}),
            ),
        )
            .into_response();
    }
    let _ = st::clear(&store, &user).await;
    for s in &mut steps {
        s["applied"] = json!(true);
    }
    let now = chrono::Utc::now().timestamp();
    Json(json!({
        "applied": r.items.len(),
        "changed": true,
        "generation": p.generation,
        "previous": p.previous,
        "message": message,
        "deadline": p.deadline,
        "seconds_left": p.seconds_left(now),
        "checks": after_checks,
        "checks_before": before_checks,
        "steps": steps,
        "risk": r.risk,
        "keep": "POST /api/system/generations/pending/confirm",
        "roll_back": "POST /api/system/generations/pending/revert-now",
        "armed": pending.deadline,
    }))
    .into_response()
}

async fn rollback(state: &AppState, user: &str, why: &str) -> Result<(), String> {
    tracing::warn!("staged apply rolled back: {why}");
    state
        .system
        .revert_now(&state.config_store, user)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn router() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/staged", get(list).delete(clear))
        .route("/staged/count", get(count))
        .route("/staged/order", put(order))
        .route("/staged/path", get(path_route))
        .route("/staged/review", post(review))
        .route("/staged/apply", post(apply))
        .route("/staged/:id", delete(remove))
}

#[cfg(test)]
mod cookie_tests {
    use super::*;

    #[test]
    fn every_cookie_field_is_carried_into_the_replay() {
        let mut h = HeaderMap::new();
        h.append("cookie", "theme=dark".parse().unwrap());
        h.append("cookie", "session_id=abc".parse().unwrap());
        assert_eq!(all_cookies(&h), "theme=dark; session_id=abc");
        assert_eq!(all_cookies(&HeaderMap::new()), "");
    }
}
