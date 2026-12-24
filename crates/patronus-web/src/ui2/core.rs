//! Lane A pages of the new UI: sign-in, first run, setup wizard, Overview, 404, and the data they read.
//!
//! Honest data only: every figure comes from the same sources the old dashboard reads (kernel interface
//! list, setup checks, VPN snapshot, DHCP lease list, config revisions, /proc samples). Where the API cannot
//! say something (devices online, blocked today, per-network history) the page does not show it.

use super::shell::{self, esc, Ctx, Page};
use super::Kind;
use crate::auth::{AuthUser, Session};
use crate::state::{host, AppState};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/ui/shell", get(api_shell))
        .route("/api/v1/ui/overview", get(api_overview))
        .route("/api/v1/ui/preference", post(api_preference))
        .route("/review", get(review_page))
}

pub async fn render(
    state: &AppState,
    _headers: &HeaderMap,
    session: Option<&Session>,
    kind: Kind,
) -> Response {
    match kind {
        Kind::Login => login(),
        Kind::FirstRun(w) => first_run(w),
        Kind::Setup {
            ap_mode,
            can_modify,
        } => setup(ap_mode, can_modify),
        Kind::Overview => match session {
            Some(s) => overview(state, s).await,
            None => Redirect::to("/login").into_response(),
        },
        Kind::NotFound => match session {
            Some(s) => not_found(state, s).await,
            None => (StatusCode::NOT_FOUND, "Not found").into_response(),
        },
    }
}

// ---- sign-in ----------------------------------------------------------------------------------------------

fn brand_row(title: &str, sub: &str) -> String {
    format!(
        r#"<div class="row" style="margin-bottom:18px"><img class="lg" alt="" src="/brand/mark.png" width="56" height="56" style="width:56px;height:56px;border-radius:12px"><div><h1 style="font-size:20px;font-weight:650">{}</h1><div class="muted">{}</div></div></div>"#,
        esc(title),
        esc(sub)
    )
}

fn login() -> Response {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let hostname = hostname.trim();
    let body = format!(
        r##"<form class="authcard" id="loginform" novalidate data-testid="login-form">
{brand}
<div class="formerr" id="err" role="alert" aria-live="assertive" data-testid="login-error"><span id="erricon"></span><div><b id="errtitle"></b><span id="errtext"></span></div></div>
<div class="fg"><label class="lb" for="u">User name</label><input class="in full" id="u" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" autofocus required></div>
<div class="fg"><label class="lb" for="p">Password</label><input class="in full" id="p" name="password" type="password" autocomplete="current-password" required></div>
<div class="fg"><label class="lb" for="t">Two-factor code <span class="faint">(only if you turned it on)</span></label><input class="in full mono" id="t" name="totp" inputmode="numeric" autocomplete="one-time-code" placeholder="123 456" aria-describedby="thint"><div class="hint" id="thint">Six digits from your authenticator app, or a recovery code.</div></div>
<button class="btn pri" id="go" style="width:100%;height:38px;justify-content:center" type="submit" data-testid="login-submit">Sign in</button>
<div class="row" style="margin-top:14px;justify-content:space-between"><span class="muted" id="firstlink"></span><button type="button" class="btn ghost sm" data-pk="theme" aria-label="Switch dark and light">Dark / light</button></div>
<div class="hint" style="margin-top:12px">Lost the password? Connect a screen and keyboard to the router and choose <b>Reset admin password</b> on its console. Nothing else is erased.</div>
</form>"##,
        brand = brand_row(
            "Patronus",
            &if hostname.is_empty() {
                "Sign in".to_string()
            } else {
                format!("{hostname} · sign in")
            }
        )
    );
    shell::bare("Sign in", body, &["login.js"], json!({"ui": 2}))
}

fn first_run(w: crate::syslogin::FirstRunWindow) -> Response {
    let t = crate::routes::first_run::FirstRunTemplate::for_window(w);
    let closed = if t.minutes_left == 0 {
        esc(t.closed_reason)
    } else {
        String::new()
    };
    let form = if t.minutes_left == 0 {
        format!(
            r#"<div class="formerr show" role="alert"><span></span><div><b>Setup is closed.</b>{closed}</div></div>"#
        )
    } else {
        format!(
            r##"<p class="muted" style="margin:0 0 12px">To prove this router is yours, enter its <b>setup code</b>. It is printed on the router's console, and over ssh as root it is in <code>/run/patronus/first-run-code</code>. On a router moved over from OpenWrt or the vendor firmware its root password works too. This page accepts a code for another {m} min.</p>
<div class="formerr" id="err" role="alert" aria-live="assertive" data-testid="firstrun-error"><span></span><div><b id="errtitle"></b><span id="errtext"></span></div></div>
<div class="fg"><label class="lb" for="setup_code">Setup code</label><input class="in full mono" id="setup_code" type="password" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXX-XXXX-XXXX" autofocus required></div>
<div class="fg"><label class="lb" for="username">Administrator user name</label><input class="in full" id="username" maxlength="32" pattern="[A-Za-z0-9._][A-Za-z0-9._\-]*" autocomplete="username" autocapitalize="none" spellcheck="false" required></div>
<div class="grid g2"><div class="fg"><label class="lb" for="password">New password</label><input class="in full" id="password" type="password" minlength="12" autocomplete="new-password" required><div class="row" style="margin-top:6px"><div class="bar grow" id="pwbar"><i style="width:0"></i></div><span class="st" id="pwtxt">12 or more characters</span></div></div>
<div class="fg"><label class="lb" for="confirm">Repeat password</label><input class="in full" id="confirm" type="password" minlength="12" autocomplete="new-password" required></div></div>
<div class="fg"><label class="lb" for="country">Wi-Fi country <span class="faint">(two letters, optional)</span></label><input class="in" id="country" maxlength="2" size="3" pattern="[A-Za-z]{{2}}" value="{c}" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="US" style="width:80px"><div class="hint">Sets the channels and power the radios may use. Left empty, the radios stay on the restrictive world setting and the Wi-Fi page shows a warning until you set it.</div></div>
<button class="btn pri" id="go" style="width:100%;height:38px;justify-content:center" type="submit" data-testid="firstrun-submit">Create administrator</button>"##,
            m = t.minutes_left,
            c = esc(&t.suggested_country)
        )
    };
    let body = format!(
        r#"<form class="authcard wide" id="frform" novalidate data-testid="firstrun-form">{brand}<p style="margin:0 0 12px">This router has no account yet. Create the administrator: a user of this router, member of the administrators group, who signs in like any other system account.</p>{form}</form>"#,
        brand = brand_row("Welcome to Patronus", "First run")
    );
    shell::bare("First run", body, &["firstrun.js"], json!({"ui": 2}))
}

// ---- setup wizard -----------------------------------------------------------------------------------------

fn setup(ap_mode: bool, can_modify: bool) -> Response {
    let body = if ap_mode {
        format!(
            r#"<div class="authcard wide" data-testid="wizard">{}<div class="banner info"><span>This unit is an access point. The main router does the routing, addresses and DHCP for the network, so there is no router setup to run here.</span></div><div class="row"><span class="sp"></span><a class="btn pri" href="/">Go to overview</a></div></div>"#,
            brand_row("Set up Patronus", "Access point")
        )
    } else if !can_modify {
        format!(
            r#"<div class="authcard wide" data-testid="wizard">{}<div class="banner warn"><span>Your account is read-only, so it cannot change the router. Sign in as an administrator to run the setup.</span></div><div class="row"><span class="sp"></span><a class="btn" href="/">Back</a></div></div>"#,
            brand_row("Set up Patronus", "Read-only account")
        )
    } else {
        format!(
            r#"<div class="authcard wide" id="wiz" data-testid="wizard">{}<div class="steps" id="steps" aria-hidden="true"><i></i><i></i><i></i><i></i></div><div id="wizbody" aria-live="polite"><div class="muted">Looking at the ports of this router…</div></div><div class="row" style="margin-top:18px"><button class="btn" id="back" hidden>Back</button><span class="sp"></span><a class="muted" href="/" id="cancel">Cancel</a><button class="btn pri" id="next" data-testid="wizard-next">Continue</button></div></div>"#,
            brand_row("Set up Patronus", "Step 1 of 4")
        )
    };
    shell::bare(
        "Setup",
        body,
        &["wizard.js"],
        json!({"ui": 2, "ap": ap_mode, "canModify": can_modify}),
    )
}

// ---- 404 --------------------------------------------------------------------------------------------------

async fn not_found(state: &AppState, s: &Session) -> Response {
    let ctx = Ctx::new(state, s).await;
    let body = r#"<div class="card"><div class="empty"><svg class="i xl" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/></svg><h3>That page does not exist</h3><div>It may have moved, or this build of Patronus does not include it. Search finds pages by name (Ctrl K).</div><div style="margin-top:14px"><a class="btn pri" href="/">Go to overview</a></div></div></div>"#.to_string();
    let mut r = shell::page(&ctx, Page::new("Not found", "", body));
    *r.status_mut() = StatusCode::NOT_FOUND;
    r
}

/// A page that failed: what happened, what to do. For lanes: `shell::page(&ctx, Page::new(.., error_body(..)))`.
pub fn error_body(title: &str, what: &str, fix: &str) -> String {
    format!(
        r#"<div class="errpage" data-testid="error-page"><div style="width:64px;height:64px;border-radius:50%;background:var(--crit-bg);color:var(--crit-text);display:grid;place-items:center;margin:0 auto"><svg class="i xl" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/></svg></div><h1 style="margin:14px 0 4px">{}</h1><div class="muted">{}</div><div class="errbox"><b>What to do:</b> {}</div><div class="row" style="justify-content:center"><a class="btn pri" href="">Try again</a><a class="btn" href="/">Go to overview</a></div></div>"#,
        esc(title),
        esc(what),
        esc(fix)
    )
}

// ---- review page (hidden until the staged-apply API answers) ------------------------------------------------

async fn review_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    user: AuthUser,
) -> Response {
    if !super::switch::wants_v2(&state, &headers, &uri, Some(&user.session.username)).await {
        return Redirect::to("/").into_response();
    }
    let ctx = Ctx::new(&state, &user.session).await;
    let mut p = Page::new(
        "Review & apply",
        "/review",
        r#"<div data-pk-review data-testid="review"></div>"#.into(),
    );
    p.scripts = vec!["review.js"];
    shell::page(&ctx, p)
}

// ---- Overview ----------------------------------------------------------------------------------------------

async fn overview(state: &AppState, s: &Session) -> Response {
    let ctx = Ctx::new(state, s).await;
    let data = overview_data(state, true).await;
    let body = format!(
        r#"<div id="ov" data-testid="overview" aria-busy="true"><div class="muted">Reading the router…</div></div><script id="ov-data" type="application/json">{}</script>"#,
        shell::json_in_script(&data)
    );
    let mut p = Page::new("Overview", "/", body);
    p.fit = true;
    p.scripts = vec!["overview.js"];
    shell::page(&ctx, p)
}

fn fmt_ts(at: i64) -> i64 {
    at
}

/// Everything the Overview shows. `with_rates`: also sample interface rates (waits ~250 ms).
pub async fn overview_data(state: &AppState, with_rates: bool) -> Value {
    let interfaces = state.interfaces.list_template().await.unwrap_or_default();
    let roles = state.interfaces.roles().await;
    let report = patronus_network::setup_check::inspect_quick(&state.config_store).await;
    let gw = patronus_network::apwifi::default_gateway(
        &std::fs::read_to_string("/proc/net/route").unwrap_or_default(),
    )
    .unwrap_or_default();
    let info = state.system.get_info().await.unwrap_or_default();
    let services = state.system.list_services().await.unwrap_or_default();
    let vpn = state.vpn.snapshot().await;
    let rules = state.firewall.count_active_rules().await.ok();
    let leases = state
        .lan
        .status("dhcp")
        .await
        .ok()
        .and_then(|v| v.get("leases").and_then(|l| l.as_array()).map(|a| a.len()));
    let mut ifs: Vec<Value> = interfaces
        .iter()
        .map(|i| {
            let port = report.ports.iter().find(|p| p.name == i.name);
            json!({
                "name": i.name,
                "role": roles.get(&i.name).cloned().unwrap_or_default(),
                "up": i.state == "UP",
                "addrs": i.ip_display,
                "link": port.map(|p| p.link_text()).unwrap_or_else(|| "unknown".into()),
                "mac": port.map(|p| p.mac.clone()).unwrap_or_default(),
            })
        })
        .collect();
    ifs.sort_by_key(|v| {
        (
            match v["role"].as_str().unwrap_or("") {
                "wan" => 0,
                "lan" => 1,
                "" => 3,
                _ => 2,
            },
            v["name"].as_str().unwrap_or("").to_string(),
        )
    });
    let alerts: Vec<Value> = report
        .failed()
        .map(|f| json!({"id": f.id, "title": f.title, "detail": f.detail, "fix": f.fix}))
        .collect();
    let rates: Vec<Value> = if with_rates {
        let sample = host::sample(std::time::Duration::from_millis(250)).await;
        sample
            .interfaces
            .iter()
            .filter(|(n, _, _, _)| n.name != "lo")
            .map(|(n, rx, tx, _)| json!({"name": n.name, "rx": rx, "tx": tx}))
            .collect()
    } else {
        vec![]
    };
    let changes: Vec<Value> = state
        .config_store
        .list_revisions()
        .await
        .unwrap_or_default()
        .into_iter()
        .take(5)
        .map(|(id, at, user, summary)| json!({"id": id, "at": fmt_ts(at), "user": user, "summary": summary}))
        .collect();
    json!({
        "now": chrono::Utc::now().timestamp_millis(),
        "host": info.hostname,
        "uptime_secs": info.uptime,
        "route": {"dev": gw.0, "via": gw.1},
        "interfaces": ifs,
        "checks": {"total": report.findings.len(), "failed": alerts.len()},
        "alerts": alerts,
        "stats": {"cpu": info.cpu_usage, "mem": info.memory_usage, "disk": info.disk_usage, "load": [info.load_avg.0, info.load_avg.1, info.load_avg.2]},
        "rules": rules,
        "vpn": {"built": cfg!(any(feature = "wireguard", feature = "ipsec", feature = "openvpn", feature = "l2tp")), "connections": vpn.active_connections(), "errors": vpn.read_errors()},
        "dhcp_leases": leases,
        "services": services.iter().map(|s| json!({"name": s.name, "running": s.is_running, "status": s.status})).collect::<Vec<_>>(),
        "rates": rates,
        "changes": changes,
    })
}

async fn api_overview(State(state): State<AppState>, _u: AuthUser) -> Response {
    Json(overview_data(&state, true).await).into_response()
}

/// The light poll every page makes: drives the Live dot, the attention badge and the side list.
async fn api_shell(State(state): State<AppState>, _u: AuthUser) -> Response {
    let interfaces = state.interfaces.list_template().await.unwrap_or_default();
    let roles = state.interfaces.roles().await;
    let report = patronus_network::setup_check::inspect_quick(&state.config_store).await;
    let ports: Vec<Value> = interfaces
        .iter()
        .map(|i| json!({"name": i.name, "role": roles.get(&i.name).cloned().unwrap_or_default(), "up": i.state == "UP", "addrs": i.ip_display}))
        .collect();
    Json(json!({"now": chrono::Utc::now().timestamp_millis(), "attention": report.failed().count(), "ports": ports})).into_response()
}

#[derive(serde::Deserialize)]
struct PrefQuery {
    ui: Option<String>,
}

/// POST /api/v1/ui/preference?ui=1|2: the signed-in user's own choice of interface.
async fn api_preference(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<PrefQuery>,
) -> Response {
    let v2 = match q.ui.as_deref() {
        Some("2") => true,
        Some("1") => false,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "ui must be 1 or 2"})),
            )
                .into_response()
        }
    };
    super::switch::remember(&state, &user.session.username, v2).await;
    let mut r = Json(json!({"ok": true, "ui": if v2 { 2 } else { 1 }})).into_response();
    r.headers_mut().append(
        axum::http::header::SET_COOKIE,
        super::switch::cookie_value(v2),
    );
    r
}
