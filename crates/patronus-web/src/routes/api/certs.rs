//! Certificate manager API (lane y, `patronus_network::{certmgr, acme}`), page `/certificates`.
//!
//! Reading needs a session; every change needs an administrator. Private keys are
//! never part of a JSON answer: they leave only through an explicit
//! `POST /api/certs/export` (formats `key`, `bundle`, `p12`; administrators only,
//! audited), the secrets of DNS providers never leave at all.
//!
//! - `GET    /api/certs`                          everything the page shows (CAs, certificates, CSRs, uses, ACME)
//! - `POST   /api/certs/cas`                      create a root / intermediate CA
//! - `DELETE /api/certs/cas/:id[?force=1]`
//! - `GET    /api/certs/cas/:id/ca.crt`           the CA certificate (public)
//! - `GET    /api/certs/cas/:id/crl.pem|crl.der`  the CRL (public, so clients can fetch it)
//! - `GET    /api/certs/cas/:id/crl`              the CRL as text (who is revoked and why)
//! - `POST   /api/certs/certs`                    issue a certificate from a CA
//! - `DELETE /api/certs/certs/:id`
//! - `POST   /api/certs/certs/:id/revoke`         {"reason": "keyCompromise"} -> CRL regenerated
//! - `POST   /api/certs/csrs`                     create a CSR (the key stays here) -> {csr, pem}
//! - `GET    /api/certs/csrs/:id/pem`
//! - `POST   /api/certs/csrs/:id/sign`            sign a stored CSR with an own CA
//! - `POST   /api/certs/sign`                     sign an outside CSR (`csr_pem`)
//! - `POST   /api/certs/csrs/:id/complete`        store the certificate an outside CA made from our CSR
//! - `DELETE /api/certs/csrs/:id`
//! - `POST   /api/certs/import`                   PEM or PKCS#12 (+ key, chain); the key must match
//! - `POST   /api/certs/export`                   {kind: cert|ca, id, format, password}
//! - `GET    /api/certs/usage`, `POST /api/certs/usage` {target, cert, ca}, `DELETE /api/certs/usage/:target`
//! - `GET|PUT /api/certs/settings`                warning days, CRL base URL
//! - `POST   /api/certs/check`                    run the expiry check now
//! - ACME: `GET|PUT /api/certs/acme/settings`, `GET|POST /api/certs/acme/providers`,
//!   `DELETE /api/certs/acme/providers/:name`, `POST /api/certs/acme/issue`,
//!   `POST /api/certs/acme/:id/renew`, `PUT /api/certs/acme/:id` {auto_renew}

use crate::auth::{AdminUser, AuthUser};
use crate::state::{certs as glue, AppState};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json,
};
use patronus_network::{acme, acme_dns, certmgr};
use serde::Deserialize;
use serde_json::{json, Value};

fn error(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

fn err(e: impl std::fmt::Display) -> Response {
    let m = e.to_string();
    let code = if m.contains("Invalid") {
        StatusCode::BAD_REQUEST
    } else if m.contains("no such") {
        StatusCode::NOT_FOUND
    } else if m.contains("needs the openssl") || m.contains("needs the curl") {
        StatusCode::NOT_IMPLEMENTED
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    error(code, m)
}

fn ok<T: serde::Serialize>(code: StatusCode, v: T) -> Response {
    (code, Json(v)).into_response()
}

async fn audit(state: &AppState, who: &str, action: &str, what: &str, detail: Value) {
    let _ = state
        .config_store
        .audit(who, action, "certificate", Some(what), &detail)
        .await;
}

#[derive(Template)]
#[template(path = "certificates.html")]
pub struct CertificatesTemplate {
    pub page: &'static str,
    pub is_admin: bool,
}

pub async fn page(me: AuthUser) -> Response {
    let t = CertificatesTemplate {
        page: "certificates",
        is_admin: me.session.role.is_admin(),
    };
    match t.render() {
        Ok(h) => Html(h.replace("@PATRONUS_VERSION@", env!("CARGO_PKG_VERSION"))).into_response(),
        Err(e) => {
            tracing::error!("render certificates: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to render page").into_response()
        }
    }
}

pub fn pages() -> axum::Router<AppState> {
    axum::Router::new().route("/certificates", get(page))
}

async fn overview(State(state): State<AppState>, _u: AuthUser) -> Response {
    let st = &state.config_store;
    let run = async {
        let cas = certmgr::list_cas(st).await?;
        let certs = certmgr::list_certs(st).await?;
        let csrs = certmgr::list_csrs(st).await?;
        let uses = certmgr::list_uses(st).await?;
        let a = acme::settings(st).await?;
        let providers = acme::list_providers(st).await?;
        Ok::<_, patronus_core::Error>(json!({
            "now": certmgr::now(),
            "cas": cas,
            "certs": certs,
            "csrs": csrs,
            "uses": uses,
            "warn_days": certmgr::warn_days(st).await,
            "crl_base_url": certmgr::crl_base(st).await,
            "key_types": ["ec-p256", "ec-p384", "rsa-2048", "rsa-3072", "rsa-4096"],
            "revoke_reasons": certmgr::REVOKE_REASONS,
            "acme": {
                "settings": a,
                "providers": providers,
                "provider_kinds": acme_dns::KINDS,
                "directories": acme::PRESETS.iter().map(|(n, u)| json!({"name": n, "url": u})).collect::<Vec<_>>(),
            },
            "frontends": sqlx::query_scalar::<_, String>("SELECT name FROM revproxy_frontends ORDER BY name")
                .fetch_all(st.pool()?).await.unwrap_or_default(),
        }))
    };
    match run.await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(e),
    }
}

// ---- CAs --------------------------------------------------------------------

async fn ca_create(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<certmgr::CaInput>,
) -> Response {
    match certmgr::create_ca(&state.config_store, i).await {
        Ok(c) => {
            audit(
                &state,
                &a.session.username,
                "create-ca",
                &c.name,
                json!({"kind": c.kind, "key_type": c.key_type}),
            )
            .await;
            ok(StatusCode::CREATED, c)
        }
        Err(e) => err(e),
    }
}

#[derive(Deserialize, Default)]
struct Force {
    #[serde(default)]
    force: Option<String>,
}

async fn ca_delete(
    State(state): State<AppState>,
    a: AdminUser,
    Path(id): Path<String>,
    Query(q): Query<Force>,
) -> Response {
    let force = q
        .force
        .as_deref()
        .is_some_and(|f| matches!(f, "1" | "true" | "yes"));
    match certmgr::delete_ca(&state.config_store, &id, force).await {
        Ok(()) => {
            audit(&state, &a.session.username, "delete-ca", &id, Value::Null).await;
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => err(e),
    }
}

fn file(bytes: Vec<u8>, ct: &str, name: &str) -> Response {
    (
        [
            (header::CONTENT_TYPE, ct.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    )
        .into_response()
}

/// Public: a CA certificate is public information (clients need it to trust the CA).
async fn ca_crt(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match certmgr::export_ca(&state.config_store, &id, &certmgr::ExportInput::default()).await {
        Ok(x) => file(x.bytes, &x.content_type, &x.filename),
        Err(e) => err(e),
    }
}

/// Public: the CRL (certificates carry its URL as their distribution point).
async fn crl_pem(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match certmgr::crl_pem(&state.config_store, &id).await {
        Ok(p) => ([(header::CONTENT_TYPE, "application/x-pem-file")], p).into_response(),
        Err(e) => err(e),
    }
}

async fn crl_der(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match certmgr::crl_der(&state.config_store, &id).await {
        Ok(d) => ([(header::CONTENT_TYPE, "application/pkix-crl")], d).into_response(),
        Err(e) => err(e),
    }
}

async fn crl_text(State(state): State<AppState>, _u: AuthUser, Path(id): Path<String>) -> Response {
    match certmgr::crl_text(&state.config_store, &id).await {
        Ok(t) => Json(json!({"text": t})).into_response(),
        Err(e) => err(e),
    }
}

// ---- certificates -------------------------------------------------------------

async fn cert_issue(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<certmgr::IssueInput>,
) -> Response {
    match certmgr::issue_cert(&state.config_store, i).await {
        Ok(c) => {
            audit(
                &state,
                &a.session.username,
                "issue",
                &c.name,
                json!({"ca": c.ca_name, "sans": c.sans}),
            )
            .await;
            ok(StatusCode::CREATED, c)
        }
        Err(e) => err(e),
    }
}

async fn cert_delete(
    State(state): State<AppState>,
    a: AdminUser,
    Path(id): Path<String>,
) -> Response {
    match certmgr::delete_cert(&state.config_store, &id).await {
        Ok(()) => {
            audit(&state, &a.session.username, "delete", &id, Value::Null).await;
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => err(e),
    }
}

#[derive(Deserialize, Default)]
struct RevokeIn {
    #[serde(default)]
    reason: String,
}

async fn cert_revoke(
    State(state): State<AppState>,
    a: AdminUser,
    Path(id): Path<String>,
    body: Option<Json<RevokeIn>>,
) -> Response {
    let reason = body.map(|b| b.0.reason).unwrap_or_default();
    match certmgr::revoke(&state.config_store, &id, &reason).await {
        Ok(c) => {
            audit(
                &state,
                &a.session.username,
                "revoke",
                &c.name,
                json!({"reason": c.revoke_reason}),
            )
            .await;
            Json(c).into_response()
        }
        Err(e) => err(e),
    }
}

// ---- CSRs -----------------------------------------------------------------------

async fn csr_create(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<certmgr::CsrInput>,
) -> Response {
    match certmgr::create_csr(&state.config_store, i).await {
        Ok((c, pem)) => {
            audit(
                &state,
                &a.session.username,
                "create-csr",
                &c.name,
                Value::Null,
            )
            .await;
            ok(StatusCode::CREATED, json!({"csr": c, "pem": pem}))
        }
        Err(e) => err(e),
    }
}

async fn csr_pem(State(state): State<AppState>, _u: AuthUser, Path(id): Path<String>) -> Response {
    match certmgr::csr_pem(&state.config_store, &id).await {
        Ok(p) => ([(header::CONTENT_TYPE, "application/x-pem-file")], p).into_response(),
        Err(e) => err(e),
    }
}

async fn csr_delete(
    State(state): State<AppState>,
    a: AdminUser,
    Path(id): Path<String>,
) -> Response {
    match certmgr::delete_csr(&state.config_store, &id).await {
        Ok(()) => {
            audit(&state, &a.session.username, "delete-csr", &id, Value::Null).await;
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => err(e),
    }
}

async fn csr_sign(
    State(state): State<AppState>,
    a: AdminUser,
    Path(id): Path<String>,
    Json(mut i): Json<certmgr::SignInput>,
) -> Response {
    i.csr = id;
    sign(state, a, i).await
}

async fn sign_outside(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<certmgr::SignInput>,
) -> Response {
    sign(state, a, i).await
}

async fn sign(state: AppState, a: AdminUser, i: certmgr::SignInput) -> Response {
    match certmgr::sign_csr(&state.config_store, i).await {
        Ok(c) => {
            audit(
                &state,
                &a.session.username,
                "sign-csr",
                &c.name,
                json!({"ca": c.ca_name}),
            )
            .await;
            ok(StatusCode::CREATED, c)
        }
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
struct CompleteIn {
    cert_pem: String,
    #[serde(default)]
    chain_pem: String,
}

async fn csr_complete(
    State(state): State<AppState>,
    a: AdminUser,
    Path(id): Path<String>,
    Json(i): Json<CompleteIn>,
) -> Response {
    match certmgr::complete_csr(&state.config_store, &id, &i.cert_pem, &i.chain_pem).await {
        Ok(c) => {
            audit(
                &state,
                &a.session.username,
                "complete-csr",
                &c.name,
                Value::Null,
            )
            .await;
            ok(StatusCode::CREATED, c)
        }
        Err(e) => err(e),
    }
}

// ---- import / export --------------------------------------------------------------

async fn import(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<certmgr::ImportInput>,
) -> Response {
    let name = i.name.clone();
    match certmgr::import(&state.config_store, i).await {
        Ok(r) => {
            audit(
                &state,
                &a.session.username,
                "import",
                &name,
                json!({"ca": r.ca.is_some()}),
            )
            .await;
            ok(StatusCode::CREATED, r)
        }
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
struct ExportIn {
    /// `cert` (default) or `ca`
    #[serde(default)]
    kind: String,
    id: String,
    #[serde(default)]
    format: String,
    #[serde(default)]
    password: String,
}

async fn export(State(state): State<AppState>, me: AuthUser, Json(i): Json<ExportIn>) -> Response {
    let secret = matches!(i.format.as_str(), "key" | "bundle" | "p12" | "pkcs12");
    if secret && !me.session.role.is_admin() {
        return error(
            StatusCode::FORBIDDEN,
            "only an administrator may export a private key",
        );
    }
    let o = certmgr::ExportInput {
        format: i.format.clone(),
        password: i.password.clone(),
    };
    let r = if i.kind == "ca" {
        certmgr::export_ca(&state.config_store, &i.id, &o).await
    } else {
        certmgr::export_cert(&state.config_store, &i.id, &o).await
    };
    match r {
        Ok(x) => {
            if secret {
                audit(
                    &state,
                    &me.session.username,
                    "export-key",
                    &i.id,
                    json!({"kind": i.kind, "format": i.format}),
                )
                .await;
            }
            file(x.bytes, &x.content_type, &x.filename)
        }
        Err(e) => err(e),
    }
}

// ---- use for ----------------------------------------------------------------------

#[derive(Deserialize)]
struct UseIn {
    target: String,
    #[serde(default)]
    cert: String,
    #[serde(default)]
    ca: String,
}

async fn use_set(State(state): State<AppState>, _a: AdminUser, Json(i): Json<UseIn>) -> Response {
    match glue::set_use(&state, &i.target, &i.cert, &i.ca).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(e),
    }
}

async fn use_clear(State(state): State<AppState>, a: AdminUser, Path(t): Path<String>) -> Response {
    match glue::clear_use(&state, &t).await {
        Ok(v) => {
            audit(&state, &a.session.username, "unuse", &t, Value::Null).await;
            Json(v).into_response()
        }
        Err(e) => err(e),
    }
}

async fn use_list(State(state): State<AppState>, _u: AuthUser) -> Response {
    match certmgr::list_uses(&state.config_store).await {
        Ok(v) => Json(json!({"uses": v, "targets": certmgr::USE_TARGETS})).into_response(),
        Err(e) => err(e),
    }
}

// ---- settings, expiry ---------------------------------------------------------------

#[derive(Deserialize)]
struct SettingsIn {
    warn_days: Option<i64>,
    crl_base_url: Option<String>,
}

async fn settings_put(
    State(state): State<AppState>,
    _a: AdminUser,
    Json(i): Json<SettingsIn>,
) -> Response {
    let st = &state.config_store;
    if let Some(d) = i.warn_days {
        if !(1..=365).contains(&d) {
            return error(StatusCode::BAD_REQUEST, "Invalid warn_days: 1 to 365");
        }
        if let Err(e) = st
            .save_system_config(certmgr::K_WARN_DAYS, &d.to_string())
            .await
        {
            return err(e);
        }
    }
    if let Some(u) = i.crl_base_url {
        let u = u.trim().trim_end_matches('/').to_string();
        if !u.is_empty()
            && (!(u.starts_with("http://") || u.starts_with("https://"))
                || u.contains([' ', '"', '\n']))
        {
            return error(
                StatusCode::BAD_REQUEST,
                "Invalid crl_base_url: an http(s) URL such as https://router.example.com",
            );
        }
        if let Err(e) = st.save_system_config(certmgr::K_CRL_BASE, &u).await {
            return err(e);
        }
    }
    Json(json!({"ok": true, "warn_days": certmgr::warn_days(st).await, "crl_base_url": certmgr::crl_base(st).await})).into_response()
}

async fn check_now(State(state): State<AppState>, _a: AdminUser) -> Response {
    glue::tick_expiry_only(&state).await;
    match certmgr::list_certs(&state.config_store).await {
        Ok(c) => Json(json!({"certs": c.iter().map(|c| json!({"name": c.name, "status": c.status, "days_left": c.days_left})).collect::<Vec<_>>()})).into_response(),
        Err(e) => err(e),
    }
}

// ---- ACME ---------------------------------------------------------------------------

async fn acme_settings_get(State(state): State<AppState>, _u: AuthUser) -> Response {
    match acme::settings(&state.config_store).await {
        Ok(s) => Json(s).into_response(),
        Err(e) => err(e),
    }
}

async fn acme_settings_put(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<acme::SettingsInput>,
) -> Response {
    match acme::save_settings(&state.config_store, &i).await {
        Ok(s) => {
            audit(
                &state,
                &a.session.username,
                "acme-settings",
                "acme",
                Value::Null,
            )
            .await;
            Json(s).into_response()
        }
        Err(e) => err(e),
    }
}

async fn providers_get(State(state): State<AppState>, _u: AuthUser) -> Response {
    match acme::list_providers(&state.config_store).await {
        Ok(v) => Json(json!({"providers": v, "kinds": acme_dns::KINDS})).into_response(),
        Err(e) => err(e),
    }
}

async fn provider_save(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<acme::ProviderInput>,
) -> Response {
    let name = i.name.clone();
    match acme::save_provider(&state.config_store, i).await {
        Ok(()) => {
            audit(
                &state,
                &a.session.username,
                "acme-provider",
                &name,
                Value::Null,
            )
            .await;
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => err(e),
    }
}

async fn provider_delete(
    State(state): State<AppState>,
    a: AdminUser,
    Path(n): Path<String>,
) -> Response {
    match acme::delete_provider(&state.config_store, &n).await {
        Ok(()) => {
            audit(
                &state,
                &a.session.username,
                "acme-provider-delete",
                &n,
                Value::Null,
            )
            .await;
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => err(e),
    }
}

async fn acme_env(state: &AppState) -> Result<acme::AcmeEnv, Response> {
    acme::AcmeEnv::system(
        &state.config_store,
        std::sync::Arc::new(glue::WebHooks {
            state: state.clone(),
        }),
    )
    .await
    .map_err(err)
}

async fn acme_issue(
    State(state): State<AppState>,
    a: AdminUser,
    Json(i): Json<acme::AcmeRequest>,
) -> Response {
    let env = match acme_env(&state).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let name = i.name.clone();
    let r = acme::issue(&state.config_store, &env, i).await;
    glue::flush_events(&state).await;
    match r {
        Ok(c) => {
            audit(
                &state,
                &a.session.username,
                "acme-issue",
                &name,
                json!({"sans": c.sans}),
            )
            .await;
            ok(StatusCode::CREATED, c)
        }
        Err(e) => err(e),
    }
}

async fn acme_renew(
    State(state): State<AppState>,
    a: AdminUser,
    Path(id): Path<String>,
) -> Response {
    let env = match acme_env(&state).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let r = acme::renew(&state.config_store, &env, &id).await;
    glue::flush_events(&state).await;
    match r {
        Ok(c) => {
            audit(
                &state,
                &a.session.username,
                "acme-renew",
                &c.name,
                Value::Null,
            )
            .await;
            Json(c).into_response()
        }
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
struct AutoIn {
    auto_renew: bool,
}

async fn acme_auto(
    State(state): State<AppState>,
    _a: AdminUser,
    Path(id): Path<String>,
    Json(i): Json<AutoIn>,
) -> Response {
    let c = match certmgr::resolve_cert(&state.config_store, &id).await {
        Ok(c) => c,
        Err(e) => return err(e),
    };
    let r = sqlx::query("UPDATE acme_certs SET auto_renew = ? WHERE cert_id = ?")
        .bind(i.auto_renew as i64)
        .bind(c.id)
        .execute(state.config_store.pool().unwrap())
        .await;
    match r {
        Ok(x) if x.rows_affected() > 0 => Json(json!({"ok": true})).into_response(),
        Ok(_) => error(StatusCode::NOT_FOUND, "no such ACME certificate"),
        Err(e) => err(e),
    }
}

pub fn router() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/certs", get(overview))
        .route("/certs/cas", post(ca_create))
        .route("/certs/cas/:id", delete(ca_delete))
        .route("/certs/cas/:id/ca.crt", get(ca_crt))
        .route("/certs/cas/:id/crl.pem", get(crl_pem))
        .route("/certs/cas/:id/crl.der", get(crl_der))
        .route("/certs/cas/:id/crl", get(crl_text))
        .route("/certs/certs", post(cert_issue))
        .route("/certs/certs/:id", delete(cert_delete))
        .route("/certs/certs/:id/revoke", post(cert_revoke))
        .route("/certs/csrs", post(csr_create))
        .route("/certs/csrs/:id", delete(csr_delete))
        .route("/certs/csrs/:id/pem", get(csr_pem))
        .route("/certs/csrs/:id/sign", post(csr_sign))
        .route("/certs/csrs/:id/complete", post(csr_complete))
        .route("/certs/sign", post(sign_outside))
        .route("/certs/import", post(import))
        .route("/certs/export", post(export))
        .route("/certs/usage", get(use_list).post(use_set))
        .route("/certs/usage/:target", delete(use_clear))
        .route("/certs/settings", put(settings_put))
        .route("/certs/check", post(check_now))
        .route(
            "/certs/acme/settings",
            get(acme_settings_get).put(acme_settings_put),
        )
        .route(
            "/certs/acme/providers",
            get(providers_get).post(provider_save),
        )
        .route("/certs/acme/providers/:name", delete(provider_delete))
        .route("/certs/acme/issue", post(acme_issue))
        .route("/certs/acme/:id/renew", post(acme_renew))
        .route("/certs/acme/:id", put(acme_auto))
}
