//! IPsec road warriors API (lane F): `/api/vpn/ipsec/roadwarrior/*`.
//!
//! - `GET    /vpn/ipsec/roadwarrior`                      profiles with their users (no passwords, no keys)
//! - `POST   /vpn/ipsec/roadwarrior/profiles`             add a profile (CA + server certificate are made)
//! - `PUT|DELETE /vpn/ipsec/roadwarrior/profiles/:id`
//! - `POST   /vpn/ipsec/roadwarrior/profiles/:id/users`   add a user (EAP: a password is generated if
//!   empty and returned once; certificate profiles: a client certificate is issued)
//! - `PUT|DELETE /vpn/ipsec/roadwarrior/users/:id`
//! - `GET    /vpn/ipsec/roadwarrior/ca`                   the CA certificate (PEM)
//! - `GET    /vpn/ipsec/roadwarrior/export/:user_id/:format[?password=]`
//!   `mobileconfig` (iOS/macOS), `sswan` (Android strongSwan app), `ps1` (Windows PowerShell),
//!   `p12` (client certificate bundle). Certificate profiles need `password` (the PKCS#12
//!   password, 8+ characters). Operators and admins only: the files carry credentials.

use crate::auth::AuthUser;
use crate::state::tunnels::Kind;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json,
};
use patronus_network::ipsec_rw as rw;
use serde::Deserialize;
use serde_json::json;

fn error(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

fn err(e: anyhow::Error) -> Response {
    let msg = e.to_string();
    let code = if msg.starts_with("IPsec needs ") {
        StatusCode::NOT_IMPLEMENTED
    } else if msg.contains("Invalid") {
        StatusCode::BAD_REQUEST
    } else if msg.contains("no road-warrior") {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    error(code, msg)
}

/// Profiles with their users (no passwords, no keys), the CA's expiry and the export formats: what
/// `GET /api/vpn/ipsec/roadwarrior` answers and `patronus ipsec roadwarrior list` shows.
pub async fn overview_json(
    store: &patronus_config::ConfigStore,
) -> anyhow::Result<serde_json::Value> {
    let (profiles, users) = match (rw::list_profiles(store).await, rw::list_users(store).await) {
        (Ok(p), Ok(u)) => (p, u),
        (Err(e), _) | (_, Err(e)) => return Err(anyhow::anyhow!("{e}")),
    };
    let ca = rw::ca_pem(store).await.ok().flatten();
    let rows: Vec<_> = profiles
        .iter()
        .map(|p| {
            json!({
                "profile": p,
                "users": users.iter().filter(|u| u.profile == p.name).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({
        "profiles": rows,
        "ca": ca.as_ref().map(|c| json!({ "expires": rw::cert_expiry(c) })),
        "formats": FORMATS,
    }))
}

/// The client setup files the page offers (and `patronus ipsec roadwarrior export` writes).
pub const FORMATS: [&str; 4] = ["mobileconfig", "sswan", "ps1", "p12"];

async fn overview(State(state): State<AppState>) -> Response {
    match overview_json(state.tunnels.store()).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(e),
    }
}

async fn add_profile(State(state): State<AppState>, Json(t): Json<rw::ProfileInput>) -> Response {
    match state
        .tunnels
        .change(Kind::Ipsec, "add road-warrior profile", |s| async move {
            rw::save_profile(&s, None, &t).await
        })
        .await
    {
        Ok(id) => (StatusCode::CREATED, Json(json!({ "id": id }))).into_response(),
        Err(e) => err(e),
    }
}

async fn put_profile(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(t): Json<rw::ProfileInput>,
) -> Response {
    state
        .tunnels
        .change(Kind::Ipsec, "edit road-warrior profile", |s| async move {
            rw::save_profile(&s, Some(id), &t).await
        })
        .await
        .map(|_| Json(json!({ "ok": true })).into_response())
        .unwrap_or_else(err)
}

async fn del_profile(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match state
        .tunnels
        .change(Kind::Ipsec, "delete road-warrior profile", |s| async move {
            rw::delete_profile(&s, id).await
        })
        .await
    {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => error(
            StatusCode::NOT_FOUND,
            format!("no road-warrior profile {id}"),
        ),
        Err(e) => err(e),
    }
}

async fn profile_name(state: &AppState, id: i64) -> Option<String> {
    rw::list_profiles(state.tunnels.store())
        .await
        .ok()?
        .into_iter()
        .find(|p| p.id == id)
        .map(|p| p.name)
}

async fn add_user(
    State(state): State<AppState>,
    Path(pid): Path<i64>,
    Json(t): Json<rw::UserInput>,
) -> Response {
    let Some(profile) = profile_name(&state, pid).await else {
        return error(
            StatusCode::NOT_FOUND,
            format!("no road-warrior profile {pid}"),
        );
    };
    match state
        .tunnels
        .change(Kind::Ipsec, "add road-warrior user", |s| async move {
            rw::save_user(&s, &profile, None, &t).await
        })
        .await
    {
        // a generated password is shown once
        Ok((id, pw)) => (
            StatusCode::CREATED,
            Json(json!({ "id": id, "generated_password": pw })),
        )
            .into_response(),
        Err(e) => err(e),
    }
}

async fn user_profile(state: &AppState, uid: i64) -> Option<(String, String)> {
    rw::list_users(state.tunnels.store())
        .await
        .ok()?
        .into_iter()
        .find(|u| u.id == uid)
        .map(|u| (u.profile, u.username))
}

async fn put_user(
    State(state): State<AppState>,
    Path(uid): Path<i64>,
    Json(t): Json<rw::UserInput>,
) -> Response {
    let Some((profile, _)) = user_profile(&state, uid).await else {
        return error(StatusCode::NOT_FOUND, format!("no road-warrior user {uid}"));
    };
    state
        .tunnels
        .change(Kind::Ipsec, "edit road-warrior user", |s| async move {
            rw::save_user(&s, &profile, Some(uid), &t).await
        })
        .await
        .map(|_| Json(json!({ "ok": true })).into_response())
        .unwrap_or_else(err)
}

async fn del_user(State(state): State<AppState>, Path(uid): Path<i64>) -> Response {
    match state
        .tunnels
        .change(Kind::Ipsec, "delete road-warrior user", |s| async move {
            rw::delete_user(&s, uid).await
        })
        .await
    {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => error(StatusCode::NOT_FOUND, format!("no road-warrior user {uid}")),
        Err(e) => err(e),
    }
}

/// A file name that cannot leave its folder or break a header.
fn safe_name(file: &str) -> String {
    file.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn download(content_type: &str, file: &str, body: impl Into<axum::body::Body>) -> Response {
    let safe = safe_name(file);
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body.into(),
    )
        .into_response()
}

/// The road-warrior CA certificate (PEM), or why there is none.
pub async fn ca_file(store: &patronus_config::ConfigStore) -> Result<String, ExportRefused> {
    match rw::ca_pem(store).await {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(refuse(
            StatusCode::NOT_FOUND,
            "no road-warrior CA yet: add a profile first",
        )),
        Err(e) => Err(refuse_err(e)),
    }
}

async fn get_ca(State(state): State<AppState>) -> Response {
    match ca_file(state.tunnels.store()).await {
        Ok(c) => download("application/x-pem-file", "patronus-ipsec-ca.pem", c),
        Err(ExportRefused(code, m)) => error(code, m),
    }
}

#[derive(Debug, Deserialize)]
struct ExportQuery {
    #[serde(default)]
    password: Option<String>,
}

/// A client setup file: what to call it, its type and its bytes.
pub struct Exported {
    pub file: String,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

/// Why an export was refused: the HTTP status the page gets and the text both sides show.
pub struct ExportRefused(pub StatusCode, pub String);

fn refuse(code: StatusCode, m: impl Into<String>) -> ExportRefused {
    ExportRefused(code, m.into())
}

fn refuse_err(e: impl std::fmt::Display) -> ExportRefused {
    let m = e.to_string();
    let code = if m.contains("Invalid") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    ExportRefused(code, m)
}

/// The setup file of road-warrior user `uid` in `format` (`mobileconfig`, `sswan`, `ps1`, `p12`); a
/// certificate profile needs `password` for the PKCS#12 bundle. The route checks who may ask for it.
pub async fn export_file(
    store: &patronus_config::ConfigStore,
    uid: i64,
    format: &str,
    password: Option<&str>,
) -> Result<Exported, ExportRefused> {
    let users = rw::list_users(store).await.map_err(refuse_err)?;
    let Some(user) = users.into_iter().find(|u| u.id == uid) else {
        return Err(refuse(
            StatusCode::NOT_FOUND,
            format!("no road-warrior user {uid}"),
        ));
    };
    let (pname, uname) = (user.profile, user.username);
    let profile = rw::list_profiles(store)
        .await
        .map_err(refuse_err)?
        .into_iter()
        .find(|p| p.name == pname);
    let Some(profile) = profile else {
        return Err(refuse(
            StatusCode::NOT_FOUND,
            format!("no road-warrior profile {pname}"),
        ));
    };
    let ca = match rw::ca_pem(store).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Err(refuse(
                StatusCode::CONFLICT,
                "the IPsec CA does not exist yet (the profile has not been applied)",
            ))
        }
        Err(e) => return Err(refuse_err(e)),
    };
    // certificate profiles ship the user's PKCS#12, protected with `password`
    let pw = password.map(str::trim).filter(|p| !p.is_empty());
    let p12 = if profile.auth == "cert" {
        let Some(pw) = pw else {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "Invalid request: a certificate profile needs ?password= (the PKCS#12 password, 8+ characters)",
            ));
        };
        match rw::client_p12(store, &pname, &uname, pw).await {
            Ok(b) => Some((b, pw.to_string())),
            Err(e) => return Err(refuse_err(e)),
        }
    } else {
        None
    };
    let stem = format!("{pname}-{uname}");
    let file = |ext: &str| safe_name(&format!("{stem}.{ext}"));
    match format {
        "mobileconfig" => rw::mobileconfig(
            &profile,
            &uname,
            &ca,
            p12.as_ref().map(|(b, p)| (b.as_slice(), p.as_str())),
        )
        .map(|x| Exported {
            file: file("mobileconfig"),
            content_type: "application/x-apple-aspen-config",
            body: x.into(),
        })
        .map_err(refuse_err),
        "sswan" => rw::sswan(
            &profile,
            &uname,
            &ca,
            p12.as_ref().map(|(b, _)| b.as_slice()),
        )
        .map(|v| Exported {
            file: file("sswan"),
            content_type: "application/vnd.strongswan.profile",
            body: serde_json::to_string_pretty(&v).unwrap_or_default().into(),
        })
        .map_err(refuse_err),
        "ps1" => Ok(Exported {
            file: file("ps1"),
            content_type: "text/plain; charset=utf-8",
            body: rw::powershell(
                &profile,
                &uname,
                &ca,
                p12.as_ref().map(|(b, p)| (b.as_slice(), p.as_str())),
            )
            .into(),
        }),
        "p12" => match p12 {
            Some((b, _)) => Ok(Exported {
                file: file("p12"),
                content_type: "application/x-pkcs12",
                body: b,
            }),
            None => Err(refuse(
                StatusCode::BAD_REQUEST,
                "Invalid request: only certificate profiles have a client certificate",
            )),
        },
        o => Err(refuse(
            StatusCode::BAD_REQUEST,
            format!("Invalid request: format {o:?} (mobileconfig, sswan, ps1 or p12)"),
        )),
    }
}

async fn export(
    State(state): State<AppState>,
    user: AuthUser,
    Path((uid, format)): Path<(i64, String)>,
    Query(q): Query<ExportQuery>,
) -> Response {
    if !user.session.role.can_modify() {
        return error(
            StatusCode::FORBIDDEN,
            "client setup files carry credentials: operators and admins only",
        );
    }
    match export_file(state.tunnels.store(), uid, &format, q.password.as_deref()).await {
        Ok(x) => download(x.content_type, &x.file, x.body),
        Err(ExportRefused(code, m)) => error(code, m),
    }
}

pub fn router() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/vpn/ipsec/roadwarrior", get(overview))
        .route("/vpn/ipsec/roadwarrior/ca", get(get_ca))
        .route("/vpn/ipsec/roadwarrior/profiles", post(add_profile))
        .route(
            "/vpn/ipsec/roadwarrior/profiles/:id",
            put(put_profile).delete(del_profile),
        )
        .route("/vpn/ipsec/roadwarrior/profiles/:id/users", post(add_user))
        .route(
            "/vpn/ipsec/roadwarrior/users/:id",
            put(put_user).delete(del_user),
        )
        .route(
            "/vpn/ipsec/roadwarrior/export/:user_id/:format",
            get(export),
        )
}
