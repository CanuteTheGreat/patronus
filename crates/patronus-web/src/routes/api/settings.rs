//! Settings kept in the database, with who/when/old value and a way back.
//!
//! * `GET  /api/system/settings`                 every registered setting: value, default, source, last change
//! * `GET  /api/system/settings/:key/history`    the changes of one setting, newest first
//! * `PUT  /api/system/settings/:key`            `{ "value": "..." }` (administrators)
//! * `POST /api/system/settings/:key/revert`     `{ "id": N }`: put the key back to what it was before change N
//!
//! `web.*` and `update.*` have their own endpoints (`/api/system/web`, `/api/system/updates/channel`: they check the
//! whole combination and move the anti-lockout rule), so here they are listed with their history but not edited.
//! Every change takes a configuration snapshot first and writes an audit entry; `auth.*` takes effect at once.

use crate::auth::AdminUser;
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use patronus_config::settings::{self, ACTOR};
use serde::Deserialize;
use serde_json::json;

fn error(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

/// Settings this endpoint may change (the others have their own endpoint).
pub fn editable_here(key: &str) -> bool {
    key.starts_with("auth.") || key == "ui.default"
}

/// Why a change of a setting was refused (the page shows the text; the command line prints the same).
pub enum Refused {
    /// no such setting
    NotFound(String),
    /// not changed here, or a value the setting does not take
    Invalid(String),
    Failed(String),
}

impl Refused {
    pub fn text(&self) -> &str {
        match self {
            Refused::NotFound(m) | Refused::Invalid(m) | Refused::Failed(m) => m,
        }
    }
    fn response(&self) -> Response {
        let code = match self {
            Refused::NotFound(_) => StatusCode::NOT_FOUND,
            Refused::Invalid(_) => StatusCode::BAD_REQUEST,
            Refused::Failed(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        error(code, self.text().to_string())
    }
}

fn refused(e: patronus_core::Error) -> Refused {
    let m = e.to_string();
    if m.contains("Invalid") {
        Refused::Invalid(m)
    } else {
        Refused::Failed(m)
    }
}

async fn check_key(key: &str) -> Result<(), Refused> {
    if settings::def(key).is_none() {
        return Err(Refused::NotFound(format!("no setting {key}")));
    }
    if !editable_here(key) {
        return Err(Refused::Invalid(format!(
            "Invalid request: {key} is changed on the System page (/api/system/web or /api/system/updates/channel)"
        )));
    }
    Ok(())
}

/// Change a setting as `user`: a snapshot first, the value, an audit entry. Returns the value now stored.
/// (`PUT /api/system/settings/:key` and `patronus system setting set`.)
pub async fn change(
    store: &patronus_config::ConfigStore,
    user: &str,
    key: &str,
    value: &str,
) -> Result<String, Refused> {
    check_key(key).await?;
    let _ = store
        .snapshot(user, &format!("before change setting {key}"))
        .await;
    let v = ACTOR
        .scope(user.to_string(), store.set_setting(key, value))
        .await
        .map_err(refused)?;
    audit(store, user, "update", key, &v).await;
    Ok(v)
}

/// Put a setting back to what it was before change `id`. Returns the value now stored.
pub async fn revert_to(
    store: &patronus_config::ConfigStore,
    user: &str,
    key: &str,
    id: i64,
) -> Result<String, Refused> {
    check_key(key).await?;
    let _ = store
        .snapshot(user, &format!("before revert setting {key}"))
        .await;
    let v = ACTOR
        .scope(user.to_string(), store.revert_setting(key, id))
        .await
        .map_err(refused)?;
    audit(store, user, "revert", key, &v).await;
    Ok(v)
}

async fn audit(
    store: &patronus_config::ConfigStore,
    user: &str,
    what: &str,
    key: &str,
    value: &str,
) {
    let _ = store
        .audit(
            user,
            what,
            "setting",
            Some(key),
            &json!({ "key": key, "value": value }),
        )
        .await;
}

pub async fn list(State(state): State<AppState>) -> Response {
    match state.config_store.list_settings().await {
        Ok(v) => {
            let rows: Vec<_> = v
                .into_iter()
                .map(|s| {
                    let e = editable_here(s.key);
                    let mut j = serde_json::to_value(&s).unwrap_or_default();
                    j["editable_here"] = json!(e);
                    j
                })
                .collect();
            Json(json!({ "settings": rows })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn history(State(state): State<AppState>, Path(key): Path<String>) -> Response {
    if settings::def(&key).is_none() {
        return error(StatusCode::NOT_FOUND, format!("no setting {key}"));
    }
    match state.config_store.setting_history(&key, 50).await {
        Ok(h) => Json(json!({ "key": key, "history": h })).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct PutBody {
    pub value: String,
}

#[derive(Deserialize)]
pub struct RevertBody {
    pub id: i64,
}

async fn applied(state: &AppState, key: &str, value: &str) -> Response {
    if key.starts_with("auth.") {
        state.auth.syslogin.reload(Some(&state.config_store)).await;
    }
    Json(json!({ "ok": true, "key": key, "value": value })).into_response()
}

pub async fn put(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(key): Path<String>,
    Json(b): Json<PutBody>,
) -> Response {
    match change(&state.config_store, &admin.session.username, &key, &b.value).await {
        Ok(v) => applied(&state, &key, &v).await,
        Err(r) => r.response(),
    }
}

pub async fn revert(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(key): Path<String>,
    Json(b): Json<RevertBody>,
) -> Response {
    match revert_to(&state.config_store, &admin.session.username, &key, b.id).await {
        Ok(v) => applied(&state, &key, &v).await,
        Err(r) => r.response(),
    }
}
