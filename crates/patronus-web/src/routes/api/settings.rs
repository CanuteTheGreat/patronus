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
fn editable_here(key: &str) -> bool {
    key.starts_with("auth.") || key == "ui.default"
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

fn fail(e: patronus_core::Error) -> Response {
    let m = e.to_string();
    let code = if m.contains("Invalid") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    error(code, m)
}

async fn applied(
    state: &AppState,
    admin: &AdminUser,
    key: &str,
    what: &str,
    value: &str,
) -> Response {
    if key.starts_with("auth.") {
        state.auth.syslogin.reload(Some(&state.config_store)).await;
    }
    let _ = state
        .config_store
        .audit(
            &admin.session.username,
            what,
            "setting",
            Some(key),
            &json!({ "key": key, "value": value }),
        )
        .await;
    Json(json!({ "ok": true, "key": key, "value": value })).into_response()
}

pub async fn put(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(key): Path<String>,
    Json(b): Json<PutBody>,
) -> Response {
    if settings::def(&key).is_none() {
        return error(StatusCode::NOT_FOUND, format!("no setting {key}"));
    }
    if !editable_here(&key) {
        return error(
            StatusCode::BAD_REQUEST,
            format!("Invalid request: {key} is changed on the System page (/api/system/web or /api/system/updates/channel)"),
        );
    }
    let store = &state.config_store;
    let _ = store
        .snapshot(
            &admin.session.username,
            &format!("before change setting {key}"),
        )
        .await;
    let user = admin.session.username.clone();
    match ACTOR.scope(user, store.set_setting(&key, &b.value)).await {
        Ok(v) => applied(&state, &admin, &key, "update", &v).await,
        Err(e) => fail(e),
    }
}

pub async fn revert(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(key): Path<String>,
    Json(b): Json<RevertBody>,
) -> Response {
    if settings::def(&key).is_none() {
        return error(StatusCode::NOT_FOUND, format!("no setting {key}"));
    }
    if !editable_here(&key) {
        return error(
            StatusCode::BAD_REQUEST,
            format!("Invalid request: {key} is changed on the System page (/api/system/web or /api/system/updates/channel)"),
        );
    }
    let store = &state.config_store;
    let _ = store
        .snapshot(
            &admin.session.username,
            &format!("before revert setting {key}"),
        )
        .await;
    let user = admin.session.username.clone();
    match ACTOR.scope(user, store.revert_setting(&key, b.id)).await {
        Ok(v) => applied(&state, &admin, &key, "revert", &v).await,
        Err(e) => fail(e),
    }
}
