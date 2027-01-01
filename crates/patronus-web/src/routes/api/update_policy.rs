//! Update track and update policy (System > Updates): `GET/PUT /api/system/updates/settings`.
//!
//! The two settings of the owner's design, shown next to what is really available for this machine
//! (the synced overlay on the standard tier, the cached signed index on the embedded tier), what is
//! installed and what the last run did. Saving needs an admin, is logged ("update-settings") and is
//! undone when Portage's configuration cannot be written. Saving a window or a policy never changes
//! the track; a track that is not available is refused.
//!
//! The same module renders what the rest of the update code needs: [`portage_settings`] merges the
//! track (as the channel) and the policy (as the Portage masks) into the channel settings that travel with
//! the check and apply jobs, `manual: true` for a button press so the policy masks lift for that run.

use crate::auth::AdminUser;
use crate::state::AppState;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use patronus_config::update_policy::{self as up, ConfigInput};
use patronus_config::updates;
use patronus_config::ConfigStore;
use patronus_network::update_view;
use serde::Deserialize;
use serde_json::{json, Value};

fn error(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

pub use patronus_network::update_view::portage_settings;

/// Re-render the Portage masks for the stored policy (after a manual run has ended, after a start).
pub async fn render_masks(state: &AppState) {
    if !patronus_network::sysops::has_portage() {
        return;
    }
    let s = portage_settings(state.lan.store(), false).await;
    if let Err(e) = state
        .system
        .system_op("update_channel_apply", json!({ "channel_settings": s }))
        .await
    {
        tracing::warn!("update policy masks not re-rendered: {e}");
    }
}

/// After a manual check/apply job: wait until it ends, then put the policy masks back.
pub fn rerender_after_job(state: AppState) {
    tokio::spawn(async move {
        // the job runs detached; give it a moment to be recorded, then poll its state
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        for _ in 0..(6 * 3600 / 5) {
            let running = state
                .system
                .system_op("update_status", Value::Null)
                .await
                .map(|v| v["job"]["state"] == "running")
                .unwrap_or(false);
            if !running {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        render_masks(&state).await;
    });
}

fn local_clock() -> (u32, String) {
    use chrono::Timelike;
    let n = chrono::Local::now();
    (n.hour() * 60 + n.minute(), n.format("%Y-%m-%d").to_string())
}

/// The whole picture, for the page and the console.
pub async fn current_view(store: &ConfigStore) -> Value {
    let cfg = up::load(store).await;
    let status = up::load_status(store).await;
    let repo = updates::resolve(Some(store)).await.repo_location;
    let m = update_view::machine();
    let (index, index_err) = match update_view::load_index(&m.tier, std::path::Path::new(&repo)) {
        Ok(i) => (i, None),
        Err(e) => (None, Some(e)),
    };
    let (now_min, today) = local_clock();
    let mut v = update_view::view(
        &cfg,
        &status,
        update_view::installed().as_ref(),
        index.as_ref(),
        index_err.as_deref(),
        &m,
        now_min,
        &today,
    );
    v["portage"] = json!(patronus_network::sysops::has_portage());
    v["packages"] = update_view::packages_view(&m);
    v
}

/// GET /api/system/updates/settings
pub async fn get_settings(State(state): State<AppState>) -> Response {
    Json(current_view(state.lan.store()).await).into_response()
}

#[derive(Deserialize, Default)]
pub struct Put {
    #[serde(default)]
    track: Option<String>,
    /// `policy` (Patronus) or `updates` (the Horcrux spelling)
    #[serde(default, alias = "policy")]
    updates: Option<String>,
    #[serde(default)]
    window_start: Option<String>,
    #[serde(default)]
    window_end: Option<String>,
    #[serde(default)]
    restart_in_window: Option<bool>,
}

/// PUT /api/system/updates/settings (admins): absent = unchanged.
pub async fn put_settings(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(i): Json<Put>,
) -> Response {
    let store = state.lan.store();
    let cur = up::load(store).await;
    let input = ConfigInput {
        track: i.track.clone(),
        policy: i.updates.clone(),
        window_start: i.window_start.clone(),
        window_end: i.window_end.clone(),
        restart_in_window: i.restart_in_window,
        ..Default::default()
    };
    let _ = store
        .snapshot(&admin.session.username, "before change update settings")
        .await;
    let before = match update_view::change_settings(store, input).await {
        Ok(b) => b,
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("Invalid") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return error(code, msg);
        }
    };
    if patronus_network::sysops::has_portage() {
        let s = portage_settings(store, false).await;
        if let Err(e) = state
            .system
            .system_op("update_channel_apply", json!({ "channel_settings": s }))
            .await
        {
            if let Err(re) = up::restore(store, &before).await {
                tracing::error!("could not undo the update settings: {re}");
            }
            return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    }
    let now = up::load(store).await;
    let _ = store
        .audit(
            &admin.session.username,
            "update",
            "update-settings",
            None,
            &json!({
                "track": now.track.as_str(), "policy": now.policy.as_str(),
                "window": format!("{}-{}", now.window_start, now.window_end),
                "restart_in_window": now.restart_in_window,
                "was": { "track": cur.track.as_str(), "policy": cur.policy.as_str() },
            }),
        )
        .await;
    let mut v = current_view(store).await;
    v["ok"] = json!(true);
    Json(v).into_response()
}

/// GET /api/system/updates/policy -> {"track","updates","window_start","window_end","restart_in_window"}
/// (the names Horcrux uses too; PUT takes the same fields, admins only).
pub async fn get_policy(State(state): State<AppState>) -> Response {
    let c = up::load(state.lan.store()).await;
    Json(json!({
        "track": c.track.as_str(),
        "updates": c.policy.as_str(),
        "window_start": c.window_start,
        "window_end": c.window_end,
        "restart_in_window": c.restart_in_window,
    }))
    .into_response()
}

pub fn router() -> Router<AppState> {
    Router::new()
        // the page reads and writes the full picture here
        .route(
            "/system/updates/settings",
            get(get_settings).put(put_settings),
        )
        .route("/system/updates/policy", get(get_policy).put(put_settings))
        // the shared status shape (NAMES.md) plus what the page needs
        .route("/system/updates/status", get(get_settings))
}
