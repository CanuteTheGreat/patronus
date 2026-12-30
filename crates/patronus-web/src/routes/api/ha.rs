//! High availability API and page (lane G): `/api/ha`, `/ha`.
//!
//! Virtual IPs (VRRP failover via keepalived, or plain aliases), the node's
//! priority/peer, connection-state sync (conntrackd) and maintenance mode.
//! Every change goes store -> applier (keepalived/conntrackd through
//! `patronus applyd`) -> firewall (VRRP/sync ports) and is undone when the
//! applier refuses it. Compiled with `USE=ha`; without it the page says so.

use crate::state::AppState;
#[cfg(feature = "ha")]
use axum::response::{Html, IntoResponse};
// only the feature-gated module uses these (the router image builds without `ha`)
#[cfg(feature = "ha")]
use axum::{http::StatusCode, response::Response, Json};
#[cfg(feature = "ha")]
use serde_json::json;

#[cfg(feature = "ha")]
mod built {
    use super::*;
    use crate::auth::AuthUser;
    use askama::Template;
    use axum::extract::{Path, State};
    use patronus_network::ha;

    fn err(e: anyhow::Error) -> Response {
        let msg = e.to_string();
        let code = if msg.contains("Invalid") {
            StatusCode::BAD_REQUEST
        } else if msg.contains("no virtual IP") {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        (code, Json(json!({ "error": msg }))).into_response()
    }

    #[derive(Template)]
    #[template(path = "ha.html")]
    pub struct HaTemplate {
        pub page: &'static str,
        pub can_modify: bool,
    }

    pub async fn page(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        uri: axum::http::Uri,
        me: AuthUser,
    ) -> Response {
        if crate::ui2::wants(&state, &headers, &uri, Some(&me.session)).await {
            return axum::response::Redirect::to("/system/ha").into_response();
        }
        match (HaTemplate {
            page: "ha",
            can_modify: me.session.role.can_modify(),
        })
        .render()
        {
            Ok(h) => Html(patronus_core::buildinfo::fill_markers(&h)).into_response(),
            Err(e) => {
                tracing::error!("render ha: {e}");
                (StatusCode::INTERNAL_SERVER_ERROR, "Failed to render page").into_response()
            }
        }
    }

    /// The firewall carries the VRRP / state-sync rules: re-render it.
    async fn firewall(state: &AppState) -> Option<Response> {
        state.firewall.apply_rules().await.err().map(|e| {
            err(anyhow::anyhow!(
                "the HA configuration was applied but the firewall could not be updated: {e}"
            ))
        })
    }

    /// GET /api/ha -- settings (the VRRP password only for admins), virtual
    /// IPs, live status.
    async fn overview(State(state): State<AppState>, me: AuthUser) -> Response {
        match state.lan.ha_overview().await {
            Ok(mut v) => {
                if !me.session.role.is_admin() {
                    v["settings"]["password"] = json!("");
                }
                Json(v).into_response()
            }
            Err(e) => err(e),
        }
    }

    /// PUT /api/ha/settings
    async fn put_settings(
        State(state): State<AppState>,
        Json(i): Json<ha::SettingsInput>,
    ) -> Response {
        let store = &state.config_store;
        let before = ha::settings(store).await.map(|s| s.standby).ok();
        // open the ports first: a VRRP advert must not be dropped while keepalived starts
        let r = state.lan.save_ha_settings(i).await;
        if let Err(e) = r {
            return err(e);
        }
        // entering or leaving passive standby: forwarding and every held subsystem follow at once
        let after = ha::settings(store).await.map(|s| s.standby).ok();
        if before != after {
            if let Err(msg) = state.system.apply_standby_change(store).await {
                if let Some(old) = before {
                    let back = ha::SettingsInput {
                        standby: Some(old),
                        ..Default::default()
                    };
                    let _ = ha::save_settings(store, &back).await;
                    let _ = state.system.apply_standby_change(store).await;
                }
                return err(anyhow::anyhow!("HA standby mode was not changed: {msg}"));
            }
        }
        if let Some(r) = firewall(&state).await {
            return r;
        }
        Json(json!({"ok": true})).into_response()
    }

    #[derive(serde::Deserialize)]
    struct Maintenance {
        enabled: bool,
        /// skip the peer check and the wait for the hand-over
        #[serde(default)]
        force: bool,
    }

    /// POST /api/ha/maintenance {"enabled": bool, "force": bool} -- check the peer, advertise the
    /// lowest priority and WAIT until the peer carries every virtual IP (refused with the reasons
    /// when the peer is not healthy, unless `force`); `enabled: false` gives the addresses back and
    /// waits for the node to be healthy again.
    async fn maintenance(
        State(state): State<AppState>,
        _admin: crate::auth::AdminUser,
        Json(m): Json<Maintenance>,
    ) -> Response {
        let r = if m.enabled {
            crate::state::ha_maint::enter(&state, m.force, false, "manual").await
        } else {
            crate::state::ha_maint::leave(&state, "manual").await
        };
        match r {
            Ok(o) => Json(
                json!({"ok": true, "maintenance": o.maintenance, "confirmed": o.confirmed,
                                 "waited_secs": o.waited_secs, "message": o.message}),
            )
            .into_response(),
            Err(e) => err(e),
        }
    }

    /// GET /api/ha/maintenance -- progress of the hand-over (the HA page banner polls it).
    async fn maintenance_progress() -> Response {
        Json(crate::state::ha_maint::progress()).into_response()
    }

    #[derive(serde::Deserialize)]
    #[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
    enum PairAction {
        Offer,
        Update,
        Disable,
        Join { code: String },
    }

    async fn pair(
        State(state): State<AppState>,
        _admin: crate::auth::AdminUser,
        Json(action): Json<PairAction>,
    ) -> Response {
        use crate::state::ha_pair;
        let result = match action {
            // A task of its own: a browser that leaves the page must not cancel a switch-off half way.
            PairAction::Disable => {
                let task = state.clone();
                tokio::spawn(async move { ha_pair::disable(&task).await })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("switch-off task failed: {e}")))
            }
            PairAction::Update => ha_pair::rolling::start(state),
            PairAction::Offer => ha_pair::offer(state).await,
            PairAction::Join { code } => ha_pair::join(&state, &code).await,
        };
        let mut response = match result {
            Ok(body) => Json(body).into_response(),
            Err(e) => (StatusCode::CONFLICT, Json(json!({"error":e.to_string()}))).into_response(),
        };
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        response
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MemberAction {
        action: String,
    }

    async fn member(
        State(state): State<AppState>,
        principal: Option<axum::Extension<crate::apikeys::ApiKeyPrincipal>>,
        Json(request): Json<MemberAction>,
    ) -> Response {
        use crate::state::ha_pair::rolling;
        let Some(axum::Extension(crate::apikeys::ApiKeyPrincipal(key))) = principal else {
            return StatusCode::FORBIDDEN.into_response();
        };
        if key.scope != "operator" || rolling::paired(&state).await.ok() != Some(key.id) {
            return StatusCode::FORBIDDEN.into_response();
        }
        match rolling::member(&state, &request.action).await {
            Ok(body) => Json(body).into_response(),
            Err(e) => (StatusCode::CONFLICT, Json(json!({"error":e.to_string()}))).into_response(),
        }
    }

    /// GET /api/ha/sync -- configuration sync: settings (the API key is never returned), the
    /// sections, the last pushes / receives and this node's own TLS pin.
    async fn sync_overview(State(state): State<AppState>) -> Response {
        use patronus_config::hasync::SECTIONS;
        use patronus_network::ha_sync;
        let store = &state.config_store;
        let (s, hs, st) = match (
            ha_sync::sync_settings(store).await,
            ha::settings(store).await,
            ha_sync::status(store).await,
        ) {
            (Ok(a), Ok(b), Ok(c)) => (a, b, c),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return err(anyhow::anyhow!("{e}")),
        };
        Json(json!({
            "settings": s,
            "paired": s.v2 && (s.push || s.accept) && crate::state::ha_pair::rolling::paired(&state).await.is_ok(),
            "pair_status": crate::state::ha_pair::status(),
            "api_key_set": !s.api_key.is_empty(),
            "peer_base": ha_sync::peer_base(&s, hs.peer.as_deref()),
            "sections": SECTIONS.iter().map(|x| json!({
                "name": x.name, "label": x.label, "enabled": s.sections.iter().any(|n| n == x.name)
            })).collect::<Vec<_>>(),
            "status": st,
            "v2": ha_sync::v2_status(store).await.ok(),
            "own_pin": crate::state::ha_sync::own_pin(&state).await,
        }))
        .into_response()
    }

    /// GET /api/ha/sync/selftest -- this node's last self-test report, what it holds (generation, hash) and the
    /// schema window it reads. The source reads it with its operator key.
    async fn sync_selftest(State(state): State<AppState>) -> Response {
        use patronus_config::hasync_v2;
        match patronus_network::ha_sync::v2_status(&state.config_store).await {
            Ok(mut v) => {
                v["schema"] = serde_json::json!({"oldest": hasync_v2::SCHEMA_OLDEST, "newest": hasync_v2::SCHEMA});
                v["version"] = serde_json::json!(env!("CARGO_PKG_VERSION"));
                Json(v).into_response()
            }
            Err(e) => err(anyhow::anyhow!("{e}")),
        }
    }

    /// POST /api/ha/sync/selftest (admins) -- run the self-test now.
    async fn sync_selftest_run(
        State(state): State<AppState>,
        _admin: crate::auth::AdminUser,
    ) -> Response {
        match crate::state::ha_sync::selftest_now(&state.config_store, "manual").await {
            Ok(t) => Json(t).into_response(),
            Err(e) => err(e),
        }
    }

    /// PUT /api/ha/sync/settings (admins; the API key is write-only)
    async fn sync_put(
        State(state): State<AppState>,
        _admin: crate::auth::AdminUser,
        Json(i): Json<patronus_network::ha_sync::SyncInput>,
    ) -> Response {
        match patronus_network::ha_sync::save_sync_settings(&state.config_store, &i).await {
            Ok(_) => Json(json!({"ok": true})).into_response(),
            Err(e) => err(anyhow::anyhow!("{e}")),
        }
    }

    /// POST /api/ha/sync/push (admins) -- push now, even when nothing changed.
    async fn sync_push(State(state): State<AppState>, _admin: crate::auth::AdminUser) -> Response {
        match crate::state::ha_sync::push(&state, true).await {
            Ok(p) => Json(
                json!({"ok": true, "message": p.message, "sections": p.sections, "hash": p.hash}),
            )
            .into_response(),
            Err(e) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
                .into_response(),
        }
    }

    /// POST /api/ha/sync/receive -- the peer pushes its configuration (operator API key; only on
    /// a node that accepts it). The answer says whether it was applied, and why not.
    async fn sync_receive(
        State(state): State<AppState>,
        me: AuthUser,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        if !me.session.role.can_modify() {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"ok": false, "error": "this key may not change the configuration"})),
            )
                .into_response();
        }
        match crate::state::ha_sync::receive(&state, &body).await {
            Ok(m) => {
                // v2: the answer carries what this node now holds and its self-test, so the source
                // shows "in sync at generation N" without a second request
                let store = &state.config_store;
                Json(json!({
                    "ok": true,
                    "message": m,
                    "applied": patronus_network::ha_sync::applied(store).await.ok().flatten(),
                    "selftest": patronus_network::ha_sync::last_selftest(store).await.ok().flatten(),
                }))
                .into_response()
            }
            Err(e) => {
                // a refusal that is part of the protocol (schema window, older generation, missing role)
                if let Some(r) = e.downcast_ref::<crate::state::ha_sync::SyncRefusal>() {
                    let st = StatusCode::from_u16(r.status).unwrap_or(StatusCode::CONFLICT);
                    return (st, Json(r.body.clone())).into_response();
                }
                let m = e.to_string();
                let code = if m.contains("does not accept") || m.contains("itself a sync source") {
                    StatusCode::FORBIDDEN
                } else if m.contains("Invalid") {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::UNPROCESSABLE_ENTITY
                };
                (code, Json(json!({"ok": false, "error": m}))).into_response()
            }
        }
    }

    /// GET /api/ha/sync/history
    async fn sync_history(State(state): State<AppState>) -> Response {
        match patronus_network::ha_sync::history(&state.config_store, 200).await {
            Ok(h) => Json(h).into_response(),
            Err(e) => err(anyhow::anyhow!("{e}")),
        }
    }

    /// GET /api/ha/update-mark -- what this node tells its peer about its automatic updates
    /// (version, state, since when healthy; written by `patronus autoupdate run`). The peer reads it
    /// with an operator API key to decide the order of the pair; it holds no secret.
    async fn update_mark(State(state): State<AppState>) -> Response {
        let raw = state
            .config_store
            .load_system_config(patronus_network::autoupdate::K_HA_MARK)
            .await
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
        match raw {
            Some(m) => Json(json!({ "mark": m })).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(
                    json!({"ok": false, "error": "this node has not published an update mark yet"}),
                ),
            )
                .into_response(),
        }
    }

    /// POST /api/ha/vips
    async fn add_vip(State(state): State<AppState>, Json(i): Json<ha::VipInput>) -> Response {
        match state.lan.save_vip(None, i).await {
            Ok(id) => {
                if let Some(r) = firewall(&state).await {
                    return r;
                }
                (StatusCode::CREATED, Json(json!({"id": id}))).into_response()
            }
            Err(e) => err(e),
        }
    }

    /// PUT /api/ha/vips/:id
    async fn put_vip(
        State(state): State<AppState>,
        Path(id): Path<i64>,
        Json(i): Json<ha::VipInput>,
    ) -> Response {
        match state.lan.save_vip(Some(id), i).await {
            Ok(_) => {
                if let Some(r) = firewall(&state).await {
                    return r;
                }
                Json(json!({"ok": true})).into_response()
            }
            Err(e) => err(e),
        }
    }

    /// DELETE /api/ha/vips/:id
    async fn del_vip(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
        match state.lan.delete_vip(id).await {
            Ok(()) => {
                if let Some(r) = firewall(&state).await {
                    return r;
                }
                Json(json!({"ok": true})).into_response()
            }
            Err(e) => err(e),
        }
    }

    pub fn router() -> axum::Router<AppState> {
        use axum::routing::{get, post, put};
        axum::Router::new()
            .route("/ha", get(overview))
            .route("/ha/member", post(member))
            .route("/ha/pair", post(pair))
            .route("/ha/settings", put(put_settings))
            .route(
                "/ha/maintenance",
                post(maintenance).get(maintenance_progress),
            )
            .route("/ha/sync", get(sync_overview))
            .route("/ha/sync/settings", put(sync_put))
            .route("/ha/sync/push", post(sync_push))
            .route(
                "/ha/sync/receive",
                post(sync_receive).layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)),
            )
            .route("/ha/sync/history", get(sync_history))
            .route(
                "/ha/sync/selftest",
                get(sync_selftest).post(sync_selftest_run),
            )
            .route("/ha/update-mark", get(update_mark))
            .route("/ha/vips", post(add_vip))
            .route("/ha/vips/:id", put(put_vip).delete(del_vip))
    }
}

pub fn router() -> axum::Router<AppState> {
    #[cfg(feature = "ha")]
    {
        built::router()
    }
    #[cfg(not(feature = "ha"))]
    {
        axum::Router::new()
    }
}

/// The `/ha` page.
pub fn pages() -> axum::Router<AppState> {
    use axum::routing::get;
    #[cfg(feature = "ha")]
    let h = get(built::page);
    #[cfg(not(feature = "ha"))]
    let h = get(|| async {
        crate::routes::pages::not_in_build(
            axum::http::StatusCode::NOT_IMPLEMENTED,
            "High availability",
            "High availability",
            "",
            "ha",
        )
    });
    axum::Router::new().route("/ha", h)
}
