//! The redesigned web UI ("UI v2"), behind the Cargo feature `ui-v2` and the runtime switch.
//!
//! Structure (every lane owns whole files, see docs/design/ui2-lanes.md):
//! * `switch`  - who sees v2: `?ui=2`, per-user setting, `[web] ui = "v2"`; off = the old UI, untouched.
//! * `menu/*`  - the menu, one file per rail section (the lane that owns the section edits only its file).
//! * `shell`   - the page frame (top bar, rail, side list, bottom bar) and `shell::page()` for lanes.
//! * `assets`  - kit.css / kit.js / page scripts, compiled in, served with an ETag.
//! * `core`    - lane A pages: login, first run, setup wizard, overview, error and empty pages.
//! * `lanes/*` - one stub file per lane B..F: its routes and its page scripts.
//!
//! Embedded tiers build without the feature and keep the old UI; `try_render` is then a constant `None`.

#[cfg(feature = "ui-v2")]
mod assets;
#[cfg(feature = "ui-v2")]
pub mod core;
#[cfg(feature = "ui-v2")]
pub mod lanes;
#[cfg(feature = "ui-v2")]
pub mod menu;
#[cfg(feature = "ui-v2")]
pub mod shell;
#[cfg(feature = "ui-v2")]
pub mod switch;
#[cfg(all(test, feature = "ui-v2"))]
mod tests;

use crate::state::AppState;
use axum::response::Response;
use axum::Router;

/// Which top-level page the caller wants drawn in v2.
pub enum Kind {
    Login,
    FirstRun(crate::syslogin::FirstRunWindow),
    Setup { ap_mode: bool, can_modify: bool },
    Overview,
    NotFound,
}

/// `Some(response)` when this request is for the v2 UI and v2 draws this page; `None` = the caller serves
/// the old page exactly as before (switch off, feature not built, or the page has no v2 version yet).
#[cfg(feature = "ui-v2")]
pub async fn try_render(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    session: Option<&crate::auth::Session>,
    kind: Kind,
) -> Option<Response> {
    let v2 = switch::wants_v2(state, headers, uri, session.map(|s| s.username.as_str())).await;
    if !v2 {
        return None;
    }
    let mut r = core::render(state, headers, session, kind).await;
    switch::persist_query_choice(state, uri, session.map(|s| s.username.as_str()), &mut r).await;
    Some(r)
}

#[cfg(not(feature = "ui-v2"))]
pub async fn try_render(
    _state: &AppState,
    _headers: &axum::http::HeaderMap,
    _uri: &axum::http::Uri,
    _session: Option<&crate::auth::Session>,
    _kind: Kind,
) -> Option<Response> {
    None
}

/// For a lane's page handler: does this request want the new UI? Always false when `ui-v2` is not built.
/// Pattern: `if ui2::wants(&state, &headers, &uri, Some(&session)).await { return ui2::shell::page(&ctx, page) }`
/// at the top of the old handler, so the old page is served unchanged when the answer is no.
#[cfg(feature = "ui-v2")]
pub async fn wants(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    session: Option<&crate::auth::Session>,
) -> bool {
    switch::wants_v2(state, headers, uri, session.map(|s| s.username.as_str())).await
}

#[cfg(not(feature = "ui-v2"))]
pub async fn wants(
    _state: &AppState,
    _headers: &axum::http::HeaderMap,
    _uri: &axum::http::Uri,
    _session: Option<&crate::auth::Session>,
) -> bool {
    false
}

/// Routes of the v2 UI (assets, `/api/v1/ui/*`, lane pages). Public asset paths are listed in `is_public_path`.
#[cfg(feature = "ui-v2")]
pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(assets::routes())
        .merge(core::routes())
        .merge(lanes::routes())
}
#[cfg(not(feature = "ui-v2"))]
pub fn routes() -> Router<AppState> {
    Router::new()
}

/// Paths served without a session: the compiled-in assets only (no data).
pub fn is_public_path(path: &str) -> bool {
    cfg!(feature = "ui-v2") && path.starts_with("/ui2/a/")
}

/// Is v2 compiled into this build?
pub const BUILT: bool = cfg!(feature = "ui-v2");
