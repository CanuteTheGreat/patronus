//! `update_policy` routes: registered by build.rs.

use axum::Router;
use crate::routes::api;
use crate::state::AppState;

pub fn api() -> Router<AppState> {
    api::update_policy::router()
}
