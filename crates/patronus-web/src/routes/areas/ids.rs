// area-cfg: feature = "intrusion-detection"
//! `ids` routes: registered by build.rs.

use axum::Router;
use crate::routes::api;
use crate::state::AppState;

pub fn pages() -> Router<AppState> {
    api::ids::pages()
}

pub fn api() -> Router<AppState> {
    api::ids::router()
}
