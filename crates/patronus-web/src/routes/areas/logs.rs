//! `logs` routes: registered by build.rs.

use axum::Router;
use crate::routes::api;
use crate::state::AppState;

pub fn pages() -> Router<AppState> {
    api::logs::pages()
}

pub fn api() -> Router<AppState> {
    api::logs::router()
}
