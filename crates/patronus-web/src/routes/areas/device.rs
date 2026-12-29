//! `device` routes: registered by build.rs.

use axum::Router;
use crate::routes::api;
use crate::state::AppState;

pub fn pages() -> Router<AppState> {
    api::device::pages()
}

pub fn api() -> Router<AppState> {
    api::device::router()
}
