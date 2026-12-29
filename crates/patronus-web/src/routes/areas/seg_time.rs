// area-cfg: feature = "segmentation"
//! `seg_time` routes: registered by build.rs.

use axum::Router;
use crate::routes::api;
use crate::state::AppState;

pub fn pages() -> Router<AppState> {
    api::seg_time::pages()
}

pub fn api() -> Router<AppState> {
    api::seg_time::router()
}
