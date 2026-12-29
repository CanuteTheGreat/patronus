// area-cfg: all(feature = "dns", feature = "segmentation")
//! `seg_dns` routes: registered by build.rs.

use axum::Router;
use crate::routes::api;
use crate::state::AppState;

pub fn pages() -> Router<AppState> {
    api::seg_dns::pages()
}

pub fn api() -> Router<AppState> {
    api::seg_dns::router()
}
