//! Lane stub: this file belongs to one lane only (see docs/design/ui2-lanes.md). It is empty until that lane
//! lands. Add the lane's v2 routes in `routes()` and its page scripts in `ASSETS`
//! (files under crates/patronus-web/ui2/js/<lane-prefix>-*.js); never edit another lane's file or `lanes/mod.rs`.
use crate::state::AppState;
use crate::ui2::assets::Asset;
use axum::Router;

pub const ASSETS: &[Asset] = &[];

pub fn routes() -> Router<AppState> {
    Router::new()
}
