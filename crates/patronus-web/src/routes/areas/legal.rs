//! `legal` routes: registered by build.rs.

use axum::Router;
use crate::state::AppState;

pub fn pages() -> Router<AppState> {
    crate::routes::legal::pages()
}
