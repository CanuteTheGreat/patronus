//! The state the commands of the System, backup, VPN and package pages work through: the same managers
//! (`patronus_web::state`) the pages use, over the opened store, so a change from a shell has the same
//! checks and the same effect as one from the page. Only in builds that contain the web part.

use patronus_web::state::AppState;
use std::path::Path;
use std::sync::Arc;

/// Open the store (waiting for a busy one, like every command) and build the page's state over it.
pub async fn open(db: Option<&Path>) -> anyhow::Result<AppState> {
    let store = Arc::new(super::apply::open_store(db).await?);
    patronus_web::state::for_cli(store).await
}
