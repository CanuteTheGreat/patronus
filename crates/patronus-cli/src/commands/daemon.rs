//! `patronus daemon`: removed, see `removed.rs`.

use std::path::PathBuf;

pub async fn handle_daemon(_bind: String, _config_path: PathBuf) -> anyhow::Result<()> {
    super::removed::removed(
        "daemon",
        "It started nothing. The web page is the service `patronus-web`; the service that applies changes is `patronus applyd`.",
    )
}
