//! `patronus init`: removed, see `removed.rs`.

use std::path::PathBuf;

pub async fn handle_init(
    _name: String,
    _org: Option<String>,
    _config_path: PathBuf,
) -> anyhow::Result<()> {
    super::removed::removed(
        "init",
        "A router is set up by `patronus-install` (new machine), the first-run wizard on the web page, or `patronus config import FILE`.",
    )
}
