//! `patronus site`: removed, see `removed.rs`.

use crate::areas::site::SiteCommands;
use std::path::PathBuf;

pub async fn handle_site_command(
    _action: SiteCommands,
    _config_path: PathBuf,
) -> anyhow::Result<()> {
    super::removed::removed(
        "site",
        "Sites of an SD-WAN are created and edited on the Sites page of the SD-WAN dashboard.",
    )
}
