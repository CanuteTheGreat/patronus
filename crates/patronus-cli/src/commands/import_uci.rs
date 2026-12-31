//! `patronus import uci`: the OpenWrt import is `patronus_import::import_uci`; the command only
//! says where the store is.

use std::path::PathBuf;

pub async fn run(
    db: Option<PathBuf>,
    input: Option<PathBuf>,
    ssh: Option<String>,
    dry_run: bool,
    maps: Vec<String>,
    ddns_disabled: bool,
) -> anyhow::Result<()> {
    patronus_import::import_uci::run(
        || super::apply::open_store(db.as_deref()),
        input,
        ssh,
        dry_run,
        maps,
        ddns_disabled,
    )
    .await
}
