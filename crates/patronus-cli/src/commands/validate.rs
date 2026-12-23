//! Validate command handler: is this file a Patronus configuration export that would import?

use colored::Colorize;
use patronus_config::ConfigStore;
use std::fs;
use std::path::{Path, PathBuf};

/// Read `file` and check it is a Patronus configuration export (`patronus config export`): JSON with a `tables` object
/// that imports into an empty scratch store (known tables, valid columns). Returns the document and a one-line summary.
/// A file of another kind is refused with what it looks like and where it should go instead; nothing is ever written.
pub async fn check(file: &Path) -> anyhow::Result<(serde_json::Value, String)> {
    let content =
        fs::read_to_string(file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    let head = content.trim_start();
    if head.starts_with('<') {
        anyhow::bail!(
            "{} is an XML file (a pfSense or OPNsense config.xml?). Patronus cannot import it. A Patronus backup is the JSON file \
             `patronus config export` writes; an OpenWrt backup goes through `patronus import-uci`",
            file.display()
        );
    }
    let doc: serde_json::Value = serde_json::from_str(head).map_err(|_| {
        anyhow::anyhow!(
            "{} is not a Patronus configuration export (it is not JSON). Write one with `patronus config export`",
            file.display()
        )
    })?;
    let Some(tables) = doc.get("tables").and_then(|t| t.as_object()) else {
        anyhow::bail!(
            "{} is JSON but not a Patronus configuration export (it has no \"tables\"). Write one with `patronus config export`",
            file.display()
        );
    };
    let scratch = ConfigStore::open_in_memory()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    scratch
        .import_json(&doc)
        .await
        .map_err(|e| anyhow::anyhow!("{} would not import: {e}", file.display()))?;
    let rows: usize = tables
        .values()
        .filter_map(|t| t.as_array())
        .map(|a| a.len())
        .sum();
    let summary = format!("{} tables, {rows} rows", tables.len());
    Ok((doc, summary))
}

pub async fn handle_validate(file: PathBuf) -> anyhow::Result<()> {
    let (_doc, summary) = check(&file).await?;
    println!(
        "{} {} is a valid Patronus configuration export ({summary})",
        "✓".green().bold(),
        file.display()
    );
    Ok(())
}
