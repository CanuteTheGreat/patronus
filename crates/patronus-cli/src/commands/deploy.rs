//! Deploy command handler: put a configuration file into force.
//!
//! This used to print "Deployment complete!" for any readable YAML and change nothing (audit 2026-12-22). It now does what it says:
//! the file must be a Patronus configuration export; it replaces the configuration and applies it to the system, undone if it does
//! not apply (the same path as `patronus config import`).

use super::apply::{self, ApplyOptions};
use colored::Colorize;
use std::path::PathBuf;

pub async fn handle_deploy(file: PathBuf, db: Option<PathBuf>) -> anyhow::Result<()> {
    println!(
        "{} Deploying configuration from {}...",
        "→".bright_blue(),
        file.display()
    );
    let (_doc, summary) = super::validate::check(&file).await?;
    println!("{} Configuration checked ({summary})", "✓".green());
    apply::import(
        &file,
        true,
        false,
        None,
        ApplyOptions {
            db,
            bootstrap: None,
            phases: None,
            dry_run: false,
        },
    )
    .await?;
    println!(
        "{} Deployment complete: applied to the system",
        "✓".green().bold()
    );
    Ok(())
}
