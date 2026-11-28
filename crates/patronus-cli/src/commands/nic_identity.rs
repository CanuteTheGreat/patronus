//! `patronus nic-identity`: device names pinned to the NICs' permanent MACs.
//!
//! * `restore --boot` runs from the boot unit before the network is configured
//!   (`patronus-nic-names.service`, and the OpenRC `patronus-firewall` start): every pinned NIC
//!   gets its pinned name back, new NICs are recorded, the report is kept for the UI.
//! * `status` shows pins, the NICs present, the live check and the last boot report.
//! * `pin NAME [--replace]` / `unpin NAME` record or drop a pin by hand.

use super::apply::{console_notice, open_store};
use colored::Colorize;
use patronus_config::nic_identity;
use patronus_network::nic_names;
use std::path::PathBuf;

/// `patronus nic-identity restore [--boot]`. A store that cannot be opened is reported and
/// skipped (the boot apply that follows handles it); a failed rename exits 1 after putting the
/// names back.
pub async fn restore(db: Option<PathBuf>, boot: bool) -> anyhow::Result<()> {
    let store = match open_store(db.as_deref()).await {
        Ok(s) => s,
        Err(e) => {
            println!("{} NIC identity: {e}; names left as they are", "!".yellow());
            return Ok(());
        }
    };
    let rep = nic_names::restore(&store, boot)
        .await
        .map_err(|e| anyhow::anyhow!("NIC identity: {e}"));
    store.close().await;
    let rep = rep?;
    for l in rep.lines() {
        println!("{} {l}", "•".cyan());
        if boot {
            console_notice(&l);
        }
    }
    if rep.renames.is_empty() && rep.error.is_none() {
        println!(
            "{} NIC identity: every pinned NIC has its name",
            "✓".green()
        );
    }
    if let Some(e) = rep.error {
        anyhow::bail!("NIC identity: {e}");
    }
    Ok(())
}

/// `patronus nic-identity status [--json]`
pub async fn status(db: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let e = |e: patronus_core::Error| anyhow::anyhow!("{e}");
    let pins = store.nic_pins().await.map_err(e)?;
    let present = nic_names::observe_live();
    let check = nic_names::check_live(&store).await.map_err(e)?;
    let boot = store.nic_boot_report().await.map_err(e)?;
    store.close().await;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "pins": pins, "present": present, "check": check, "boot_report": boot,
            }))?
        );
        return Ok(());
    }
    println!("{}", "Pinned names".bold());
    for p in &pins {
        let now = present
            .iter()
            .find(|o| o.hw_mac.as_deref() == Some(p.hw_mac.as_str()))
            .map(|o| o.name.as_str())
            .unwrap_or("(not present)");
        println!(
            "  {:<15} {}  {:<28} {:<9} now {now}",
            p.name,
            p.hw_mac,
            p.bus_hint.as_deref().unwrap_or("-"),
            p.source
        );
    }
    println!("{}", "NICs present".bold());
    for o in present.iter().filter(|o| o.physical) {
        println!(
            "  {:<15} {}  {}",
            o.name,
            o.hw_mac.as_deref().unwrap_or("(no permanent MAC)"),
            o.bus_hint.as_deref().unwrap_or("-")
        );
    }
    if let Some(b) = boot {
        let when = chrono::DateTime::from_timestamp(b.checked_at, 0)
            .map(|t| t.to_rfc3339())
            .unwrap_or_default();
        println!("{} ({when})", "Last boot".bold());
        for l in b.lines() {
            println!("  {l}");
        }
    }
    println!("{}", "Now".bold());
    if check.warnings.is_empty() {
        println!(
            "  {} every configured port is on its pinned NIC",
            "✓".green()
        );
    }
    for w in &check.warnings {
        println!("  {} {}", "!".yellow(), w.message);
    }
    Ok(())
}

/// `patronus nic-identity pin NAME [--replace]`
pub async fn pin(db: Option<PathBuf>, name: String, replace: bool) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let r =
        nic_identity::pin_live(&store, &name, &nic_names::observe_live(), "manual", replace).await;
    if let Ok(p) = &r {
        let _ = store
            .audit(
                "cli",
                "pin",
                "nic_pins",
                Some(&name),
                &serde_json::to_value(p).unwrap_or_default(),
            )
            .await;
    }
    store.close().await;
    let p = r.map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "{} {} pinned to permanent MAC {}",
        "✓".green(),
        p.name,
        p.hw_mac
    );
    Ok(())
}

/// `patronus nic-identity unpin NAME`
pub async fn unpin(db: Option<PathBuf>, name: String) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let r = store.remove_nic_pin(&name).await;
    if matches!(r, Ok(true)) {
        let _ = store
            .audit(
                "cli",
                "unpin",
                "nic_pins",
                Some(&name),
                &serde_json::json!({}),
            )
            .await;
    }
    store.close().await;
    match r.map_err(|e| anyhow::anyhow!("{e}"))? {
        true => println!("{} {name} is no longer pinned", "✓".green()),
        false => anyhow::bail!("{name} is not pinned"),
    }
    Ok(())
}
