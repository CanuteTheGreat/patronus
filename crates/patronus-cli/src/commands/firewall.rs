//! `patronus firewall apply|flush|rule|nat` (`rule` and `nat` are in `fwrules.rs`)
//!
//! `apply` is `patronus apply --phase firewall`: it loads every filter and
//! NAT rule from the config store and loads them as one atomic nftables
//! transaction (it used to build an empty in-memory `RuleManager`, so the
//! boot unit always applied a ruleset with no user rules at all).
//! `flush` removes the Patronus table.

use crate::areas::firewall::FirewallCommands;
use colored::Colorize;
use patronus_config::applier::Phase;
use std::path::PathBuf;

use super::apply::{self, ApplyOptions};

pub async fn handle_firewall_command(
    action: FirewallCommands,
    db: Option<PathBuf>,
) -> anyhow::Result<()> {
    match action {
        FirewallCommands::Apply { bootstrap, dry_run } => {
            apply::run(ApplyOptions {
                db,
                bootstrap,
                phases: Some(vec![Phase::Firewall]),
                dry_run,
            })
            .await
        }
        FirewallCommands::Rule { action } => super::fwrules::rule(action, db).await,
        FirewallCommands::Nat { action } => super::fwrules::nat(action, db).await,
        FirewallCommands::Alias { action } => super::fwlists::alias(action, db).await,
        FirewallCommands::Schedule { action } => super::fwlists::schedule(action, db).await,
        FirewallCommands::Group { action } => super::fwlists::group(action, db).await,
        FirewallCommands::WanGuard { action } => super::fwfeeds::wan_guard(action, db).await,
        FirewallCommands::Hardening { action } => super::fwfeeds::hardening(action, db).await,
        FirewallCommands::Geoip { action } => super::fwfeeds::geoip(action, db).await,
        FirewallCommands::Threat { action } => super::fwfeeds::threat(action, db).await,
        FirewallCommands::MgmtOnly { action } => super::fwlists::mgmt_only(action, db).await,
        FirewallCommands::Flush => {
            let was_loaded = patronus_firewall::FirewallApplier::ruleset_loaded();
            apply::flush_firewall().await?;
            if patronus_firewall::FirewallApplier::ruleset_loaded() {
                anyhow::bail!("the Patronus firewall rules are still loaded after the flush");
            }
            if was_loaded {
                println!("{} Firewall rules flushed", "✓".green());
            } else {
                println!("No Patronus firewall rules were loaded: nothing to flush");
            }
            Ok(())
        }
    }
}
