//! `patronus firewall apply|flush`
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
