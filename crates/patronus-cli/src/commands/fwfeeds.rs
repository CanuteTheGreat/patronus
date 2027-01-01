//! `patronus firewall wan-guard|hardening|geoip|threat ...`: the Settings, Country lists and Threat
//! feeds of the Firewall page from the command line. Every change goes through
//! `patronus_firewall::feed_admin` (on `RuleAdmin`), the code the web page uses too.

use super::apply::open_store;
use super::fwrules::OUTPUT_JSON;
use crate::areas::firewall::{GeoipCommands, HardeningCommands, ThreatCommands, WanGuardCommands};
use patronus_config::{Applier, ConfigStore, DryGuard};
use patronus_firewall::feed_admin::{HardeningBody, ThreatBody};
use patronus_firewall::rule_admin::RuleAdmin;
use std::path::PathBuf;
use std::sync::Arc;

fn firewall_applier() -> Arc<dyn Applier> {
    Arc::new(DryGuard(Arc::new(patronus_firewall::FirewallApplier)))
}

fn on_off(v: &Option<String>) -> Option<bool> {
    v.as_deref().map(|s| s == "on")
}

fn yes(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn as_json(output: &str) -> bool {
    output == OUTPUT_JSON
}

/// What changed, in words; empty when nothing differs.
fn diff(before: &serde_json::Value, after: &serde_json::Value) -> String {
    super::lanops::changed(before, after)
}

fn report(what: &str, before: &serde_json::Value, after: &serde_json::Value) -> String {
    let c = diff(before, after);
    if c.is_empty() {
        format!("{what}: already like that, nothing changed")
    } else {
        format!("{what} changed: {c}; the firewall reloaded")
    }
}

pub async fn wan_guard(action: WanGuardCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    wan_guard_on(action, &store, firewall_applier().as_ref()).await
}

pub async fn wan_guard_on(
    action: WanGuardCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        WanGuardCommands::Show => {
            let g = admin.wan_guard().await?;
            println!(
                "Block private addresses from the internet: {}",
                yes(g.block_private)
            );
            println!(
                "Block unallocated addresses from the internet: {}",
                yes(g.block_bogons)
            );
            Ok(())
        }
        WanGuardCommands::Set {
            block_private,
            block_bogons,
        } => {
            if block_private.is_none() && block_bogons.is_none() {
                anyhow::bail!("nothing to change: give --block-private and/or --block-bogons");
            }
            let old = admin.wan_guard().await?;
            let new = patronus_firewall::wanguard::WanGuard {
                block_private: on_off(&block_private).unwrap_or(old.block_private),
                block_bogons: on_off(&block_bogons).unwrap_or(old.block_bogons),
            };
            if new == old {
                println!("WAN source guard: already like that, nothing changed");
                return Ok(());
            }
            admin.set_wan_guard(new).await?;
            println!(
                "WAN source guard changed (private {}, unallocated {}) and the firewall reloaded",
                yes(new.block_private),
                yes(new.block_bogons)
            );
            Ok(())
        }
    }
}

pub async fn hardening(action: HardeningCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    hardening_on(action, &store, firewall_applier().as_ref()).await
}

pub async fn hardening_on(
    action: HardeningCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        HardeningCommands::Show => {
            let h = admin.hardening().await?;
            for (k, v) in h.as_object().into_iter().flatten() {
                println!("{:<20} {}", k.replace('_', " "), super::lanops::show(v));
            }
            Ok(())
        }
        HardeningCommands::Set {
            inbound_action,
            synflood,
            synflood_rate,
            synflood_burst,
            mss_clamp,
            drop_ipv4_options,
        } => {
            let body = HardeningBody {
                inbound_action,
                synflood_protect: on_off(&synflood),
                synflood_rate,
                synflood_burst,
                mss_clamp,
                drop_ipv4_options: on_off(&drop_ipv4_options),
            };
            let before = admin.hardening().await?;
            admin.set_hardening(body).await?;
            let after = admin.hardening().await?;
            println!("{}", report("Hardening", &before, &after));
            Ok(())
        }
    }
}

pub async fn geoip(action: GeoipCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    geoip_on(action, &store, firewall_applier().as_ref()).await
}

pub async fn geoip_on(
    action: GeoipCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        GeoipCommands::Show { output } => {
            let o = admin.geoip_overview().await?;
            if as_json(&output) {
                println!("{}", serde_json::to_string_pretty(&o)?);
            } else {
                println!("Database: {}", serde_json::to_string(&o.database)?);
                println!("Default address: {}", o.default_url);
                if o.aliases.is_empty() {
                    println!("No lists made from countries. Add one with `patronus firewall alias add NAME --type geoip --entries CN,RU`.");
                }
                for a in o.aliases {
                    println!(
                        "{:<24} {:<20} {} ranges, {}",
                        a.name,
                        a.countries.join(","),
                        a.ranges,
                        a.status
                    );
                }
            }
            Ok(())
        }
        GeoipCommands::Set {
            db_url,
            refresh_days,
        } => {
            admin.set_geoip_config(&db_url, refresh_days).await?;
            println!(
                "Country database settings saved: {}, renewed every {refresh_days} days",
                if db_url.is_empty() {
                    "built-in address"
                } else {
                    &db_url
                }
            );
            Ok(())
        }
        GeoipCommands::Lookup { ip } => {
            let ip: std::net::IpAddr = ip
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("{ip:?} is not an address (for example 8.8.8.8)"))?;
            match admin.geoip_lookup(ip).await? {
                Some(c) => println!("{ip} is in {c}"),
                None => println!("{ip}: the database does not know this address"),
            }
            Ok(())
        }
    }
}

pub async fn threat(action: ThreatCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    threat_on(action, &store, firewall_applier().as_ref()).await
}

pub async fn threat_on(
    action: ThreatCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        ThreatCommands::List { output } => {
            let o = admin.threat_overview().await?;
            if as_json(&output) {
                println!("{}", serde_json::to_string_pretty(&o)?);
            } else {
                println!(
                    "Entries held: {} of at most {}",
                    o.total_entries, o.max_total
                );
                println!(
                    "{:<16} {:<4} {:<5} {:>8}  STATUS",
                    "ID", "ON", "WAYS", "ENTRIES"
                );
                for f in o.feeds {
                    println!(
                        "{:<16} {:<4} {:<5} {:>8}  {}",
                        f.id,
                        yes(f.enabled),
                        f.direction,
                        f.count,
                        f.status
                    );
                }
            }
            Ok(())
        }
        ThreatCommands::Set {
            id,
            enabled,
            url,
            direction,
            refresh_hours,
            max_entries,
            description,
        } => {
            let before = serde_json::to_value(admin.threat_overview().await?.feeds)?;
            let body = ThreatBody {
                enabled: on_off(&enabled),
                url,
                direction,
                refresh_secs: refresh_hours.map(|h| (h * 3600.0).round().max(1.0) as u64),
                max_entries,
                description,
            };
            admin.set_threat_feed(&id, body).await?;
            let after = serde_json::to_value(admin.threat_overview().await?.feeds)?;
            if before == after {
                println!("Threat feed {id}: already like that, nothing changed");
            } else {
                println!("Threat feed {id} saved and the firewall reloaded; the list is downloaded within a minute by the web service, or with `patronus ipdb update`");
            }
            Ok(())
        }
        ThreatCommands::Delete { id } => {
            admin.delete_threat_feed(&id).await.map_err(|e| {
                if e.to_string().contains("not configured") {
                    anyhow::anyhow!("{e}. See `patronus firewall threat list` for the feeds")
                } else {
                    e
                }
            })?;
            println!("Threat feed {id} removed and the firewall reloaded");
            Ok(())
        }
        ThreatCommands::Budget { max_total } => {
            let before = admin.threat_overview().await?.max_total;
            admin.set_threat_max_total(max_total).await?;
            if before == max_total {
                println!("Threat feed budget: already {max_total}, nothing changed");
            } else {
                println!("Threat feed budget changed: {before} -> {max_total} entries");
            }
            Ok(())
        }
    }
}
