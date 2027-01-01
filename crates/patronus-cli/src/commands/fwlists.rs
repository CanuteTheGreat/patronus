//! `patronus firewall alias|schedule|group|mgmt-only ...`: the Lists, Schedules and Interface groups
//! of the Firewall page, and its management-network switch, from the command line.
//!
//! No logic of its own: every change goes through `patronus_firewall::list_admin` (on
//! `RuleAdmin`), the code the web page uses too: the checks, the stored copy, config history, the
//! load into the kernel and the undo when the load fails. A command that changes something says
//! what it changed; a repeat that would change nothing says so.

use super::apply::open_store;
use super::fwrules::OUTPUT_JSON;
use crate::areas::firewall::{
    AliasAdd, AliasCommands, GroupCommands, MgmtOnlyCommands, ScheduleAdd, ScheduleCommands,
};
use patronus_config::{Applier, ConfigStore, DryGuard};
use patronus_firewall::list_admin::{AliasBody, ScheduleBody};
use patronus_firewall::rule_admin::RuleAdmin;
use std::path::PathBuf;
use std::sync::Arc;

fn firewall_applier() -> Arc<dyn Applier> {
    Arc::new(DryGuard(Arc::new(patronus_firewall::FirewallApplier)))
}

fn dash(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

/// Say what to do next when an error does not.
fn explain(e: anyhow::Error, what: &str) -> anyhow::Error {
    let m = e.to_string();
    if m.to_ascii_lowercase().contains("not found") {
        anyhow::anyhow!("{m}. See `patronus firewall {what} list` for the names")
    } else if m.starts_with("failed to apply") {
        anyhow::anyhow!("{m}. Nothing was changed: what was stored before is back")
    } else {
        e
    }
}

fn as_json(output: &str) -> bool {
    output == OUTPUT_JSON
}

pub async fn alias(action: AliasCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    if let AliasCommands::Refresh { names, output } = action {
        return super::opsweb::alias_refresh(db.as_deref(), names, &output).await;
    }
    let store = open_store(db.as_deref()).await?;
    alias_on(action, &store, firewall_applier().as_ref()).await
}

fn alias_body(a: &AliasAdd, name: Option<String>) -> AliasBody {
    let source = a.url.as_ref().map(|u| {
        let mut s = patronus_firewall::aliases::AliasSource::new("url");
        s.url = Some(u.clone());
        if let Some(h) = a.refresh_hours {
            s.refresh_secs = (h * 3600.0).round().max(1.0) as u64;
        }
        s
    });
    AliasBody {
        name,
        alias_type: a.alias_type.clone(),
        entries: a.entries.clone(),
        description: a.description.clone(),
        source,
    }
}

/// The command over a given store and applier (the tests give them a fake one).
pub async fn alias_on(
    action: AliasCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        AliasCommands::List { output } => {
            let all = admin.list_alias_objects().await?;
            if as_json(&output) {
                println!("{}", serde_json::to_string_pretty(&all)?);
            } else if all.is_empty() {
                println!("No lists yet. Add one with `patronus firewall alias add`.");
            } else {
                println!(
                    "{:<24} {:<10} {:>7}  DESCRIPTION",
                    "NAME", "TYPE", "ENTRIES"
                );
                for a in all {
                    let t = match &a.source {
                        Some(s) => s.kind.clone(),
                        None => patronus_firewall::aliases::kind_str(a.kind).to_string(),
                    };
                    println!(
                        "{:<24} {:<10} {:>7}  {}",
                        a.name,
                        t,
                        a.entries.len(),
                        dash(a.description.as_deref().unwrap_or(""))
                    );
                }
            }
            Ok(())
        }
        AliasCommands::Show { name, output } => {
            let all = admin.list_alias_objects().await?;
            let Some(a) = all.into_iter().find(|a| a.name == name) else {
                anyhow::bail!(
                    "list {name} not found. See `patronus firewall alias list` for the names"
                );
            };
            if as_json(&output) {
                println!("{}", serde_json::to_string_pretty(&a)?);
            } else {
                println!("Name:        {}", a.name);
                println!(
                    "Type:        {}",
                    patronus_firewall::aliases::kind_str(a.kind)
                );
                println!(
                    "Description: {}",
                    dash(a.description.as_deref().unwrap_or(""))
                );
                if let Some(s) = &a.source {
                    println!(
                        "Filled from: {} {}",
                        s.kind,
                        s.url.clone().unwrap_or_default()
                    );
                    println!(
                        "Last fetch:  {}",
                        s.last_status
                            .clone()
                            .unwrap_or_else(|| "not fetched yet".into())
                    );
                }
                println!("Entries ({}):", a.entries.len());
                for e in &a.entries {
                    println!("  {e}");
                }
            }
            Ok(())
        }
        AliasCommands::Add(a) => {
            admin
                .create_alias(alias_body(&a, Some(a.name.clone())))
                .await
                .map_err(|e| explain(e, "alias"))?;
            println!(
                "List {} added ({}) and the firewall reloaded",
                a.name, a.alias_type
            );
            Ok(())
        }
        AliasCommands::Edit(a) => {
            let before = admin.list_alias_objects().await?;
            let Some(old) = before.iter().find(|x| x.name == a.name) else {
                anyhow::bail!(
                    "list {} not found. See `patronus firewall alias list` for the names",
                    a.name
                );
            };
            let mut body = alias_body(&a, None);
            // an edit without --entries keeps what is there
            if a.entries.is_empty() && old.source.is_none() {
                body.entries = old.entries.clone();
            }
            if a.description.is_none() {
                body.description = old.description.clone();
            }
            let live = admin
                .update_alias(&a.name, body)
                .await
                .map_err(|e| explain(e, "alias"))?;
            let after = admin.list_alias_objects().await?;
            if before == after {
                println!("List {}: already like that, nothing changed", a.name);
            } else if live {
                println!(
                    "List {} changed and swapped into the running firewall",
                    a.name
                );
            } else {
                println!("List {} changed and the firewall reloaded", a.name);
            }
            Ok(())
        }
        #[cfg(any(feature = "web", feature = "web-multicall"))]
        AliasCommands::Refresh { .. } => unreachable!("handled in alias()"),
        AliasCommands::Delete { name } => {
            admin
                .delete_alias(&name)
                .await
                .map_err(|e| explain(e, "alias"))?;
            println!("List {name} deleted and the firewall reloaded");
            Ok(())
        }
    }
}

pub async fn schedule(action: ScheduleCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    schedule_on(action, &store, firewall_applier().as_ref()).await
}

fn schedule_body(a: &ScheduleAdd) -> ScheduleBody {
    ScheduleBody {
        days: a.days.clone(),
        start: a.start.clone(),
        end: a.end.clone(),
        description: a.description.clone(),
    }
}

pub async fn schedule_on(
    action: ScheduleCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        ScheduleCommands::List { output } => {
            let now = patronus_firewall::schedule::now();
            let all = admin.list_schedule_objects().await?;
            if as_json(&output) {
                let v: Vec<_> = all
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "name": s.name, "days": s.days, "start": s.start, "end": s.end,
                            "description": s.description, "on_now": s.is_active_at(now),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if all.is_empty() {
                println!("No schedules yet. Add one with `patronus firewall schedule add`.");
            } else {
                println!("{:<24} {:<24} {:<13} ON NOW", "NAME", "DAYS", "TIME");
                for s in all {
                    println!(
                        "{:<24} {:<24} {:<13} {}",
                        s.name,
                        s.days.join(","),
                        format!("{}-{}", s.start, s.end),
                        if s.is_active_at(now) { "yes" } else { "no" }
                    );
                }
            }
            Ok(())
        }
        ScheduleCommands::Add(a) => {
            admin
                .save_schedule(&a.name, schedule_body(&a), true)
                .await
                .map_err(|e| explain(e, "schedule"))?;
            println!("Schedule {} added and the firewall reloaded", a.name);
            Ok(())
        }
        ScheduleCommands::Edit(a) => {
            let before = admin.list_schedule_objects().await?;
            admin
                .save_schedule(&a.name, schedule_body(&a), false)
                .await
                .map_err(|e| explain(e, "schedule"))?;
            if before == admin.list_schedule_objects().await? {
                println!("Schedule {}: already like that, nothing changed", a.name);
            } else {
                println!("Schedule {} changed and the firewall reloaded", a.name);
            }
            Ok(())
        }
        ScheduleCommands::Delete { name } => {
            admin
                .delete_schedule(&name)
                .await
                .map_err(|e| explain(e, "schedule"))?;
            println!("Schedule {name} deleted");
            Ok(())
        }
    }
}

pub async fn group(action: GroupCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    group_on(action, &store, firewall_applier().as_ref()).await
}

pub async fn group_on(
    action: GroupCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        GroupCommands::List { output } => {
            let all = admin.list_groups().await?;
            if as_json(&output) {
                println!("{}", serde_json::to_string_pretty(&all)?);
            } else if all.is_empty() {
                println!("No groups yet. Add one with `patronus firewall group add`.");
            } else {
                let join = |v: &serde_json::Value| -> String {
                    v.as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default()
                };
                println!(
                    "{:<20} {:<28} {:<24} USED BY",
                    "NAME", "MEMBERS", "PORTS NOW"
                );
                for g in all {
                    println!(
                        "{:<20} {:<28} {:<24} {}",
                        g["name"].as_str().unwrap_or(""),
                        dash(&join(&g["members"])),
                        dash(&join(&g["devices"])),
                        dash(&join(&g["used_by"]))
                    );
                }
            }
            Ok(())
        }
        GroupCommands::Add(a) => {
            admin
                .save_group(&a.name, a.description.clone(), a.members.clone(), true)
                .await
                .map_err(|e| explain(e, "group"))?;
            println!("Group {} added and the firewall reloaded", a.name);
            Ok(())
        }
        GroupCommands::Edit(a) => {
            let before = admin.list_groups().await?;
            admin
                .save_group(&a.name, a.description.clone(), a.members.clone(), false)
                .await
                .map_err(|e| explain(e, "group"))?;
            if before == admin.list_groups().await? {
                println!("Group {}: already like that, nothing changed", a.name);
            } else {
                println!("Group {} changed and the firewall reloaded", a.name);
            }
            Ok(())
        }
        GroupCommands::Delete { name } => {
            admin
                .delete_group(&name)
                .await
                .map_err(|e| explain(e, "group"))?;
            println!("Group {name} deleted and the firewall reloaded");
            Ok(())
        }
    }
}

pub async fn mgmt_only(action: MgmtOnlyCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    mgmt_only_on(action, &store, firewall_applier().as_ref()).await
}

pub async fn mgmt_only_on(
    action: MgmtOnlyCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        MgmtOnlyCommands::Show => {
            println!(
                "Management network only: {}",
                if admin.mgmt_only().await { "on" } else { "off" }
            );
            Ok(())
        }
        MgmtOnlyCommands::Set { state } => {
            let on = state == "on";
            if admin.mgmt_only().await == on {
                println!("Management network only is already {state}: nothing changed");
                return Ok(());
            }
            admin.set_mgmt_only(on).await?;
            println!("Management network only is now {state} and the firewall reloaded");
            Ok(())
        }
    }
}
