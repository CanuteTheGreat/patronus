//! `patronus plugin list|install|enable|disable|remove|settings|key`: what the Packages page does with signed
//! plugins, over the functions the page's routes call (`LanManager::plugin_*`, which snapshot, apply, audit
//! and undo a change that cannot be applied). Making bundles and keys is in `plugin.rs`.

use super::{netout, secret, websys};
use crate::areas::plugin::{KeyCommands, PluginCommands, SettingsCommands};
use patronus_network::{plugin_settings::Kind, plugins, supervise::Supervisor};
use serde_json::{json, Map, Value};
use std::path::Path;

pub async fn run(action: PluginCommands, db: Option<&Path>) -> anyhow::Result<()> {
    let st = websys::open(db).await?;
    let lan = &st.lan;
    match action {
        PluginCommands::List { output } => {
            let store = lan.plugin_store();
            let list = plugins::list(&store, &Supervisor::detect())
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let keys = plugins::trusted_keys(&store)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if netout::is_json(&output) {
                let keys: Vec<Value> = keys
                    .iter()
                    .map(|(id, p)| json!({"key_id": id, "public_key": p}))
                    .collect();
                print!(
                    "{}",
                    netout::to_text(&json!({"plugins": list, "keys": keys}))?
                );
            } else {
                if list.is_empty() {
                    println!("No plugin is installed. `patronus plugin install` adds one.");
                }
                for p in &list {
                    println!(
                        "{:<20} {:<10} {}{}  {}",
                        p["name"].as_str().unwrap_or(""),
                        p["version"].as_str().unwrap_or(""),
                        if p["enabled"] == true { "on " } else { "off" },
                        if p["running"] == true { " running" } else { "" },
                        p["description"].as_str().unwrap_or("")
                    );
                }
                for (id, _) in &keys {
                    println!("trusted key {id}");
                }
            }
        }
        PluginCommands::Install { bundle } => {
            let text = std::fs::read_to_string(&bundle)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", bundle.display()))?;
            let (m, updated) = lan.plugin_install(&text).await?;
            println!(
                "{} {} {}",
                if updated { "Updated" } else { "Installed" },
                m.name,
                m.version
            );
        }
        PluginCommands::Enable { name } => {
            if !lan.plugin_enable(&name, true).await? {
                anyhow::bail!("no such plugin");
            }
            println!("{name} is on");
        }
        PluginCommands::Disable { name } => {
            if !lan.plugin_enable(&name, false).await? {
                anyhow::bail!("no such plugin");
            }
            println!("{name} is off");
        }
        PluginCommands::Remove { name } => {
            if !lan.plugin_remove(&name).await? {
                anyhow::bail!("no such plugin");
            }
            println!("Removed {name}");
        }
        PluginCommands::Settings { action } => match action {
            SettingsCommands::Show { name, output } => {
                let v = lan
                    .plugin_settings(&name)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no such plugin"))?;
                if netout::is_json(&output) {
                    print!("{}", netout::to_text(&json!({ "settings": v }))?);
                } else if v.is_empty() {
                    println!("{name} has no settings.");
                } else {
                    for s in &v {
                        let shown = if s["secret"] == true {
                            if s["is_set"] == true {
                                "(set)".to_string()
                            } else {
                                "(not set)".to_string()
                            }
                        } else {
                            s["value"].to_string().trim_matches('"').to_string()
                        };
                        println!(
                            "{:<22} {:<10} {}  {}",
                            s["key"].as_str().unwrap_or(""),
                            s["type"].as_str().unwrap_or(""),
                            shown,
                            s["label"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            SettingsCommands::Set {
                name,
                set,
                set_file,
                clear,
            } => {
                let schema = lan
                    .plugin_settings(&name)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no such plugin"))?;
                let mut values = Map::new();
                for kv in &set {
                    let (k, raw) = kv.split_once('=').ok_or_else(|| {
                        anyhow::anyhow!("Invalid setting {kv:?}: write KEY=VALUE")
                    })?;
                    values.insert(k.to_string(), typed(&schema, k, raw)?);
                }
                for kf in &set_file {
                    let (k, f) = kf
                        .split_once('=')
                        .ok_or_else(|| anyhow::anyhow!("Invalid setting {kf:?}: write KEY=FILE"))?;
                    let raw = secret::read_secret(k, Some(Path::new(f)), false)?;
                    values.insert(k.to_string(), typed(&schema, k, &raw)?);
                }
                if values.is_empty() && clear.is_empty() {
                    anyhow::bail!("nothing to change: give --set KEY=VALUE, --set-file KEY=FILE or --clear KEY");
                }
                if !lan.plugin_settings_save(&name, &values, &clear).await? {
                    anyhow::bail!("no such plugin");
                }
                println!("Saved. The plugin was restarted with the new settings.");
            }
        },
        PluginCommands::Key { action } => match action {
            KeyCommands::Add { label, public } => {
                let key = std::fs::read_to_string(&public)
                    .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", public.display()))?;
                let id = lan.plugin_key_add(&label, key.trim()).await?;
                println!("Trusted key {id} ({label})");
            }
            KeyCommands::Delete { id } => {
                if !lan.plugin_key_delete(&id).await? {
                    anyhow::bail!("no such key");
                }
                println!("Key {id} is no longer trusted");
            }
        },
        // made without a store: see plugin.rs
        PluginCommands::Keygen { .. }
        | PluginCommands::Pack { .. }
        | PluginCommands::Verify { .. } => {
            unreachable!("handled in areas/plugin.rs")
        }
    }
    Ok(())
}

/// The value the plugin's schema wants for `key`, from the text given.
fn typed(schema: &[Value], key: &str, raw: &str) -> anyhow::Result<Value> {
    let Some(s) = schema.iter().find(|s| s["key"] == key) else {
        // unknown keys are refused by the save with the page's words
        return Ok(json!(raw));
    };
    let kind: Kind = serde_json::from_value(s["type"].clone()).unwrap_or(Kind::String);
    let item: Kind = serde_json::from_value(s["item"].clone()).unwrap_or(Kind::String);
    let one = |k: Kind, t: &str| -> anyhow::Result<Value> {
        let bad = |what: &str| anyhow::anyhow!("Invalid value for {key}: {t:?} is not {what}");
        Ok(match k {
            Kind::Bool => match t.to_ascii_lowercase().as_str() {
                "true" | "on" | "yes" | "1" => json!(true),
                "false" | "off" | "no" | "0" => json!(false),
                _ => return Err(bad("true or false")),
            },
            Kind::Int | Kind::Port => {
                json!(t.trim().parse::<i64>().map_err(|_| bad("a whole number"))?)
            }
            _ => json!(t),
        })
    };
    if kind == Kind::List {
        let items: Vec<&str> = raw
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .collect();
        return Ok(Value::Array(
            items
                .into_iter()
                .map(|t| one(item, t))
                .collect::<anyhow::Result<_>>()?,
        ));
    }
    one(kind, raw)
}
