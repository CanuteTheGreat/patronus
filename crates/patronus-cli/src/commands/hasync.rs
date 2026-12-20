//! `patronus ha-sync`: set up and drive HA configuration sync (and the passive standby mode)
//! headless, as root, without a web login (docs/HA-MAINTENANCE.md "Configuration sync").
//!
//! Every write goes through the same typed settings functions as the API
//! (`patronus_network::ha_sync::save_sync_settings`, `ha::save_settings`: validation, the same
//! refusals), the operator key is created by the web crate's own `ApiKeyStore`, and `push-now`
//! runs the very code the web pusher runs (`patronus_web::state::ha_sync::push_store`).

use super::apply::{open_store, registry};
use anyhow::{anyhow, bail, Context};
use clap::Subcommand;
use patronus_config::ConfigStore;
use patronus_network::{ha, ha_standby, ha_sync};
use patronus_web::state::ha_sync as web_sync;
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Subcommand, Debug)]
pub enum HaSyncCommands {
    /// Settings (without the key), this node's TLS pin, last push/receive and the standby mode
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Target side: accept pushed configuration on|off
    Accept {
        /// on or off
        state: String,
    },
    /// Member service policy: passive, vrrp or off
    Standby {
        /// passive, vrrp or off
        mode: String,
    },
    /// Create an OPERATOR API key for the peer; the token is printed once, alone, on stdout
    MakeKey {
        #[arg(long, default_value = "ha-sync")]
        name: String,
    },
    /// Source side: the peer's URL, TLS pin and (from stdin, never argv) API key
    Peer {
        #[arg(long)]
        url: String,
        #[arg(long)]
        pin: String,
        /// read the API key from stdin
        #[arg(long)]
        key_stdin: bool,
    },
    /// Source side: push configuration to the peer on|off
    Push {
        /// on or off
        state: String,
    },
    /// Push once now through the code the web pusher uses
    PushNow {
        /// print the sections and hash that would be sent, send nothing
        #[arg(long)]
        dry_run: bool,
    },
}

pub fn on_off(s: &str) -> anyhow::Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "yes" | "true" | "1" => Ok(true),
        "off" | "no" | "false" | "0" => Ok(false),
        other => bail!("{other:?}: on or off"),
    }
}

pub fn standby_mode(s: &str) -> anyhow::Result<&'static str> {
    match s.trim() {
        "vrrp" => Ok(ha_standby::VRRP),
        "passive" => Ok(ha_standby::PASSIVE),
        "off" => Ok(ha_standby::OFF),
        other => bail!("{other:?}: passive, vrrp or off"),
    }
}

/// The API key from stdin: one line, nothing else.
pub fn key_from(r: &mut impl Read) -> anyhow::Result<String> {
    let mut s = String::new();
    r.read_to_string(&mut s).context("reading the key")?;
    let k = s.trim().to_string();
    if k.is_empty() || k.contains(char::is_whitespace) {
        bail!("the API key on stdin must be a single token");
    }
    Ok(k)
}

fn e<T: std::fmt::Display>(x: T) -> anyhow::Error {
    anyhow!("{x}")
}

/// Apply what a standby change needs: the sysctls (forwarding) and every held subsystem.
async fn apply_standby(store: &ConfigStore) -> anyhow::Result<()> {
    let reg = registry();
    let mut names = vec!["sysctl"];
    names.extend(ha_standby::HELD.iter().copied());
    for n in names {
        if let Some(a) = reg.by_name(n) {
            a.apply(store).await.map_err(|x| anyhow!("{n}: {x}"))?;
        }
    }
    Ok(())
}

pub async fn run(action: HaSyncCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    match action {
        HaSyncCommands::Status { json } => {
            let s = ha_sync::sync_settings(&store).await.map_err(e)?;
            let hs = ha::settings(&store).await.map_err(e)?;
            let st = ha_sync::status(&store).await.map_err(e)?;
            let pin = web_sync::own_pin_store(&store).await;
            let owner = patronus_network::ha_standby::owns_vips(
                &store,
                &patronus_network::lan::LanEnv::system(),
            )
            .await;
            let doc = json!({
                "vrrp_enabled": hs.enabled,
                "owns_vips": owner,
                "standby": hs.standby,
                "sync": s,
                "has_api_key": !s.api_key.is_empty(),
                "own_pin": pin,
                "status": st,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!("VRRP enabled: {}  owns VIPs: {}", hs.enabled, owner);
                println!("standby:      {}", hs.standby);
                println!("push (source): {}", if s.push { "on" } else { "off" });
                println!("accept (target): {}", if s.accept { "on" } else { "off" });
                println!("peer url:     {}", s.peer_url.as_deref().unwrap_or("-"));
                println!("peer pin:     {}", s.peer_pin.as_deref().unwrap_or("-"));
                println!("api key set:  {}", !s.api_key.is_empty());
                println!("sections:     {}", s.sections.join(", "));
                println!("own pin:      {}", pin.as_deref().unwrap_or("-"));
                for k in ["last_push", "last_receive"] {
                    let r = &st[k];
                    if r.is_null() {
                        println!("{k}: none");
                    } else {
                        println!(
                            "{k}: ok={} {} {}",
                            r["ok"],
                            r["ts"],
                            r["message"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }
        HaSyncCommands::Accept { state } => {
            let v = on_off(&state)?;
            ha_sync::save_sync_settings(
                &store,
                &ha_sync::SyncInput {
                    accept: Some(v),
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            println!(
                "configuration sync accept: {}",
                if v { "on" } else { "off" }
            );
        }
        HaSyncCommands::Standby { mode } => {
            let m = standby_mode(&mode)?;
            ha::save_settings(
                &store,
                &ha::SettingsInput {
                    standby: Some(m.to_string()),
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            apply_standby(&store).await?;
            println!("HA standby: {m}");
        }
        HaSyncCommands::MakeKey { name } => {
            let keys =
                patronus_web::apikeys::ApiKeyStore::new(Arc::new(open_store(db.as_deref()).await?));
            let (key, token) = keys.create(&name, "operator", None, "cli").await?;
            let _ = store
                .audit("cli", "create", "api_key", Some(&key.name), &json!(null))
                .await;
            println!("{token}");
        }
        HaSyncCommands::Peer {
            url,
            pin,
            key_stdin,
        } => {
            let key = if key_stdin {
                Some(key_from(&mut std::io::stdin())?)
            } else {
                None
            };
            ha_sync::save_sync_settings(
                &store,
                &ha_sync::SyncInput {
                    peer_url: Some(url),
                    peer_pin: Some(pin),
                    api_key: key,
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            println!("peer saved");
        }
        HaSyncCommands::Push { state } => {
            let v = on_off(&state)?;
            ha_sync::save_sync_settings(
                &store,
                &ha_sync::SyncInput {
                    push: Some(v),
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            println!("configuration sync push: {}", if v { "on" } else { "off" });
        }
        HaSyncCommands::PushNow { dry_run } => {
            if dry_run {
                let p = web_sync::plan_store(&store).await?;
                println!("peer:     {}", p.peer);
                println!("sections: {}", p.sections.join(","));
                println!("hash:     {}", p.hash);
                println!("peer already has it: {}", p.already_pushed);
            } else {
                let p = web_sync::push_store(&store, true).await?;
                println!(
                    "pushed {} ({}): {}",
                    p.sections.join(","),
                    p.hash,
                    p.message
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct W {
        #[command(subcommand)]
        c: HaSyncCommands,
    }

    fn parse(a: &[&str]) -> Result<HaSyncCommands, clap::Error> {
        W::try_parse_from(std::iter::once("ha-sync").chain(a.iter().copied())).map(|w| w.c)
    }

    #[test]
    fn arguments() {
        assert!(matches!(
            parse(&["status", "--json"]).unwrap(),
            HaSyncCommands::Status { json: true }
        ));
        match parse(&["make-key"]).unwrap() {
            HaSyncCommands::MakeKey { name } => assert_eq!(name, "ha-sync"),
            _ => panic!(),
        }
        match parse(&[
            "peer",
            "--url",
            "https://10.0.0.2",
            "--pin",
            "sha256//x=",
            "--key-stdin",
        ])
        .unwrap()
        {
            HaSyncCommands::Peer {
                url,
                pin,
                key_stdin,
            } => {
                assert_eq!(
                    (url.as_str(), pin.as_str(), key_stdin),
                    ("https://10.0.0.2", "sha256//x=", true)
                );
            }
            _ => panic!(),
        }
        // the key is never an argument
        assert!(parse(&["peer", "--url", "u", "--pin", "p", "--key", "k"]).is_err());
        assert!(parse(&["peer", "--url", "u"]).is_err());
        assert!(matches!(
            parse(&["push-now", "--dry-run"]).unwrap(),
            HaSyncCommands::PushNow { dry_run: true }
        ));
        assert!(parse(&["bogus"]).is_err());
    }

    #[test]
    fn values() {
        assert!(on_off("on").unwrap() && !on_off("OFF").unwrap());
        assert!(on_off("maybe").is_err());
        assert_eq!(standby_mode("passive").unwrap(), "passive");
        assert_eq!(standby_mode("off").unwrap(), "off");
        assert_eq!(standby_mode("vrrp").unwrap(), "vrrp");
        assert!(standby_mode("active").is_err());
        assert_eq!(
            key_from(&mut "pat_abc123\n".as_bytes()).unwrap(),
            "pat_abc123"
        );
        assert!(key_from(&mut "".as_bytes()).is_err());
        assert!(key_from(&mut "two words".as_bytes()).is_err());
    }

    #[tokio::test]
    async fn the_same_refusals_as_the_api() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        ha::save_settings(
            &s,
            &ha::SettingsInput {
                standby: Some(standby_mode("passive").unwrap().into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let r = ha_sync::save_sync_settings(
            &s,
            &ha_sync::SyncInput {
                push: Some(true),
                ..Default::default()
            },
        )
        .await;
        assert!(r.unwrap_err().to_string().contains("passive standby"));
    }

    #[tokio::test]
    async fn make_key_creates_an_operator_key() {
        let s = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        let (k, t) = patronus_web::apikeys::ApiKeyStore::new(s.clone())
            .create("ha-sync", "operator", None, "cli")
            .await
            .unwrap();
        assert_eq!(k.scope, "operator");
        assert!(!t.is_empty());
    }
}
