//! `patronus ipsec ...`: what the VPN page does with IPsec tunnels and IKEv2 remote access, over the
//! functions the page's routes call (`patronus_network::ipsec`, `ipsec_rw`, and the tunnels manager that
//! snapshots, applies, audits and undoes a change that cannot be applied).

use super::{netout, secret, websys};
use crate::areas::ipsec::{
    ConnectionCommands, ConnectionFields, IpsecCommands, ProfileCommands, ProfileFields,
    RoadwarriorCommands, UserCommands,
};
use patronus_network::{ipsec as x, ipsec_rw as rw};
use patronus_web::routes::api::ipsec_rw as page;
use patronus_web::state::{tunnels::Kind, AppState};
use serde_json::json;
use std::path::{Path, PathBuf};

const ACTOR: &str = "cli";

fn plain(e: anyhow::Error) -> anyhow::Error {
    e
}

pub async fn run(action: IpsecCommands, db: Option<&Path>) -> anyhow::Result<()> {
    let st = websys::open(db).await?;
    match action {
        IpsecCommands::Connection { action } => connection(action, &st).await,
        IpsecCommands::Roadwarrior { action } => roadwarrior(action, &st).await,
    }
}

/// A file a person can read again: secrets and setup files are private to their owner, and never replace a file.
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!("{} exists already: give another --out", path.display())
            } else {
                anyhow::anyhow!("cannot write {}: {e}", path.display())
            }
        })?;
    f.write_all(bytes)?;
    Ok(())
}

fn read_opt(what: &str, f: &Option<PathBuf>) -> anyhow::Result<Option<String>> {
    match f {
        Some(f) => Ok(Some(secret::read_secret(what, Some(f), false)?)),
        None => Ok(None),
    }
}

fn input(
    name: Option<String>,
    f: ConnectionFields,
    enabled: Option<bool>,
) -> anyhow::Result<x::TunnelInput> {
    Ok(x::TunnelInput {
        name,
        enabled,
        local_address: f.local,
        remote_address: f.remote,
        local_id: f.local_id,
        remote_id: f.remote_id,
        psk: read_opt("shared key", &f.psk_file)?,
        local_ts: f.local_ts,
        remote_ts: f.remote_ts,
        ike_proposals: f.ike,
        esp_proposals: f.esp,
        start_action: f.start_action,
        dpd_delay: f.dpd_delay,
        description: f.description,
    })
}

/// A tunnel by name or number.
async fn tunnel_id(st: &AppState, which: &str) -> anyhow::Result<i64> {
    let all = x::list_tunnels(&st.config_store).await?;
    all.iter()
        .find(|t| t.name == which || t.id.to_string() == which)
        .map(|t| t.id)
        .ok_or_else(|| anyhow::anyhow!("no IPsec tunnel {which}"))
}

fn enabled(enable: bool, disable: bool) -> Option<bool> {
    if enable {
        Some(true)
    } else if disable {
        Some(false)
    } else {
        None
    }
}

async fn connection(action: ConnectionCommands, st: &AppState) -> anyhow::Result<()> {
    match action {
        ConnectionCommands::List { output } => {
            let list = x::list_tunnels(&st.config_store)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&serde_json::to_value(&list)?)?);
            } else if list.is_empty() {
                println!("No IPsec tunnel. `patronus ipsec connection add` adds one.");
            } else {
                for t in list {
                    println!(
                        "{:>3}  {:<16} {:<18} {} <-> {}  {}{}",
                        t.id,
                        t.name,
                        t.remote_address,
                        t.local_ts,
                        t.remote_ts,
                        t.start_action,
                        if t.enabled { "" } else { "  off" }
                    );
                }
            }
        }
        ConnectionCommands::Add {
            name,
            fields,
            disabled,
        } => {
            let t = input(Some(name), fields, Some(!disabled))?;
            let (id, psk) = st
                .tunnels
                .change_as(ACTOR, Kind::Ipsec, "add IPsec tunnel", |s| async move {
                    x::save_tunnel(&s, None, &t).await
                })
                .await
                .map_err(plain)?;
            println!("IPsec tunnel added ({id})");
            if let Some(k) = psk {
                // shown once: the other site needs it
                println!("Shared key, shown once: {k}");
            }
        }
        ConnectionCommands::Edit {
            tunnel,
            name,
            fields,
            enable,
            disable,
        } => {
            let id = tunnel_id(st, &tunnel).await?;
            let t = input(name, fields, enabled(enable, disable))?;
            st.tunnels
                .change_as(ACTOR, Kind::Ipsec, "edit IPsec tunnel", |s| async move {
                    x::save_tunnel(&s, Some(id), &t).await
                })
                .await
                .map_err(plain)?;
            println!("IPsec tunnel {tunnel} changed");
        }
        ConnectionCommands::Delete { tunnel } => {
            let id = tunnel_id(st, &tunnel).await?;
            let gone = st
                .tunnels
                .change_as(ACTOR, Kind::Ipsec, "delete IPsec tunnel", |s| async move {
                    x::delete_tunnel(&s, id).await
                })
                .await
                .map_err(plain)?;
            if !gone {
                anyhow::bail!("no IPsec tunnel {tunnel}");
            }
            println!("IPsec tunnel {tunnel} deleted");
        }
    }
    Ok(())
}

fn profile_input(
    name: Option<String>,
    f: ProfileFields,
    enabled: Option<bool>,
) -> rw::ProfileInput {
    rw::ProfileInput {
        name,
        enabled,
        auth: f.auth,
        local_address: f.local_address,
        server_id: f.server_id,
        pool: f.pool,
        dns: f.dns,
        local_ts: f.local_ts,
        ike_proposals: f.ike,
        esp_proposals: f.esp,
        description: f.description,
    }
}

async fn roadwarrior(action: RoadwarriorCommands, st: &AppState) -> anyhow::Result<()> {
    let store = st.tunnels.store();
    match action {
        RoadwarriorCommands::List { output } => {
            let v = page::overview_json(store).await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&v)?);
            } else if v["profiles"].as_array().is_none_or(|p| p.is_empty()) {
                println!(
                    "No remote access profile. `patronus ipsec roadwarrior profile add` adds one."
                );
            } else {
                for p in v["profiles"].as_array().unwrap() {
                    let pr = &p["profile"];
                    println!(
                        "{:>3}  {:<16} {}  pool {}{}",
                        pr["id"],
                        pr["name"].as_str().unwrap_or(""),
                        pr["auth"].as_str().unwrap_or(""),
                        pr["pool"].as_str().unwrap_or(""),
                        if pr["enabled"] == json!(false) {
                            "  off"
                        } else {
                            ""
                        }
                    );
                    for u in p["users"].as_array().into_iter().flatten() {
                        println!(
                            "       user {:>3}  {}{}",
                            u["id"],
                            u["username"].as_str().unwrap_or(""),
                            if u["enabled"] == json!(false) {
                                "  off"
                            } else {
                                ""
                            }
                        );
                    }
                }
                if let Some(c) = v["ca"]["expires"].as_str() {
                    println!("Certificate authority expires {c}");
                }
            }
        }
        RoadwarriorCommands::Ca { out } => {
            let pem = page::ca_file(store)
                .await
                .map_err(|r| anyhow::anyhow!("{}", r.1))?;
            match out {
                Some(f) => {
                    write_private(&f, pem.as_bytes())?;
                    println!("Certificate authority written to {}", f.display());
                }
                None => print!("{pem}"),
            }
        }
        RoadwarriorCommands::Export {
            user,
            format,
            out,
            password_file,
        } => {
            let pw = read_opt("bundle password", &password_file)?;
            let x = page::export_file(store, user, &format, pw.as_deref())
                .await
                .map_err(|r| anyhow::anyhow!("{}", r.1))?;
            let out = out.unwrap_or_else(|| PathBuf::from(&x.file));
            write_private(&out, &x.body)?;
            println!(
                "Setup file written to {}. It carries the user's credentials: send it only to them.",
                out.display()
            );
        }
        RoadwarriorCommands::Profile { action } => match action {
            ProfileCommands::Add {
                name,
                fields,
                disabled,
            } => {
                let t = profile_input(Some(name), fields, Some(!disabled));
                let id = st
                    .tunnels
                    .change_as(
                        ACTOR,
                        Kind::Ipsec,
                        "add road-warrior profile",
                        |s| async move { rw::save_profile(&s, None, &t).await },
                    )
                    .await?;
                println!("Remote access profile added ({id})");
            }
            ProfileCommands::Delete { id } => {
                let gone = st
                    .tunnels
                    .change_as(
                        ACTOR,
                        Kind::Ipsec,
                        "delete road-warrior profile",
                        |s| async move { rw::delete_profile(&s, id).await },
                    )
                    .await?;
                if !gone {
                    anyhow::bail!("no road-warrior profile {id}");
                }
                println!("Remote access profile {id} deleted");
            }
        },
        RoadwarriorCommands::User { action } => match action {
            UserCommands::Add {
                profile,
                username,
                password_file,
                description,
            } => {
                let pname = rw::list_profiles(store)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .into_iter()
                    .find(|p| p.id == profile)
                    .map(|p| p.name)
                    .ok_or_else(|| anyhow::anyhow!("no road-warrior profile {profile}"))?;
                let t = rw::UserInput {
                    username: Some(username),
                    enabled: None,
                    password: read_opt("password", &password_file)?,
                    description,
                };
                let (id, pw) = st
                    .tunnels
                    .change_as(
                        ACTOR,
                        Kind::Ipsec,
                        "add road-warrior user",
                        |s| async move { rw::save_user(&s, &pname, None, &t).await },
                    )
                    .await?;
                println!("Remote access user added ({id})");
                if let Some(pw) = pw {
                    // a generated password is shown once
                    println!("Password, shown once: {pw}");
                }
            }
            UserCommands::Delete { id } => {
                let gone = st
                    .tunnels
                    .change_as(
                        ACTOR,
                        Kind::Ipsec,
                        "delete road-warrior user",
                        |s| async move { rw::delete_user(&s, id).await },
                    )
                    .await?;
                if !gone {
                    anyhow::bail!("no road-warrior user {id}");
                }
                println!("Remote access user {id} deleted");
            }
        },
    }
    Ok(())
}
