//! `patronus system ...`: what the System page does with services, groups, login servers and stored settings,
//! over `patronus_web` (the code the page's routes call), with the page's checks and words.

use super::{netout, secret, websys};
use crate::areas::system::{
    AuthServerCommands, GroupCommands, ServiceCommands, SettingCommands, SystemCommands,
};
use patronus_web::rbac::GroupInput;
use patronus_web::state::AppState;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The account the changes are recorded for in the audit log and the setting history.
const ACTOR: &str = "cli";

pub async fn run(action: SystemCommands, db: Option<&Path>) -> anyhow::Result<()> {
    let st = websys::open(db).await?;
    match action {
        SystemCommands::Service { action } => service(action, &st).await,
        SystemCommands::Group { action } => group(action, &st).await,
        SystemCommands::AuthServer { action } => auth_server(action, &st).await,
        SystemCommands::Setting { action } => setting(action, &st).await,
    }
}

async fn service(action: ServiceCommands, st: &AppState) -> anyhow::Result<()> {
    let (verb, name) = match action {
        ServiceCommands::List { output } => {
            let list = st.system.list_services().await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&serde_json::to_value(&list)?)?);
            } else if list.is_empty() {
                println!("No Patronus service is installed on this system.");
            } else {
                for s in list {
                    println!(
                        "{:<24} {:<10} {}{}",
                        s.name,
                        s.status,
                        s.description,
                        if s.enabled {
                            ""
                        } else {
                            "  (not started at boot)"
                        }
                    );
                }
            }
            return Ok(());
        }
        ServiceCommands::Start { name } => ("start", name),
        ServiceCommands::Stop { name } => ("stop", name),
        ServiceCommands::Restart { name } => ("restart", name),
    };
    match st.system.control_service(&name, verb).await {
        Ok(()) => println!("{name}: {verb} done"),
        Err(e @ patronus_web::state::system::ServiceError::NotManaged(_)) => {
            anyhow::bail!("{e}; see `patronus system service list`")
        }
        Err(e) if e.to_string().contains("can only be restarted") => anyhow::bail!("{e}"),
        Err(e) => anyhow::bail!("{verb} {name} failed: {e}"),
    }
    Ok(())
}

async fn group(action: GroupCommands, st: &AppState) -> anyhow::Result<()> {
    match action {
        GroupCommands::List { output } => {
            let groups = st.auth.rbac.list().await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&serde_json::to_value(&groups)?)?);
            } else if groups.is_empty() {
                println!("No group yet. Accounts are limited by their role only.");
            } else {
                for g in groups {
                    let privs: Vec<String> = g
                        .privileges
                        .iter()
                        .map(|(a, l)| format!("{a}={l}"))
                        .collect();
                    println!(
                        "{:>3}  {:<20} {}  members: {}",
                        g.id,
                        g.name,
                        if privs.is_empty() {
                            "no privileges".into()
                        } else {
                            privs.join(" ")
                        },
                        if g.members.is_empty() {
                            "none".into()
                        } else {
                            g.members.join(", ")
                        }
                    );
                }
            }
        }
        GroupCommands::Add {
            name,
            description,
            privilege,
        } => {
            let mut privileges = BTreeMap::new();
            for p in &privilege {
                let (a, l) = p.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("Invalid privilege {p:?}: write AREA=read or AREA=write")
                })?;
                privileges.insert(a.to_string(), l.to_string());
            }
            let g = GroupInput {
                name,
                description,
                privileges,
            };
            let id = st.auth.rbac.create(&g).await?;
            let _ = st
                .config_store
                .audit(
                    ACTOR,
                    "create",
                    "group",
                    Some(&id.to_string()),
                    &json!(g.privileges),
                )
                .await;
            println!("Group added ({id})");
        }
        GroupCommands::Delete { id } => {
            st.auth.rbac.delete(id).await?;
            println!("Deleted");
        }
    }
    Ok(())
}

async fn auth_server(action: AuthServerCommands, st: &AppState) -> anyhow::Result<()> {
    match action {
        AuthServerCommands::List { output } => {
            let list = patronus_web::radius::servers(&st.config_store).await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&serde_json::to_value(&list)?)?);
            } else if list.is_empty() {
                println!("No login server. `patronus system auth-server add` adds one.");
            } else {
                for s in list {
                    println!(
                        "{:>3}  {:<16} {:<6} {}:{}  role {}{}",
                        s.id,
                        s.name,
                        s.kind,
                        s.host,
                        s.port,
                        s.default_role,
                        if s.enabled { "" } else { "  off" }
                    );
                }
            }
        }
        AuthServerCommands::Add {
            name,
            host,
            kind,
            port,
            secret_file,
            default_role,
            timeout_secs,
            base_dn,
            bind_dn,
            bind_password_file,
            user_filter,
            tls,
            operator_group,
        } => {
            let read = |what: &str, f: &Option<PathBuf>| -> anyhow::Result<String> {
                match f {
                    Some(f) => secret::read_secret(what, Some(f), false),
                    None => Ok(String::new()),
                }
            };
            let i = patronus_web::radius::ServerInput {
                name,
                host,
                port,
                kind: Some(kind.clone()),
                secret: read("shared secret", &secret_file)?,
                base_dn,
                bind_dn,
                bind_password: read("bind password", &bind_password_file)?,
                user_filter,
                tls,
                operator_group,
                default_role,
                timeout_secs,
            };
            let id = patronus_web::radius::add(&st.config_store, &i).await?;
            println!(
                "{} server added ({id})",
                if kind == "ldap" { "LDAP" } else { "RADIUS" }
            );
        }
        AuthServerCommands::Delete { id } => {
            if !patronus_web::radius::delete_server(&st.config_store, id).await? {
                anyhow::bail!("no such server");
            }
            println!("Deleted");
        }
    }
    Ok(())
}

async fn setting(action: SettingCommands, st: &AppState) -> anyhow::Result<()> {
    use patronus_web::routes::api::settings as page;
    let store = &st.config_store;
    match action {
        SettingCommands::List { output } => {
            let list = store.list_settings().await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&serde_json::to_value(&list)?)?);
            } else {
                for s in list {
                    println!(
                        "{:<28} {:<24} {}{}",
                        s.key,
                        if s.value.is_empty() {
                            "(empty)"
                        } else {
                            &s.value
                        },
                        s.doc,
                        if page::editable_here(s.key) {
                            ""
                        } else {
                            "  (changed on its own page)"
                        }
                    );
                }
            }
        }
        SettingCommands::History { key, output } => {
            if patronus_config::settings::def(&key).is_none() {
                anyhow::bail!("no setting {key}");
            }
            let h = store.setting_history(&key, 50).await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&json!({ "key": key, "history": h }))?);
            } else if h.is_empty() {
                println!("{key} was never changed.");
            } else {
                for r in h {
                    println!(
                        "{:>4}  {}  {} -> {}  by {}",
                        r.id,
                        chrono::DateTime::from_timestamp(r.changed_at, 0)
                            .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                            .unwrap_or_default(),
                        r.old_value.as_deref().unwrap_or("(none)"),
                        r.new_value.as_deref().unwrap_or("(none)"),
                        r.changed_by
                    );
                }
            }
        }
        SettingCommands::Set { key, value } => {
            let v = page::change(store, ACTOR, &key, &value)
                .await
                .map_err(|r| anyhow::anyhow!("{}", r.text()))?;
            println!("Saved: {key} = {v}");
            note_login_settings(&key);
        }
        SettingCommands::Revert { key, id } => {
            let v = page::revert_to(store, ACTOR, &key, id)
                .await
                .map_err(|r| anyhow::anyhow!("{}", r.text()))?;
            println!("Put back: {key} = {v}");
            note_login_settings(&key);
        }
    }
    Ok(())
}

/// The running web service reads the login settings when it starts (the page reloads them in place).
fn note_login_settings(key: &str) {
    if key.starts_with("auth.") {
        println!("The web service uses it after it restarts: `patronus system service restart patronus-web`.");
    }
}
