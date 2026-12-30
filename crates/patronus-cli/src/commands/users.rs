//! `patronus users`: the web UI accounts in the config store (lane H).
//! Mainly the way back in when an admin lost the phone with the second
//! factor: `patronus users reset-2fa admin` on the box (as root). A lost
//! web login is a system user (PAM / shadow): reset it with `passwd`.

use super::apply::open_store;
use super::output::{print_json, Output};
use super::secret::read_secret;
use patronus_config::web_users::{self as wu, UserRole};
use patronus_config::ConfigStore;
use sqlx::Row;
use std::path::Path;

pub async fn list(db: Option<&Path>, output: Output) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    if output.is_json() {
        // the web accounts as `patronus_config::web_users` knows them (role in its stored spelling)
        return print_json(&wu::list(&store).await?);
    }
    let rows = sqlx::query(
        "SELECT username, role, enabled, totp_secret IS NOT NULL FROM web_users ORDER BY id",
    )
    .fetch_all(store.pool().map_err(|e| anyhow::anyhow!("{e}"))?)
    .await?;
    if rows.is_empty() {
        println!(
            "no web accounts yet (a system user in patronus-admin/wheel signs in and appears here)"
        );
    }
    for r in rows {
        println!(
            "{:<24} {:<9} {:<9} 2fa {}",
            r.get::<String, _>(0),
            r.get::<String, _>(1),
            if r.get::<i64, _>(2) != 0 {
                "enabled"
            } else {
                "disabled"
            },
            if r.get::<bool, _>(3) { "on" } else { "off" }
        );
    }
    Ok(())
}

const SESSION_NOTE: &str =
    "A browser that is already signed in as this account keeps its session until it \
     ends or the web UI restarts.";

fn no_account(name: &str) -> anyhow::Error {
    anyhow::anyhow!("no web account {name:?} (see `patronus users list`)")
}

async fn account(store: &ConfigStore, name: &str) -> anyhow::Result<wu::Account> {
    wu::find(store, name).await?.ok_or_else(|| no_account(name))
}

async fn audit(store: &ConfigStore, action: &str, name: &str, details: serde_json::Value) {
    let _ = store
        .audit("cli", action, "user", Some(name), &details)
        .await;
}

pub async fn add(
    db: Option<&Path>,
    name: &str,
    role: &str,
    password_file: Option<&Path>,
) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let pw = read_secret("password", password_file, true)?;
    println!("{}", add_with(&store, name, role, &pw).await?);
    Ok(())
}

/// `users add`: the same checks as the page's "Add account" (name, 12+ character password, role).
pub async fn add_with(
    store: &ConfigStore,
    name: &str,
    role: &str,
    password: &str,
) -> anyhow::Result<String> {
    let role = UserRole::parse_checked(role)?;
    let name = wu::check_username(name)?;
    if wu::find(store, &name).await?.is_some() {
        anyhow::bail!(
            "the account {name:?} already exists (see `patronus users list`); nothing was changed"
        );
    }
    wu::create(store, &name, password, role).await?;
    audit(store, "create", &name, serde_json::Value::Null).await;
    Ok(format!(
        "account {name} added as {} (enabled)",
        role.as_str()
    ))
}

pub async fn set_enabled(db: Option<&Path>, name: &str, enabled: bool) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    println!("{}", set_enabled_with(&store, name, enabled).await?);
    Ok(())
}

pub async fn set_enabled_with(
    store: &ConfigStore,
    name: &str,
    enabled: bool,
) -> anyhow::Result<String> {
    let a = account(store, name).await?;
    let word = if enabled { "enabled" } else { "disabled" };
    if a.enabled == enabled {
        return Ok(format!(
            "account {} is already {word}: nothing changed",
            a.username
        ));
    }
    wu::update(
        store,
        a.id,
        &wu::Change {
            enabled: Some(enabled),
            ..Default::default()
        },
    )
    .await?;
    audit(
        store,
        "update",
        &a.username,
        serde_json::json!({ "enabled": enabled }),
    )
    .await;
    Ok(if enabled {
        format!("account {} enabled", a.username)
    } else {
        format!("account {} disabled. {SESSION_NOTE}", a.username)
    })
}

pub async fn delete(db: Option<&Path>, name: &str) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    println!("{}", delete_with(&store, name).await?);
    Ok(())
}

pub async fn delete_with(store: &ConfigStore, name: &str) -> anyhow::Result<String> {
    let a = account(store, name).await?;
    if !wu::delete(store, a.id).await? {
        return Err(no_account(name));
    }
    wu::set_member(store, a.id, None).await?;
    audit(store, "delete", &a.username, serde_json::Value::Null).await;
    Ok(format!("account {} deleted. {SESSION_NOTE}", a.username))
}

pub async fn set_role(db: Option<&Path>, name: &str, role: &str) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    println!("{}", set_role_with(&store, name, role).await?);
    Ok(())
}

pub async fn set_role_with(store: &ConfigStore, name: &str, role: &str) -> anyhow::Result<String> {
    let role = UserRole::parse_checked(role)?;
    let a = account(store, name).await?;
    if a.role == role {
        return Ok(format!(
            "account {} is already {}: nothing changed",
            a.username,
            role.as_str()
        ));
    }
    wu::update(
        store,
        a.id,
        &wu::Change {
            role: Some(role),
            ..Default::default()
        },
    )
    .await?;
    audit(
        store,
        "update",
        &a.username,
        serde_json::json!({ "role": role.as_str() }),
    )
    .await;
    Ok(format!(
        "account {}: role {} -> {}. {SESSION_NOTE}",
        a.username,
        a.role.as_str(),
        role.as_str()
    ))
}

pub async fn set_password(
    db: Option<&Path>,
    name: &str,
    file: Option<&Path>,
) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    // fail on an unknown account before asking for a password
    account(&store, name).await?;
    let pw = read_secret("new password", file, true)?;
    println!("{}", set_password_with(&store, name, &pw).await?);
    Ok(())
}

pub async fn set_password_with(
    store: &ConfigStore,
    name: &str,
    password: &str,
) -> anyhow::Result<String> {
    let a = account(store, name).await?;
    wu::update(
        store,
        a.id,
        &wu::Change {
            password: Some(password.to_string()),
            ..Default::default()
        },
    )
    .await?;
    audit(
        store,
        "update",
        &a.username,
        serde_json::json!({ "password": "changed" }),
    )
    .await;
    Ok(format!(
        "password of {} changed. {SESSION_NOTE}",
        a.username
    ))
}

pub async fn set_group(db: Option<&Path>, name: &str, group: Option<&str>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    println!("{}", set_group_with(&store, name, group).await?);
    Ok(())
}

pub async fn set_group_with(
    store: &ConfigStore,
    name: &str,
    group: Option<&str>,
) -> anyhow::Result<String> {
    let a = account(store, name).await?;
    let gid = match group {
        Some(g) => {
            if a.role.is_admin() {
                anyhow::bail!(
                    "admins have every privilege and cannot be put in a group: change the role first (`patronus users role {} operator`)",
                    a.username
                );
            }
            match wu::group_id(store, g).await? {
                Some(id) => Some(id),
                None => {
                    let names = wu::group_names(store).await?;
                    anyhow::bail!(
                        "no group {g:?} ({}): make it on the System page, \"Groups and privileges\"",
                        if names.is_empty() { "there are none yet".to_string() } else { format!("groups: {}", names.join(", ")) }
                    )
                }
            }
        }
        None => None,
    };
    if a.group.as_deref() == group {
        return Ok(match group {
            Some(g) => format!(
                "account {} is already in group {g}: nothing changed",
                a.username
            ),
            None => format!("account {} is in no group: nothing changed", a.username),
        });
    }
    wu::set_member(store, a.id, gid).await?;
    audit(
        store,
        "update",
        &a.username,
        serde_json::json!({ "group": group }),
    )
    .await;
    Ok(match group {
        Some(g) => format!("account {} is now in group {g}", a.username),
        None => format!(
            "account {} taken out of its group; its role applies again",
            a.username
        ),
    })
}

/// `patronus users hash-password`: the argon2 hash of the password on stdin,
/// for `password_hash:` in a GitOps `User` resource (the password itself
/// never goes into the repository).
pub fn hash_password() -> anyhow::Result<()> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let pw = line.trim_end_matches(['\n', '\r']);
    if pw.len() < 8 {
        anyhow::bail!("the password must have at least 8 characters");
    }
    println!("{}", patronus_secrets::crypto::hash_password(pw)?);
    Ok(())
}

/// Container image: a web login account in the passwd/group/shadow files of
/// `$PATRONUS_AUTH_ETC` (the unprivileged web user owns them).
pub fn add_local_account(
    name: &str,
    groups: &str,
    dir: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    let dir = dir
        .or_else(|| std::env::var_os("PATRONUS_AUTH_ETC").map(Into::into))
        .ok_or_else(|| anyhow::anyhow!("no directory: pass --dir or set PATRONUS_AUTH_ETC"))?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let pw = line.trim_end_matches(['\n', '\r']);
    let groups: Vec<String> = groups
        .split(',')
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(String::from)
        .collect();
    patronus_network::sysauth::add_account(&dir, name, pw, &groups)
        .map_err(|e| anyhow::anyhow!(e))?;
    println!("account {name} written to {}", dir.display());
    Ok(())
}

pub async fn reset_2fa(db: Option<&Path>, name: &str) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let r = sqlx::query(
        "UPDATE web_users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = NULL,
            recovery_codes = NULL, updated_at = ? WHERE username = ?",
    )
    .bind(chrono::Utc::now().timestamp())
    .bind(name.trim().to_ascii_lowercase())
    .execute(store.pool().map_err(|e| anyhow::anyhow!("{e}"))?)
    .await?;
    if r.rows_affected() == 0 {
        anyhow::bail!("no web account {name:?} (see `patronus users list`)");
    }
    let _ = store
        .audit(
            "cli",
            "update",
            "user",
            Some(name),
            &serde_json::json!({"two_factor": "reset"}),
        )
        .await;
    println!(
        "two-factor login turned off for {name}; it can log in with its password and enrol again"
    );
    Ok(())
}
