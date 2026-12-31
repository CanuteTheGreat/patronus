//! `patronus ddns`: the same code path as the web page and `/api/ddns*` (`LanOps`). Validation, allowed
//! values and defaults live in `patronus_network::ddns`. The password never comes as an argument.

use super::lanops::{json_or, mapped, ops, show, unknown_id};
use crate::areas::ddns::{DdnsCommands, Secret};
use crate::outln;
use patronus_network::ddns::{self, DdnsInput};
use patronus_network::lan_ops::LanOps;
use std::path::PathBuf;

fn password(s: &Secret) -> anyhow::Result<Option<String>> {
    if s.password_file.is_none() && !s.password_stdin {
        return Ok(None);
    }
    super::secret::read_secret("password", s.password_file.as_deref(), false).map(Some)
}

pub async fn run(action: DdnsCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let ops = ops(db.as_deref()).await?;
    print!("{}", exec(&ops, action).await?);
    Ok(())
}

/// The work of the command, as the text it prints (tests run it on a store without daemons).
pub(crate) async fn exec(ops: &LanOps, action: DdnsCommands) -> anyhow::Result<String> {
    let text = match action {
        DdnsCommands::List { output } => {
            let v = ops.ddns_overview().await?;
            json_or(&output, &v, || {
                let mut out = String::new();
                if v["clients"].as_array().is_none_or(|a| a.is_empty()) {
                    outln!(out, "no dynamic DNS entries (add one with `patronus ddns add --provider P --hostname H`)");
                }
                for c in v["clients"].as_array().into_iter().flatten() {
                    let st = &v["status"][c["key"].as_str().unwrap_or("")];
                    outln!(
                        out,
                        "{:<4} {:<10} {:<32} {:<6} {:<8} {}",
                        show(&c["id"]),
                        show(&c["provider"]),
                        show(&c["hostname"]),
                        show(&c["family"]),
                        if c["enabled"] == serde_json::json!(true) {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        st["message"].as_str().unwrap_or("not run yet")
                    );
                }
                out
            })?
        }
        DdnsCommands::Add {
            provider,
            hostname,
            interface,
            username,
            server,
            family,
            description,
            disabled,
            secret,
        } => {
            let id = ops
                .save_ddns(
                    None,
                    DdnsInput {
                        enabled: !disabled,
                        provider,
                        hostname: hostname.clone(),
                        interface: Some(interface),
                        username,
                        password: password(&secret)?,
                        server,
                        description,
                        family: Some(family),
                    },
                )
                .await?;
            format!("added: {hostname} is kept up to date now (id {id})\n")
        }
        DdnsCommands::Set {
            id,
            provider,
            hostname,
            interface,
            username,
            server,
            family,
            description,
            enabled,
            secret,
        } => {
            let old = ddns::get(ops.store(), id)
                .await
                .map_err(mapped)?
                .ok_or_else(|| {
                    anyhow::anyhow!("no entry with that id; see `patronus ddns list` for the ids")
                })?;
            let before = old.public();
            let input = DdnsInput {
                enabled: enabled.unwrap_or(old.enabled),
                provider: provider.unwrap_or(old.provider.clone()),
                hostname: hostname.unwrap_or(old.hostname.clone()),
                interface: Some(interface.unwrap_or(old.interface.clone())),
                username: username.or(old.username.clone()),
                password: password(&secret)?,
                server: server.or(old.server.clone()),
                description: description.or(old.description.clone()),
                family: Some(family.unwrap_or(old.family.clone())),
            };
            ops.save_ddns(Some(id), input)
                .await
                .map_err(|e| unknown_id(e, "entry", "ddns list"))?;
            let after = ddns::get(ops.store(), id)
                .await
                .map_err(mapped)?
                .map(|c| c.public());
            super::lanops::settings_report(
                &format!("dynamic DNS entry {id}"),
                &before,
                &after.unwrap_or_default(),
            )
        }
        DdnsCommands::Delete { id } => {
            ops.delete_ddns(id)
                .await
                .map_err(|e| unknown_id(e, "entry", "ddns list"))?;
            format!("deleted: dynamic DNS entry {id}\n")
        }
        DdnsCommands::Update => {
            let r = ops.ddns_update_now().await?;
            let mut out = String::from("updated: every entry sent its address now\n");
            for l in r {
                outln!(out, "  {l}");
            }
            out
        }
    };
    Ok(text)
}
