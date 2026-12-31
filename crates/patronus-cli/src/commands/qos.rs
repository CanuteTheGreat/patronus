//! `patronus qos`: the same code path as the web page "Traffic shaping" and `/api/qos*` (`LanOps`).
//! Allowed modes and the speed range live in `patronus_network::shaping`.

use super::lanops::{json_or, mapped, ops, settings_report, show, unknown_id};
use crate::areas::qos::QosCommands;
use crate::outln;
use patronus_network::lan_ops::LanOps;
use patronus_network::shaping::{self, ShaperInput};
use std::path::PathBuf;

pub async fn run(action: QosCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let ops = ops(db.as_deref()).await?;
    print!("{}", exec(&ops, action).await?);
    Ok(())
}

/// The work of the command, as the text it prints (tests run it on a store without daemons).
pub(crate) async fn exec(ops: &LanOps, action: QosCommands) -> anyhow::Result<String> {
    let text = match action {
        QosCommands::List { output } => {
            let v = ops.qos_overview().await?;
            json_or(&output, &v, || {
                let mut out = String::new();
                if v["shapers"].as_array().is_none_or(|a| a.is_empty()) {
                    outln!(out, "no shapers (add one with `patronus qos add --interface @wan --mode cake --rate-kbit N`)");
                }
                for s in v["shapers"].as_array().into_iter().flatten() {
                    outln!(
                        out,
                        "{:<4} {:<10} {:<9} {:<12} {}  {}",
                        show(&s["id"]),
                        show(&s["interface"]),
                        show(&s["mode"]),
                        s["rate_kbit"]
                            .as_u64()
                            .map(|r| format!("{r} kbit/s"))
                            .unwrap_or_else(|| "-".into()),
                        if s["enabled"] == serde_json::json!(true) {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        show(&s["description"])
                    );
                }
                out
            })?
        }
        QosCommands::Add {
            interface,
            mode,
            rate_kbit,
            disabled,
            description,
        } => {
            let id = ops
                .save_shaper(
                    None,
                    ShaperInput {
                        interface: Some(interface.clone()),
                        mode: Some(mode.clone()),
                        rate_kbit,
                        enabled: Some(!disabled),
                        description,
                    },
                )
                .await?;
            format!("added: {mode} shaping on {interface} (id {id})\n")
        }
        QosCommands::Set {
            id,
            interface,
            mode,
            rate_kbit,
            enabled,
            description,
        } => {
            let find = |l: Vec<shaping::Shaper>| l.into_iter().find(|s| s.id == id);
            let before =
                find(shaping::list(ops.store()).await.map_err(mapped)?).ok_or_else(|| {
                    anyhow::anyhow!("no shaper with that id; see `patronus qos list` for the ids")
                })?;
            ops.save_shaper(
                Some(id),
                ShaperInput {
                    interface,
                    mode,
                    rate_kbit,
                    enabled,
                    description,
                },
            )
            .await
            .map_err(|e| unknown_id(e, "shaper", "qos list"))?;
            let after = find(shaping::list(ops.store()).await.map_err(mapped)?);
            settings_report(
                &format!("shaper {id}"),
                &serde_json::to_value(before)?,
                &serde_json::to_value(after)?,
            )
        }
        QosCommands::Delete { id } => {
            ops.delete_shaper(id)
                .await
                .map_err(|e| unknown_id(e, "shaper", "qos list"))?;
            format!("deleted: shaper {id}\n")
        }
    };
    Ok(text)
}
