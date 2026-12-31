//! `patronus ntp`: the same code path as the web page "Time (NTP)" and `/api/ntp` (`LanOps`).

use super::lanops::{json_or, mapped, ops, settings_report, show};
use crate::areas::ntp::NtpCommands;
use crate::outln;
use patronus_network::lan_ops::LanOps;
use patronus_network::ntp;
use std::path::PathBuf;

pub async fn run(action: NtpCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let ops = ops(db.as_deref()).await?;
    print!("{}", exec(&ops, action).await?);
    Ok(())
}

/// The work of the command, as the text it prints (tests run it on a store without daemons).
pub(crate) async fn exec(ops: &LanOps, action: NtpCommands) -> anyhow::Result<String> {
    let text = match action {
        NtpCommands::Show { output } => {
            let v = ops.ntp_overview().await?;
            json_or(&output, &v, || {
                let (s, st) = (&v["settings"], &v["status"]);
                let mut out = String::new();
                outln!(
                    out,
                    "serving {}  servers {}  networks {}  access {}",
                    if s["enabled"] == serde_json::json!(true) {
                        "on"
                    } else {
                        "off"
                    },
                    show(&s["servers"]),
                    show(&s["interfaces"]),
                    show(&s["acl_mode"])
                );
                outln!(
                    out,
                    "installed {}  running {}",
                    show(&st["available"]),
                    show(&st["running"])
                );
                out
            })?
        }
        NtpCommands::Set {
            enabled,
            servers,
            interfaces,
            access_mode,
            allow,
            deny,
            ratelimit,
            gps_enabled,
            gps_device,
            gps_baud,
            gps_pps_device,
            gps_offset,
            gps_prefer,
        } => {
            let before = serde_json::to_value(ntp::settings(ops.store()).await.map_err(mapped)?)?;
            ops.save_ntp(ntp::NtpInput {
                enabled,
                servers,
                interfaces,
                acl_mode: access_mode,
                acl_allow: allow,
                acl_deny: deny,
                ratelimit,
                gps_enabled,
                gps_device,
                gps_baud,
                gps_pps_device,
                gps_offset,
                gps_prefer,
            })
            .await?;
            let after = serde_json::to_value(ntp::settings(ops.store()).await.map_err(mapped)?)?;
            settings_report("time settings", &before, &after)
        }
    };
    Ok(text)
}
