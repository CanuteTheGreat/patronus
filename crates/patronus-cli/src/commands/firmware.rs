//! `patronus firmware ...`: what the firmware part of the System page does, over
//! `patronus_network::sysops` (as root, or through patronus-applyd). No logic of its own.

use super::netout;
use crate::areas::firmware::{FirmwareCommands, GuardCommands};
use patronus_network::sysops;
use serde_json::{json, Value};

fn text(v: &Value, indent: usize, out: &mut String) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                match x {
                    Value::Object(_) => {
                        out.push_str(&format!("{:indent$}{}:\n", "", k.replace('_', " ")));
                        text(x, indent + 2, out);
                    }
                    _ => out.push_str(&format!(
                        "{:indent$}{:<18} {}\n",
                        "",
                        k.replace('_', " "),
                        super::lanops::show(x)
                    )),
                }
            }
        }
        other => out.push_str(&format!("{:indent$}{}\n", "", super::lanops::show(other))),
    }
}

fn answer(output: &str, v: &Value) -> anyhow::Result<()> {
    if netout::is_json(output) {
        println!("{}", netout::to_text(v)?);
    } else {
        let mut s = String::new();
        text(v, 0, &mut s);
        print!("{s}");
    }
    Ok(())
}

fn flag(v: &Option<String>) -> Option<Value> {
    v.as_deref().map(|s| json!(s == "on"))
}

pub async fn run(action: FirmwareCommands, db: Option<std::path::PathBuf>) -> anyhow::Result<()> {
    match action {
        FirmwareCommands::Status { output } => {
            answer(&output, &sysops::op("firmware_status", Value::Null).await?)
        }
        FirmwareCommands::Upload { file } => {
            let bytes = std::fs::read(&file)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", file.display()))?;
            if bytes.len() < 1024 {
                anyhow::bail!("{} is empty or not a firmware image", file.display());
            }
            let path = sysops::firmware_upload_path();
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let tmp = path.with_extension("part");
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp)
                    .map_err(|e| anyhow::anyhow!("cannot store the image: {e}"))?;
                f.write_all(&bytes)?;
                f.sync_all()?;
                std::fs::rename(&tmp, &path)?;
            }
            match sysops::op("firmware_check", Value::Null).await {
                Ok(v) => {
                    println!("Image stored and checked; install it with `patronus firmware install --restart`");
                    answer("text", &v)
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&path);
                    Err(e)
                }
            }
        }
        FirmwareCommands::Install { restart, force } => {
            if !restart {
                anyhow::bail!("installing restarts the unit; add --restart to go ahead (an image must have been stored with `patronus firmware upload`)");
            }
            guard_ha(db.as_deref(), force).await?;
            let v = sysops::op("firmware_stage", Value::Null).await?;
            println!("Image staged; the unit restarts in 3 seconds to install it");
            answer("text", &v)?;
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            sysops::op("reboot", Value::Null).await?;
            Ok(())
        }
        FirmwareCommands::Discard => {
            sysops::op("firmware_discard", Value::Null).await?;
            println!("Uploaded and staged images thrown away");
            Ok(())
        }
        FirmwareCommands::Rollback { restart } => {
            if !restart {
                anyhow::bail!("going back restarts the unit; add --restart to go ahead");
            }
            let v = sysops::op("firmware_rollback", Value::Null).await?;
            println!("The previous image comes back at the restart; restarting in 3 seconds");
            answer("text", &v)?;
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            sysops::op("reboot", Value::Null).await?;
            Ok(())
        }
        FirmwareCommands::Confirm => {
            sysops::op("firmware_confirm", Value::Null).await?;
            println!("The running image is confirmed");
            Ok(())
        }
        FirmwareCommands::BootGuard { action } => match action {
            GuardCommands::Show { output } => {
                let v = sysops::op("firmware_status", Value::Null).await?;
                answer(&output, &v["boot_guard"])
            }
            GuardCommands::Set {
                enabled,
                require,
                attempts,
                window_s,
                interval_s,
                pass_rounds,
                checks,
                net_ping,
                hostapd,
                watchdog,
                watchdog_timeout_s,
                reboot_grace_s,
            } => {
                let mut p = serde_json::Map::new();
                let mut put = |k: &str, v: Option<Value>| {
                    if let Some(v) = v {
                        p.insert(k.into(), v);
                    }
                };
                put("enabled", flag(&enabled));
                put("require", flag(&require));
                put("attempts", attempts.map(|n| json!(n)));
                put("window_s", window_s.map(|n| json!(n)));
                put("interval_s", interval_s.map(|n| json!(n)));
                put("pass_rounds", pass_rounds.map(|n| json!(n)));
                put("checks", checks.map(|c| json!(c.join(" "))));
                put("net_ping", net_ping.map(|s| json!(s)));
                put("hostapd", hostapd.map(|s| json!(s)));
                put("watchdog", flag(&watchdog));
                put("watchdog_timeout_s", watchdog_timeout_s.map(|n| json!(n)));
                put("reboot_grace_s", reboot_grace_s.map(|n| json!(n)));
                if p.is_empty() {
                    anyhow::bail!("nothing to change: give at least one option (see `patronus firmware boot-guard set --help`)");
                }
                let before =
                    sysops::op("firmware_status", Value::Null).await?["boot_guard"].clone();
                let v = sysops::op("firmware_guard_set", Value::Object(p)).await?;
                let after = v.get("boot_guard").cloned().unwrap_or_else(|| v.clone());
                let c = super::lanops::changed(&before["settings"], &after["settings"]);
                if c.is_empty() {
                    println!("Boot rollback rules: already like that, nothing changed");
                } else {
                    println!("Boot rollback rules changed: {c}");
                }
                Ok(())
            }
        },
    }
}

/// An HA node hands its work over before it restarts: the page does that itself. Here the
/// administrator does it first (`patronus ha sync maintenance on`), or accepts the outage with --force.
#[cfg(feature = "ha")]
async fn guard_ha(db: Option<&std::path::Path>, force: bool) -> anyhow::Result<()> {
    let store = super::apply::open_store(db).await?;
    if !force && patronus_network::ha::settings(&store).await?.enabled {
        anyhow::bail!(
            "this unit is part of an HA pair and the restart would interrupt its work: put it in maintenance first (`patronus ha sync maintenance on`), or add --force to go ahead anyway"
        );
    }
    Ok(())
}

#[cfg(not(feature = "ha"))]
async fn guard_ha(_db: Option<&std::path::Path>, _force: bool) -> anyhow::Result<()> {
    Ok(())
}
