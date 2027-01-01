//! `patronus device ...`: what the Device page does, over `patronus_network::sysops` (as root, or
//! through patronus-applyd). No logic of its own; every change says what it changed.

use super::netout;
use crate::areas::device::{
    AddressCommands, DeviceCommands, LedsCommands, RestartCommands, SshKeyCommands,
};
use patronus_network::sysops;
use serde_json::{json, Value};

/// Lines of `key  value` from an answer object, in order.
fn lines(v: &Value) -> String {
    let mut out = String::new();
    if let Some(m) = v.as_object() {
        for (k, x) in m {
            out.push_str(&format!(
                "{:<14} {}\n",
                k.replace('_', " "),
                super::lanops::show(x)
            ));
        }
    }
    out
}

fn answer(output: &str, v: &Value) -> anyhow::Result<()> {
    if netout::is_json(output) {
        println!("{}", netout::to_text(v)?);
    } else {
        print!("{}", lines(v));
    }
    Ok(())
}

fn differs(a: &Value, b: &Value) -> String {
    super::lanops::changed(a, b)
}

pub async fn run(action: DeviceCommands) -> anyhow::Result<()> {
    match action {
        DeviceCommands::Leds { action } => match action {
            LedsCommands::Show { output } => {
                answer(&output, &sysops::op("leds_get", Value::Null).await?)
            }
            LedsCommands::Set { state } => {
                let before = sysops::op("leds_get", Value::Null).await?;
                sysops::op("leds_set", json!({ "on": state == "on" })).await?;
                let after = sysops::op("leds_get", Value::Null).await?;
                println!("{}", report("LEDs", &before, &after));
                Ok(())
            }
        },
        DeviceCommands::RestartSchedule { action } => match action {
            RestartCommands::Show { output } => answer(
                &output,
                &sysops::op("restart_schedule_get", Value::Null).await?,
            ),
            RestartCommands::Set { mode, time, day } => {
                let before = sysops::op("restart_schedule_get", Value::Null).await?;
                let after = sysops::op(
                    "restart_schedule_set",
                    json!({ "mode": mode, "time": time, "day": day }),
                )
                .await?;
                println!(
                    "{}",
                    report("Restart schedule", &pick(&before), &pick(&after))
                );
                Ok(())
            }
        },
        DeviceCommands::SshKey { action } => match action {
            SshKeyCommands::List { output } => {
                answer(&output, &sysops::op("ssh_keys_get", Value::Null).await?)
            }
            SshKeyCommands::Add {
                user,
                key,
                key_file,
            } => {
                let line = match (key, key_file) {
                    (Some(k), _) => k,
                    (None, Some(f)) => std::fs::read_to_string(&f)
                        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", f.display()))?,
                    (None, None) => anyhow::bail!("give --key or --key-file"),
                };
                let before = sysops::op("ssh_keys_get", Value::Null).await?;
                sysops::op("ssh_keys_add", json!({ "user": user, "key": line.trim() })).await?;
                if before == sysops::op("ssh_keys_get", Value::Null).await? {
                    println!("SSH key for {user}: already there, nothing changed");
                } else {
                    println!("SSH key added for {user}");
                }
                Ok(())
            }
            SshKeyCommands::Delete { user, fingerprint } => {
                let before = sysops::op("ssh_keys_get", Value::Null).await?;
                sysops::op(
                    "ssh_keys_delete",
                    json!({ "user": user, "fingerprint": fingerprint }),
                )
                .await?;
                if before == sysops::op("ssh_keys_get", Value::Null).await? {
                    anyhow::bail!(
                        "no key {fingerprint} for {user}; see `patronus device ssh-key list`"
                    );
                }
                println!("SSH key {fingerprint} of {user} taken away");
                Ok(())
            }
        },
        DeviceCommands::Address { action } => match action {
            AddressCommands::Show { output } => {
                answer(&output, &sysops::op("ap_address_get", Value::Null).await?)
            }
            AddressCommands::Set {
                mode,
                address,
                gateway,
                dns,
                confirm_within,
            } => {
                let r = sysops::op(
                    "ap_address_set",
                    json!({
                        "mode": mode,
                        "address": address.unwrap_or_default(),
                        "gateway": gateway.unwrap_or_default(),
                        "dns": dns,
                        "confirm_within": confirm_within,
                    }),
                )
                .await?;
                if r["changed"] == json!(false) {
                    println!("Address: already like that, nothing changed");
                } else {
                    println!(
                        "New address set on trial: reach the unit by it and run `patronus device address confirm --host ADDRESS` within {confirm_within} seconds, or the old address comes back"
                    );
                }
                Ok(())
            }
            AddressCommands::Confirm { host } => {
                sysops::op("ap_address_confirm", json!({ "host": host })).await?;
                println!("New address kept");
                Ok(())
            }
        },
    }
}

/// Only what a person set (the answer also holds the state of the unit behind it).
fn pick(v: &Value) -> Value {
    json!({ "mode": v["mode"], "time": v["time"], "day": v["day"] })
}

fn report(what: &str, before: &Value, after: &Value) -> String {
    let c = differs(before, after);
    if c.is_empty() {
        format!("{what}: already like that, nothing changed")
    } else {
        format!("{what} changed: {c}")
    }
}
