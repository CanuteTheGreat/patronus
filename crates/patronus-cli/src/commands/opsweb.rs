//! Commands of part 4, slice 5: what the HA, Routing, Wi-Fi uplink and firewall-list pages do that had no
//! command. Each goes through the function the page's route calls (`patronus_web::state`, `routes::api`), so
//! a change from a shell has the same checks, the same words and the same effect.

use super::{netout, websys};
use serde_json::{json, Value};
use std::path::Path;

fn show(output: &str, v: &Value) -> anyhow::Result<bool> {
    if netout::is_json(output) {
        print!("{}", netout::to_text(v)?);
        return Ok(true);
    }
    Ok(false)
}

// ---------------------------------------------------------------------------------------------------------
// route table: the kernel's routing table (the Routing page's "routing table" card)
// ---------------------------------------------------------------------------------------------------------

pub async fn route_table(db: Option<&Path>, output: &str) -> anyhow::Result<()> {
    let st = websys::open(db).await?;
    let routes = st
        .network
        .list_routes()
        .await
        .map_err(|e| anyhow::anyhow!("cannot read the routing table: {e}"))?;
    if show(output, &serde_json::to_value(&routes)?)? {
        return Ok(());
    }
    for r in &routes {
        println!(
            "{:<24} {:<18} {:<10} metric {:<6} {}{}",
            r.destination,
            if r.gateway.is_empty() {
                "-"
            } else {
                &r.gateway
            },
            r.interface,
            r.metric,
            r.origin,
            if r.is_active { "" } else { " (inactive)" }
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// firewall alias refresh
// ---------------------------------------------------------------------------------------------------------

#[cfg(any(feature = "web", feature = "web-multicall"))]
pub async fn alias_refresh(
    db: Option<&Path>,
    names: Vec<String>,
    output: &str,
) -> anyhow::Result<()> {
    let st = websys::open(db).await?;
    let results = patronus_web::routes::api::firewall::refresh_now(&st.firewall, names)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to refresh aliases: {e}"))?;
    if show(output, &json!({ "results": results }))? {
        return Ok(());
    }
    if results.is_empty() {
        println!("No list comes from a URL, a country or a host name: nothing to refresh.");
    }
    for r in &results {
        println!(
            "{:<20} {:<7} {} ({} entries)",
            r["alias"].as_str().unwrap_or(""),
            if r["ok"] == true { "ok" } else { "FAILED" },
            r["status"].as_str().unwrap_or(""),
            r["count"]
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// wifi uplink
// ---------------------------------------------------------------------------------------------------------

// the command group lives in the wifi area (area-cfg wifi-ap) and needs the client feature
#[cfg(all(feature = "wifi-ap", feature = "wifi-client"))]
pub mod uplink {
    use super::*;
    use crate::areas::wifi::UplinkCommands;
    use patronus_network::wifi_client::WifiClientInput;
    use patronus_web::routes::api::wifi_uplink::imp;

    pub async fn run(action: UplinkCommands, db: Option<&Path>) -> anyhow::Result<()> {
        let st = websys::open(db).await?;
        let store = &st.config_store;
        match action {
            UplinkCommands::List { output } => {
                let v = imp::uplinks(store).await?;
                if show(&output, &v)? {
                    return Ok(());
                }
                let list = v.as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    println!("No Wi-Fi uplink is set. `patronus wifi uplink set` adds one.");
                }
                for u in &list {
                    println!(
                        "{:<10} {:<24} {:<6} {}{}",
                        u["device"].as_str().unwrap_or(""),
                        u["ssid"].as_str().unwrap_or(""),
                        if u["enabled"] == false { "off" } else { "on" },
                        if u["associated"] == true {
                            "connected"
                        } else {
                            "not connected"
                        },
                        u["problem"]
                            .as_str()
                            .map(|p| format!(" ({p})"))
                            .unwrap_or_default()
                    );
                }
            }
            UplinkCommands::Set {
                device,
                ssid,
                security,
                psk_file,
                bssid,
                description,
                disabled,
                enabled,
            } => {
                let psk = match psk_file {
                    Some(f) => Some(super::super::secret::read_secret(
                        "passphrase",
                        Some(&f),
                        false,
                    )?),
                    None => None,
                };
                let input = WifiClientInput {
                    device: device.clone(),
                    enabled: if disabled {
                        Some(false)
                    } else if enabled {
                        Some(true)
                    } else {
                        None
                    },
                    ssid,
                    security,
                    psk,
                    bssid,
                    description,
                };
                let v = imp::change_uplink(store, "cli", &device, Some(input))
                    .await
                    .map_err(|(_, m)| anyhow::anyhow!("{m}"))?;
                println!("Wi-Fi uplink {device} saved");
                for w in v["warnings"].as_array().into_iter().flatten() {
                    println!("warning: {}", w.as_str().unwrap_or(""));
                }
            }
            UplinkCommands::Delete { device } => {
                imp::change_uplink(store, "cli", &device, None)
                    .await
                    .map_err(|(_, m)| anyhow::anyhow!("{m}"))?;
                println!("Wi-Fi uplink {device} removed");
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------
// ha vip / maintenance / selftest
// ---------------------------------------------------------------------------------------------------------

#[cfg(all(feature = "ha", feature = "web"))]
pub mod ha {
    use super::*;
    use crate::areas::ha::{SelftestCommands, VipCommands};
    use patronus_network::ha::VipInput;

    async fn apply_firewall(st: &patronus_web::state::AppState) -> anyhow::Result<()> {
        st.firewall.apply_rules().await.map_err(|e| {
            anyhow::anyhow!(
                "the HA configuration was applied but the firewall could not be updated: {e}"
            )
        })
    }

    pub async fn vip(action: VipCommands, db: Option<&Path>) -> anyhow::Result<()> {
        let st = websys::open(db).await?;
        match action {
            VipCommands::List { output } => {
                let vips = patronus_network::ha::list_vips(&st.config_store)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if show(&output, &serde_json::to_value(&vips)?)? {
                    return Ok(());
                }
                if vips.is_empty() {
                    println!("No virtual IP is set. `patronus ha vip add` adds one.");
                }
                for v in &vips {
                    println!(
                        "{:<4} {:<16} {:<10} {:<20} vrid {:<4} {:<6} {}{}",
                        v.id,
                        v.name,
                        v.interface,
                        v.address,
                        v.vrid,
                        v.mode,
                        if v.enabled { "on" } else { "off" },
                        v.description
                            .as_deref()
                            .map(|d| format!("  {d}"))
                            .unwrap_or_default()
                    );
                }
            }
            VipCommands::Add(a) => {
                let id = st.lan.save_vip(None, input(&a, true)).await?;
                apply_firewall(&st).await?;
                println!("Virtual IP {id} added");
            }
            VipCommands::Edit(a) => {
                let id =
                    a.id.ok_or_else(|| anyhow::anyhow!("give the id of the virtual IP to change"))?;
                st.lan.save_vip(Some(id), input(&a, false)).await?;
                apply_firewall(&st).await?;
                println!("Virtual IP {id} changed");
            }
            VipCommands::Delete { id } => {
                st.lan.delete_vip(id).await?;
                apply_firewall(&st).await?;
                println!("Virtual IP {id} deleted");
            }
        }
        Ok(())
    }

    fn input(a: &crate::areas::ha::VipArgs, adding: bool) -> VipInput {
        VipInput {
            name: a.name.clone(),
            interface: a.interface.clone(),
            address: a.address.clone(),
            vrid: a.vrid,
            mode: a.mode.clone(),
            enabled: if a.disabled {
                Some(false)
            } else if adding || a.enabled {
                Some(true)
            } else {
                None
            },
            description: a.description.clone(),
        }
    }

    pub async fn maintenance(state: &str, force: bool, db: Option<&Path>) -> anyhow::Result<()> {
        let on = match state {
            "on" => true,
            "off" => false,
            o => anyhow::bail!("Invalid state {o:?}: on or off"),
        };
        let st = websys::open(db).await?;
        let o = if on {
            patronus_web::state::ha_maint::enter(&st, force, false, "manual").await
        } else {
            patronus_web::state::ha_maint::leave(&st, "manual").await
        }?;
        println!("{}", o.message);
        if on && !o.confirmed {
            println!("The hand-over was not confirmed (forced).");
        }
        Ok(())
    }

    pub async fn selftest(action: SelftestCommands, db: Option<&Path>) -> anyhow::Result<()> {
        let st = websys::open(db).await?;
        match action {
            SelftestCommands::Show { output } => {
                let v = patronus_web::state::ha_sync::selftest_report(&st.config_store).await?;
                if !show(&output, &v)? {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
            SelftestCommands::Run { output } => {
                let t =
                    patronus_web::state::ha_sync::selftest_now(&st.config_store, "manual").await?;
                let v = serde_json::to_value(&t)?;
                if !show(&output, &v)? {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
        }
        Ok(())
    }
}
