//! Short-lived, one-attempt pairing on a directly connected HA network.
mod channel;
mod identity;
mod link;
pub mod rolling;

use super::{ha_sync, AppState};
use anyhow::{anyhow, ensure, Context, Result};
use channel::Channel;
use identity::Identity;
use link::Link;
use patronus_network::{autoupdate::K_HA_PEER_KEY, ha, ha_sync as sync, lan};
use serde_json::{json, Value};
use std::{net::Ipv4Addr, sync::Mutex, time::Duration};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const PORT: u16 = 7004;
const INVITATION: Duration = Duration::from_secs(120);
static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static STATUS: Mutex<String> = Mutex::new(String::new());

fn note(text: &str) {
    if let Ok(mut s) = STATUS.lock() {
        *s = text.into();
    }
}

pub fn status() -> String {
    STATUS.lock().map(|s| s.clone()).unwrap_or_default()
}

async fn available(state: &AppState) -> Result<Link> {
    let store = &state.config_store;
    let settings = ha::settings(store).await?;
    let current = sync::sync_settings(store).await?;
    ensure!(
        !current.push
            && !current.accept
            && !settings.sync
            && settings.peer.is_none()
            && !settings.maintenance
            && current.api_key.is_empty()
            && store
                .load_system_config(K_HA_PEER_KEY)
                .await?
                .unwrap_or_default()
                .is_empty(),
        "This router already has a peer or sync credentials."
    );
    link::discover(store).await
}

async fn invitation_rule(state: &AppState, link: Option<&Link>) -> Result<()> {
    let store = &state.config_store;
    if let Some(link) = link {
        let rule = format!("{} {} {}", link.dev, link.local, link.peer);
        lan::set_setting(store, "ha.pair.invite", &rule).await?;
    } else {
        lan::delete_setting(store, "ha.pair.invite").await?;
    }
    state.firewall.apply_rules().await?;
    Ok(())
}

pub async fn offer(state: AppState) -> Result<Value> {
    let guard = BUSY.try_lock().context("Pairing is already in progress")?;
    let link = available(&state).await?;
    ensure!(
        !ha::settings(&state.config_store).await?.enabled,
        "An active router cannot join as standby."
    );
    let listener = TcpListener::bind((link.local, PORT)).await?;
    if let Err(e) = invitation_rule(&state, Some(&link)).await {
        let _ = invitation_rule(&state, None).await;
        return Err(e);
    }
    let code = channel::new_code();
    let response = json!({"code":code,"expires_in":INVITATION.as_secs()});
    note("Waiting for the owner to enter the code.");
    tokio::spawn(async move {
        let _guard = guard;
        let accepted = tokio::time::timeout(INVITATION, listener.accept()).await;
        drop(listener);
        let cleanup = invitation_rule(&state, None).await;
        let result: Result<()> = async {
            cleanup?;
            let (io, remote) = accepted.context("The pairing code expired.")??;
            ensure!(remote.ip() == link.peer, "Unexpected pairing address");
            exchange(&state, &link, io, &code, false).await
        }
        .await;
        if result.is_err() {
            note("Pairing did not finish. Check the link and issue a new code.");
        }
    });
    Ok(response)
}

pub async fn join(state: &AppState, code: &str) -> Result<Value> {
    let _guard = BUSY.try_lock().context("Pairing is already in progress")?;
    let link = available(state).await?;
    let socket = TcpSocket::new_v4()?;
    socket.bind((link.local, 0).into())?;
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        socket.connect((link.peer, PORT).into()),
    )
    .await??;
    exchange(state, &link, stream, code, true).await?;
    Ok(json!({"ok": true}))
}

async fn exchange(
    state: &AppState,
    link: &Link,
    stream: TcpStream,
    code: &str,
    owner: bool,
) -> Result<()> {
    let mut channel =
        tokio::time::timeout(Duration::from_secs(15), Channel::open(stream, code, owner)).await??;
    let store = &state.config_store;
    let pin = ha_sync::own_pin(state)
        .await
        .context("No local TLS certificate")?;
    let web = patronus_config::webui::resolve(Some(store)).await;
    let hostname = std::fs::read_to_string("/etc/hostname")?.trim().to_owned();
    let addrs = lan::LanEnv::system().addrs()?;
    let devices = store.interfaces_with_role("lan").await?;
    let vips = ha::list_vips(store).await?;
    let lan_ip = addrs
        .iter()
        .find(|a| {
            devices.contains(&a.ifname)
                && a.addr.is_ipv4()
                && !vips
                    .iter()
                    .any(|v| v.address.split('/').next() == Some(a.addr.to_string().as_str()))
        })
        .context("A local LAN management address is needed")?
        .addr;
    ensure!(
        web.listen
            .iter()
            .any(|addr| addr == "0.0.0.0" || *addr == lan_ip.to_string()),
        "Web management must listen on the LAN address."
    );
    let identity = if owner {
        let identity = Identity::local(state).await?;
        channel.send(&serde_json::to_value(&identity)?).await?;
        identity
    } else {
        serde_json::from_value(
            tokio::time::timeout(Duration::from_secs(15), channel.receive()).await??,
        )?
    };
    identity.prepare(state, owner).await?;
    let (key, token) = state
        .auth
        .api_keys
        .create(
            "HA peer",
            if owner { "readonly" } else { "operator" },
            None,
            "HA pairing",
        )
        .await?;
    let outcome: Result<()> = async {
        channel.send(&json!({"host":hostname,"address":lan_ip,"port":web.https_port,"pin":pin,"key":token})).await?;
        let peer = tokio::time::timeout(Duration::from_secs(15), channel.receive()).await??;
        let addr: Ipv4Addr = peer["address"].as_str().context("Invalid peer address")?.parse()?;
        let port = peer["port"].as_u64().and_then(|n| u16::try_from(n).ok()).filter(|p| *p>0).context("Invalid management port")?;
        let remote = peer["host"].as_str().context("Missing peer name")?;
        ensure!(remote != hostname && !remote.is_empty() && remote.len()<=63 && remote.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)), "The routers need distinct host names.");
        ensure!(addr != lan_ip && addrs.iter().any(|a| devices.contains(&a.ifname) && a.network().is_some_and(|n| n.contains(addr.into()))), "The other router must be on the same LAN.");
        let peer_key = peer["key"].as_str().filter(|k| k.starts_with("pat_") && k.len()==44 && k[4..].bytes().all(|c| c.is_ascii_alphanumeric())).context("Invalid peer key")?;
        let peer_pin = sync::check_pin(peer["pin"].as_str().context("Missing TLS pin")?)?;
        let url = format!("https://{addr}:{port}");
        let input = sync::SyncInput { push:Some(owner), accept:Some(!owner), v2:Some(true), peer_url:Some(url),
            peer_pin:Some(peer_pin), api_key:Some(peer_key.into()), ..Default::default() };
        if owner {
            ensure!(tokio::time::timeout(Duration::from_secs(30),channel.receive()).await?? == "ready", "Standby not ready");
        }
        sync::save_sync_settings(store, &input).await?;
        store.save_system_config(K_HA_PEER_KEY, peer_key).await?;
        lan::set_setting(store,"ha.pair.key_id",&key.id.to_string()).await?;
        lan::set_setting(store,"ha.pair.host", remote).await?;
        lan::set_setting(store,"ha.pair.link",&link.dev).await?;
        if owner {
            note("Sending the first configuration.");
            ha_sync::push(state, true).await?;
            let report = ha_sync::read_peer_selftest(store).await?;
            ensure!(report["selftest_state"] == "ok" && sync::v2_status(store).await?["peer_selftest_state"] == "ok",
                "The standby did not pass its first configuration check.");
            identity.activate(state, link, true, &addr.to_string(), remote).await?;
            tokio::time::timeout(Duration::from_secs(60), async {
                while !patronus_network::ha_standby::v2_is_master(&lan::LanEnv::system()) {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }).await.context("The owner did not acquire the shared addresses.")?;
            channel.send(&json!("activate")).await?;
            ensure!(tokio::time::timeout(Duration::from_secs(180),channel.receive()).await?? == "active", "The standby did not join.");
        } else {
            ha::save_settings(store,&ha::SettingsInput{standby:Some("passive".into()),..Default::default()}).await?;
            state.system.apply_standby_change(store).await.map_err(anyhow::Error::msg)?;
            channel.send(&json!("ready")).await?;
            ensure!(tokio::time::timeout(Duration::from_secs(300),channel.receive()).await?? == "activate", "Owner did not confirm initial sync.");
            identity.activate(state,link,false,&addr.to_string(),remote).await?;
            channel.send(&json!("active")).await?;
        }
        Ok(())
    }.await;
    if let Err(err) = outcome {
        if !ha::settings(store).await?.enabled {
            clear_credentials(state, key.id).await?;
        }
        note("Pairing was interrupted. Check both routers before retrying.");
        return Err(anyhow!("Cannot pair routers: {err}"));
    }
    note("Paired. Check the standby report below.");
    Ok(())
}

async fn clear_credentials(state: &AppState, key_id: i64) -> Result<()> {
    let store = &state.config_store;
    state.auth.api_keys.delete(key_id).await?;
    sync::save_sync_settings(
        store,
        &sync::SyncInput {
            push: Some(false),
            accept: Some(false),
            v2: Some(false),
            peer_url: Some(String::new()),
            peer_pin: Some(String::new()),
            api_key: Some(String::new()),
            ..Default::default()
        },
    )
    .await?;
    store.save_system_config(K_HA_PEER_KEY, "").await?;
    for name in ["ha.pair.key_id", "ha.pair.host", "ha.pair.link"] {
        lan::delete_setting(store, name).await?;
    }
    for name in [
        "applied",
        "selftest",
        "peer_selftest",
        "paused",
        "source_hash",
        "generation",
    ] {
        sync::state_clear(store, name).await?;
    }
    Ok(())
}

async fn detach(state: &AppState, survivor: bool) -> Result<()> {
    let store = &state.config_store;
    let key = rolling::paired(state).await?;
    let job = state.system.system_op("update_status", json!({})).await?;
    ensure!(
        job["job"]["state"] != "running",
        "Wait for the package update to finish."
    );
    rolling::ensure_role(state, if survivor { "MASTER" } else { "BACKUP" }).await?;
    if !survivor {
        lan::set_setting(store, "ha.pair.retire", "1").await?;
        state.lan.reapply("ha-v2").await?;
    }
    finish_detach(state, survivor, key).await
}

async fn finish_detach(state: &AppState, survivor: bool, key: i64) -> Result<()> {
    let store = &state.config_store;
    // A passive standby may not push: stop the push before the role changes.
    sync::save_sync_settings(
        store,
        &sync::SyncInput {
            push: Some(false),
            accept: Some(false),
            ..Default::default()
        },
    )
    .await?;
    let input = ha::SettingsInput {
        enabled: Some(survivor),
        peer: Some(String::new()),
        sync: Some(false),
        sync_interface: Some(String::new()),
        sync_peer: Some(String::new()),
        standby: Some(if survivor { "off" } else { "passive" }.into()),
        ..Default::default()
    };
    ha::save_settings(store, &input).await?;
    for k in [
        "ha.gate",
        "ha.gate.secret",
        "ha.gate.sync_local",
        "ha.gate.sync_peer",
        "ha.gate.peer_node",
        "ha.gate.shared_mac",
    ] {
        lan::delete_setting(store, k).await?;
    }
    if survivor {
        lan::set_setting(store, "ha.pair.solo", "1").await?;
        state.lan.reapply("ha-v2").await?;
    } else {
        lan::set_setting(store, "ha.v2", "0").await?;
        state
            .system
            .apply_standby_change(store)
            .await
            .map_err(anyhow::Error::msg)?;
    }
    state.firewall.apply_rules().await?;
    clear_credentials(state, key).await?;
    note(if survivor {
        "Failover is off. This router keeps the shared addresses."
    } else {
        "Failover is off. This router is passive and can pair again."
    });
    Ok(())
}

pub async fn disable(state: &AppState) -> Result<Value> {
    let _guard = BUSY.try_lock().context("An HA operation is in progress.")?;
    rolling::paired(state).await?;
    let settings = sync::sync_settings(&state.config_store).await?;
    ensure!(
        settings.push && settings.v2,
        "Switch off failover on the configuration source."
    );
    let view = state.lan.ha_overview().await?;
    match view["status"]["state"].as_str() {
        Some("MASTER") => {
            rolling::ensure_role(state, "MASTER").await?;
            ensure!(
                rolling::peer(state, "retire").await?["retired"] == true,
                "Standby did not confirm retirement."
            );
            detach(state, true).await?;
        }
        Some("BACKUP") => {
            // Keep the current owner after an update. Stop our own VRRP and
            // WAN before asking it to drop the fence. Retain the peer key
            // until its acknowledgement is received.
            rolling::ensure_role(state, "BACKUP").await?;
            lan::set_setting(&state.config_store, "ha.pair.retire", "1").await?;
            state.lan.reapply("ha-v2").await?;
            ensure!(
                rolling::peer(state, "solo").await?["solo"] == true,
                "Owner did not confirm standalone operation."
            );
            finish_detach(state, false, rolling::paired(state).await?).await?;
        }
        // An earlier switch-off stopped our VRRP and the peer already runs
        // alone: finish the local part again.
        _ if lan::get_setting(&state.config_store, "ha.pair.retire")
            .await?
            .as_deref()
            == Some("1") =>
        {
            let key = rolling::paired(state).await?;
            let _ = rolling::peer(state, "solo").await;
            finish_detach(state, false, key).await?;
        }
        _ => anyhow::bail!("Cannot determine who owns the shared addresses."),
    }
    Ok(json!({"ok":true}))
}
