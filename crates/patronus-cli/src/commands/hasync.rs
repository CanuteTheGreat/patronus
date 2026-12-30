//! `patronus ha-sync`: set up and drive HA configuration sync (and the passive standby mode)
//! headless, as root, without a web login (docs/HA-MAINTENANCE.md "Configuration sync").
//!
//! Every write goes through the same typed settings functions as the API
//! (`patronus_network::ha_sync::save_sync_settings`, `ha::save_settings`: validation, the same
//! refusals), the operator key is created by the web crate's own `ApiKeyStore`, and `push-now`
//! runs the very code the web pusher runs (`patronus_web::state::ha_sync::push_store`).

use super::apply::{open_store, registry};
use anyhow::{anyhow, bail, Context};
use clap::Subcommand;
use patronus_config::ConfigStore;
use patronus_network::{ha, ha_standby, ha_sync};
use patronus_web::state::ha_sync as web_sync;
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Subcommand, Debug)]
pub enum HaSyncCommands {
    /// Settings (without the key), this node's TLS pin, last push/receive and the standby mode
    Status {
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Target side: accept pushed configuration on|off
    Accept {
        /// on or off
        state: String,
    },
    /// Planned hand-over without a web login: `on` makes this member advertise the lowest priority so the peer
    /// takes the VIPs (and, with the fence controller, the WAN); `off` gives the priority back (nopreempt: the
    /// peer stays master). Writes the store and applies only the HA applier. The caller watches `ha-fence status`.
    Maintenance {
        /// on or off
        state: String,
        /// hand the WAN over even though the peer is not heard or failed its own WAN (the operator accepts the risk)
        #[arg(long)]
        force: bool,
    },
    /// Move this member from the v1 fence controller to HA v2
    ///
    /// Derives the gate keys from the fence site file and the peer status, keeps the old values, switches v2 on. Run by the package update.
    MigrateV2 {
        /// show what would be set, change nothing
        #[arg(long)]
        dry_run: bool,
        /// put the old settings back (refused once v2 has been applied on this member)
        #[arg(long)]
        revert: bool,
        /// the peer's node name when no fresh peer status exists
        #[arg(long)]
        peer_node: Option<String>,
    },
    /// Show or set the beat of the WAN gate, 20-100 ms
    ///
    /// Default 100; a pair only, a single router runs no gate. The active router renews its right to use the internet connection and tells the other one at every beat: a shorter beat
    /// stops a frozen virtual router sooner after it wakes, and costs a little more processor time. Same setting as the HA page.
    GateBeat {
        /// milliseconds; without it the current value is printed
        ms: Option<u32>,
    },
    /// Member service policy: passive, vrrp or off
    Standby {
        /// passive, vrrp or off
        mode: String,
    },
    /// Create an OPERATOR API key for the peer; the token is printed once, alone, on stdout
    MakeKey {
        /// Name of the key, for the list of keys
        #[arg(long, default_value = "ha-sync")]
        name: String,
    },
    /// Source side: the peer's URL, TLS pin and (from stdin, never argv) API key
    Peer {
        /// Web address of the peer (https://HOST)
        #[arg(long)]
        url: String,
        /// Certificate pin of the peer (sha256 fingerprint)
        #[arg(long)]
        pin: String,
        /// read the API key from stdin
        #[arg(long)]
        key_stdin: bool,
    },
    /// Source side: push configuration to the peer on|off
    Push {
        /// on or off
        state: String,
    },
    /// Apply a member's interface, virtual-IP and HA settings from a JSON file, through the typed store functions
    /// (no web login). Writes the store only; run `patronus apply` afterwards. Idempotent: unknown keys are refused.
    Configure {
        /// JSON file with the keys interfaces, vips and ha, for example
        /// {"interfaces": [{"name": "ens18", "ipv4": ["192.0.2.8/24"]}],
        /// "vips": [{"name": "gw", "interface": "@lan", "address": "192.0.2.1/24",
        /// "vrid": 51, "mode": "carp"}], "ha": {"enabled": false, "priority": 150}}.
        /// Interface objects overlay the stored row (only the keys given change).
        #[arg(long)]
        spec: PathBuf,
        /// the VRRP password (1-8 chars) comes from stdin, never from the file or argv
        #[arg(long)]
        password_stdin: bool,
        /// print what would change, write nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Push once now through the code the web pusher uses
    PushNow {
        /// print the sections and hash that would be sent, send nothing
        #[arg(long)]
        dry_run: bool,
    },
}

pub fn on_off(s: &str) -> anyhow::Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "yes" | "true" | "1" => Ok(true),
        "off" | "no" | "false" | "0" => Ok(false),
        other => bail!("{other:?}: on or off"),
    }
}

pub fn standby_mode(s: &str) -> anyhow::Result<&'static str> {
    match s.trim() {
        "vrrp" => Ok(ha_standby::VRRP),
        "passive" => Ok(ha_standby::PASSIVE),
        "off" => Ok(ha_standby::OFF),
        other => bail!("{other:?}: passive, vrrp or off"),
    }
}

/// The API key from stdin: one line, nothing else.
pub fn key_from(r: &mut impl Read) -> anyhow::Result<String> {
    let mut s = String::new();
    r.read_to_string(&mut s).context("reading the key")?;
    let k = s.trim().to_string();
    if k.is_empty() || k.contains(char::is_whitespace) {
        bail!("the API key on stdin must be a single token");
    }
    Ok(k)
}

fn e<T: std::fmt::Display>(x: T) -> anyhow::Error {
    anyhow!("{x}")
}

/// Apply what a standby change needs: the sysctls (forwarding) and every held subsystem.
async fn apply_standby(store: &ConfigStore) -> anyhow::Result<()> {
    let reg = registry();
    let mut names = vec!["sysctl"];
    names.extend(ha_standby::HELD.iter().copied());
    for n in names {
        if let Some(a) = reg.by_name(n) {
            a.apply(store).await.map_err(|x| anyhow!("{n}: {x}"))?;
        }
    }
    Ok(())
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Spec {
    #[serde(default)]
    interfaces: Vec<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    vips: Vec<ha::VipInput>,
    #[serde(default)]
    ha: Option<ha::SettingsInput>,
    /// system_config values that are tied to a member's own address (only keys in `MEMBER_KEYS`)
    #[serde(default)]
    system_config: std::collections::BTreeMap<String, String>,
    /// Forwarding sysctls (only `ha_standby::FORWARDING_KEYS`): a member that may become the
    /// router must forward when it owns the VIPs, whatever its stand-alone store said. The
    /// standby hold still forces them to 0 while it does not own the VIPs.
    #[serde(default)]
    sysctls: std::collections::BTreeMap<String, String>,
    /// Router advertisements: configuration sync does not carry them, and the member that takes
    /// over must advertise itself (a client keeps the old router's link-local address as its
    /// default gateway until a new RA arrives).
    #[serde(default)]
    ra: Vec<patronus_network::ra::RaInput>,
}

/// system_config keys a member spec may set: the management listener follows the member's own
/// address, not the shared VIP (a backup does not hold the VIP, so sshd could not bind it).
const MEMBER_KEYS: &[&str] = &["ssh.listen"];

/// Overlay the keys of `patch` onto the stored interface row (new row when absent).
fn overlay_iface(
    cfg: &mut patronus_network::netconf::NetConfig,
    patch: &serde_json::Map<String, serde_json::Value>,
) -> anyhow::Result<String> {
    let name = patch
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("interface entry without a name"))?
        .to_string();
    let mut cur = serde_json::to_value(cfg.iface_mut(&name).clone())?;
    let obj = cur
        .as_object_mut()
        .ok_or_else(|| anyhow!("interface row"))?;
    for (k, v) in patch {
        if !obj.contains_key(k) {
            bail!("interface {name}: unknown key {k:?}");
        }
        obj.insert(k.clone(), v.clone());
    }
    *cfg.iface_mut(&name) =
        serde_json::from_value(cur).map_err(|x| anyhow!("interface {name}: {x}"))?;
    Ok(name)
}

async fn configure(
    store: &ConfigStore,
    spec: PathBuf,
    password_stdin: bool,
    dry_run: bool,
) -> anyhow::Result<()> {
    let text =
        std::fs::read_to_string(&spec).with_context(|| format!("read {}", spec.display()))?;
    let spec: Spec = serde_json::from_str(&text).context("spec")?;
    let mut ha_in = spec.ha;
    if password_stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let w = ha_in.get_or_insert_with(Default::default);
        w.password = Some(line.trim().to_string());
    }
    let mut cfg = patronus_network::netconf::NetConfig::load(store)
        .await
        .map_err(e)?;
    let before = cfg.clone();
    let mut names = Vec::new();
    for p in &spec.interfaces {
        names.push(overlay_iface(&mut cfg, p)?);
    }
    let mut existing: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|d| {
            d.filter_map(|x| x.ok())
                .map(|x| x.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    existing.extend(before.interfaces.iter().map(|i| i.name.clone()));
    cfg.validate(&existing).map_err(e)?;
    let changed: Vec<&String> = names
        .iter()
        .filter(|n| {
            before.interfaces.iter().find(|i| &i.name == *n)
                != cfg.interfaces.iter().find(|i| &i.name == *n)
        })
        .collect();
    println!(
        "interfaces changed: {}",
        if changed.is_empty() {
            "none".into()
        } else {
            changed
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    for k in spec.system_config.keys() {
        if !MEMBER_KEYS.contains(&k.as_str()) {
            return Err(anyhow!(
                "system_config key {k} is not allowed in a member spec"
            ));
        }
    }
    for (k, v) in &spec.system_config {
        println!("system_config {k}: {v}");
    }
    for r in &spec.ra {
        r.validate().map_err(e)?;
        println!(
            "ra {}: {}",
            r.interface,
            r.mode.as_deref().unwrap_or("slaac")
        );
    }
    for (k, v) in &spec.sysctls {
        if !ha_standby::FORWARDING_KEYS.contains(&k.as_str()) || !matches!(v.as_str(), "0" | "1") {
            return Err(anyhow!(
                "sysctl {k}={v} is not allowed in a member spec (forwarding keys, 0 or 1)"
            ));
        }
        println!("sysctl {k}: {v}");
    }
    let have = ha::list_vips(store).await.map_err(e)?;
    for v in &spec.vips {
        let name = v
            .name
            .clone()
            .ok_or_else(|| anyhow!("vip without a name"))?;
        let id = have.iter().find(|h| h.name == name).map(|h| h.id);
        println!(
            "vip {name}: {}",
            if id.is_some() { "update" } else { "add" }
        );
    }
    if let Some(h) = &ha_in {
        let mut shown = serde_json::to_value(h)?;
        if let Some(o) = shown.as_object_mut() {
            if o.remove("password").is_some() {
                o.insert("password".into(), json!("(set)"));
            }
        }
        println!("ha: {shown}");
    }
    if dry_run {
        println!("dry run: nothing written");
        return Ok(());
    }
    store
        .snapshot("cli", "before ha-sync configure")
        .await
        .map_err(e)?;
    cfg.save(store).await.map_err(e)?;
    for v in &spec.vips {
        let name = v.name.clone().unwrap_or_default();
        let id = have.iter().find(|h| h.name == name).map(|h| h.id);
        ha::save_vip(store, id, v).await.map_err(e)?;
    }
    if let Some(h) = &ha_in {
        ha::save_settings(store, h).await.map_err(e)?;
    }
    for (k, v) in &spec.system_config {
        store.save_system_config(k, v).await.map_err(e)?;
    }
    if !spec.ra.is_empty() {
        let have = patronus_network::ra::list(store).await.map_err(e)?;
        for r in &spec.ra {
            let cfg = r.validate().map_err(e)?;
            let id = have
                .iter()
                .find(|h| h.interface == cfg.interface)
                .map(|h| h.id);
            patronus_network::ra::upsert(store, id, &cfg)
                .await
                .map_err(e)?;
        }
    }
    for (k, v) in &spec.sysctls {
        store
            .set_sysctl(k, v, patronus_config::RuleOrigin::User)
            .await
            .map_err(e)?;
    }
    println!("store updated; run `patronus apply` to put it in force");
    Ok(())
}

pub async fn run(action: HaSyncCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    match action {
        HaSyncCommands::Configure {
            spec,
            password_stdin,
            dry_run,
        } => configure(&store, spec, password_stdin, dry_run).await?,
        HaSyncCommands::Status { json } => {
            let s = ha_sync::sync_settings(&store).await.map_err(e)?;
            let hs = ha::settings(&store).await.map_err(e)?;
            let st = ha_sync::status(&store).await.map_err(e)?;
            let pin = web_sync::own_pin_store(&store).await;
            let owner = patronus_network::ha_standby::owns_vips(
                &store,
                &patronus_network::lan::LanEnv::system(),
            )
            .await;
            let doc = json!({
                "vrrp_enabled": hs.enabled,
                "owns_vips": owner,
                "standby": hs.standby,
                "sync": s,
                "has_api_key": !s.api_key.is_empty(),
                "own_pin": pin,
                "status": st,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!("VRRP enabled: {}  owns VIPs: {}", hs.enabled, owner);
                println!("standby:      {}", hs.standby);
                println!("push (source): {}", if s.push { "on" } else { "off" });
                println!("accept (target): {}", if s.accept { "on" } else { "off" });
                println!("peer url:     {}", s.peer_url.as_deref().unwrap_or("-"));
                println!("peer pin:     {}", s.peer_pin.as_deref().unwrap_or("-"));
                println!("api key set:  {}", !s.api_key.is_empty());
                println!("sections:     {}", s.sections.join(", "));
                println!("own pin:      {}", pin.as_deref().unwrap_or("-"));
                for k in ["last_push", "last_receive"] {
                    let r = &st[k];
                    if r.is_null() {
                        println!("{k}: none");
                    } else {
                        println!(
                            "{k}: ok={} {} {}",
                            r["ok"],
                            r["ts"],
                            r["message"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }
        HaSyncCommands::Accept { state } => {
            let v = on_off(&state)?;
            ha_sync::save_sync_settings(
                &store,
                &ha_sync::SyncInput {
                    accept: Some(v),
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            println!(
                "configuration sync accept: {}",
                if v { "on" } else { "off" }
            );
        }
        HaSyncCommands::Maintenance { state, force } => {
            let on = match state.as_str() {
                "on" => true,
                "off" => false,
                _ => return Err(anyhow!("state must be on or off")),
            };
            if !force && std::path::Path::new(patronus_network::ha_fence_ctl::CONF_FILE).exists() {
                // the WAN fence is in use: the owner only hands the WAN to a peer that is heard and did not fail its own WAN
                let own = std::fs::read_to_string(patronus_network::ha_fence::FENCE_FILE)
                    .unwrap_or_default();
                let own = own
                    .split_whitespace()
                    .next()
                    .unwrap_or("backup")
                    .to_string();
                let peer = std::fs::metadata(patronus_network::ha_fence_ctl::PEER_STATUS)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.elapsed().ok())
                    .and_then(|age| {
                        std::fs::read_to_string(patronus_network::ha_fence_ctl::PEER_STATUS)
                            .ok()
                            .map(|b| (b, age))
                    });
                let peer = peer.as_ref().map(|(b, a)| (b.as_str(), *a));
                if on {
                    patronus_network::ha_fence_ctl::maintenance_on_check(&own, peer)
                } else {
                    patronus_network::ha_fence_ctl::maintenance_off_check(&own, peer)
                }
                .map_err(|m| anyhow!("maintenance refused: {m} (use --force to override)"))?;
            }
            ha::save_settings(
                &store,
                &ha::SettingsInput {
                    maintenance: Some(on),
                    maintenance_auto: Some(false),
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            if let Some(a) = registry().by_name("ha") {
                a.apply(&store).await.map_err(|x| anyhow!("ha: {x}"))?;
            }
            println!("HA maintenance: {state}");
        }
        HaSyncCommands::MigrateV2 {
            dry_run,
            revert,
            peer_node,
        } => {
            use patronus_network::ha_migrate as m;
            if revert {
                let k = m::revert(&store).await.map_err(e)?;
                if let Some(a) = registry().by_name("ha") {
                    a.apply(&store).await.map_err(|x| anyhow!("ha: {x}"))?;
                }
                println!("HA v2 migration taken back: {}", k.join(", "));
                return Ok(());
            }
            let kv = patronus_network::lan::settings_with_prefix(&store, "ha.")
                .await
                .map_err(e)?;
            let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
            let site = std::fs::read_to_string(m::SITE_FILE).ok();
            let peer = std::fs::read_to_string(m::PEER_STATUS).ok();
            match m::plan(&kv, site.as_deref(), peer.as_deref(), peer_node.as_deref(), host.trim())
                .map_err(e)?
            {
                None => println!("HA v2 migration: nothing to do"),
                Some(p) => {
                    for n in &p.notes {
                        println!("{n}");
                    }
                    for (k, v) in &p.set {
                        let shown = if k.ends_with("secret") { "(hidden)" } else { v };
                        println!("  {k} = {shown}");
                    }
                    if dry_run {
                        println!("dry run: nothing changed");
                    } else {
                        m::apply(&store, &p).await.map_err(e)?;
                        // the keys are the migration; applying them can fail on a system whose services are not up yet
                        // (an image build, a package update before the restart): say so, the next apply picks them up
                        for name in ["ha", "ha-v2"] {
                            if let Some(a) = registry().by_name(name) {
                                if let Err(x) = a.apply(&store).await {
                                    eprintln!("warning: {name} not applied now ({x}); `patronus apply` does it");
                                }
                            }
                        }
                        println!("HA v2 migration done; undo with: patronus ha-sync migrate-v2 --revert (until v2 has been applied)");
                    }
                }
            }
        }
        HaSyncCommands::GateBeat { ms } => match ms {
            None => println!(
                "gate beat: {} ms",
                ha::settings(&store).await.map_err(e)?.gate_beat_ms
            ),
            Some(v) => {
                let st = ha::save_settings(
                    &store,
                    &ha::SettingsInput {
                        gate_beat_ms: Some(v),
                        ..Default::default()
                    },
                )
                .await
                .map_err(e)?;
                if let Some(a) = registry().by_name("ha") {
                    a.apply(&store).await.map_err(|x| anyhow!("ha: {x}"))?;
                }
                println!("gate beat: {} ms", st.gate_beat_ms);
            }
        },
        HaSyncCommands::Standby { mode } => {
            let m = standby_mode(&mode)?;
            ha::save_settings(
                &store,
                &ha::SettingsInput {
                    standby: Some(m.to_string()),
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            apply_standby(&store).await?;
            println!("HA standby: {m}");
        }
        HaSyncCommands::MakeKey { name } => {
            let keys =
                patronus_web::apikeys::ApiKeyStore::new(Arc::new(open_store(db.as_deref()).await?));
            let (key, token) = keys.create(&name, "operator", None, "cli").await?;
            let _ = store
                .audit("cli", "create", "api_key", Some(&key.name), &json!(null))
                .await;
            println!("{token}");
        }
        HaSyncCommands::Peer {
            url,
            pin,
            key_stdin,
        } => {
            let key = if key_stdin {
                Some(key_from(&mut std::io::stdin())?)
            } else {
                None
            };
            ha_sync::save_sync_settings(
                &store,
                &ha_sync::SyncInput {
                    peer_url: Some(url),
                    peer_pin: Some(pin),
                    api_key: key,
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            println!("peer saved");
        }
        HaSyncCommands::Push { state } => {
            let v = on_off(&state)?;
            ha_sync::save_sync_settings(
                &store,
                &ha_sync::SyncInput {
                    push: Some(v),
                    ..Default::default()
                },
            )
            .await
            .map_err(e)?;
            println!("configuration sync push: {}", if v { "on" } else { "off" });
        }
        HaSyncCommands::PushNow { dry_run } => {
            if dry_run {
                let p = web_sync::plan_store(&store).await?;
                println!("peer:     {}", p.peer);
                println!("sections: {}", p.sections.join(","));
                println!("hash:     {}", p.hash);
                println!("peer already has it: {}", p.already_pushed);
            } else {
                let p = web_sync::push_store(&store, true).await?;
                println!(
                    "pushed {} ({}): {}",
                    p.sections.join(","),
                    p.hash,
                    p.message
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct W {
        #[command(subcommand)]
        c: HaSyncCommands,
    }

    fn parse(a: &[&str]) -> Result<HaSyncCommands, clap::Error> {
        W::try_parse_from(std::iter::once("ha-sync").chain(a.iter().copied())).map(|w| w.c)
    }

    #[test]
    fn arguments() {
        assert!(matches!(
            parse(&["status", "--json"]).unwrap(),
            HaSyncCommands::Status { json: true }
        ));
        match parse(&["make-key"]).unwrap() {
            HaSyncCommands::MakeKey { name } => assert_eq!(name, "ha-sync"),
            _ => panic!(),
        }
        match parse(&[
            "peer",
            "--url",
            "https://10.0.0.2",
            "--pin",
            "sha256//x=",
            "--key-stdin",
        ])
        .unwrap()
        {
            HaSyncCommands::Peer {
                url,
                pin,
                key_stdin,
            } => {
                assert_eq!(
                    (url.as_str(), pin.as_str(), key_stdin),
                    ("https://10.0.0.2", "sha256//x=", true)
                );
            }
            _ => panic!(),
        }
        // the key is never an argument
        assert!(parse(&["peer", "--url", "u", "--pin", "p", "--key", "k"]).is_err());
        assert!(parse(&["peer", "--url", "u"]).is_err());
        assert!(matches!(
            parse(&["push-now", "--dry-run"]).unwrap(),
            HaSyncCommands::PushNow { dry_run: true }
        ));
        assert!(parse(&["bogus"]).is_err());
    }

    #[test]
    fn values() {
        assert!(on_off("on").unwrap() && !on_off("OFF").unwrap());
        assert!(on_off("maybe").is_err());
        assert_eq!(standby_mode("passive").unwrap(), "passive");
        assert_eq!(standby_mode("off").unwrap(), "off");
        assert_eq!(standby_mode("vrrp").unwrap(), "vrrp");
        assert!(standby_mode("active").is_err());
        assert_eq!(
            key_from(&mut "pat_abc123\n".as_bytes()).unwrap(),
            "pat_abc123"
        );
        assert!(key_from(&mut "".as_bytes()).is_err());
        assert!(key_from(&mut "two words".as_bytes()).is_err());
    }

    #[tokio::test]
    async fn the_same_refusals_as_the_api() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        ha::save_settings(
            &s,
            &ha::SettingsInput {
                standby: Some(standby_mode("passive").unwrap().into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let r = ha_sync::save_sync_settings(
            &s,
            &ha_sync::SyncInput {
                push: Some(true),
                ..Default::default()
            },
        )
        .await;
        assert!(r.unwrap_err().to_string().contains("passive standby"));
    }

    #[tokio::test]
    async fn make_key_creates_an_operator_key() {
        let s = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        let (k, t) = patronus_web::apikeys::ApiKeyStore::new(s.clone())
            .create("ha-sync", "operator", None, "cli")
            .await
            .unwrap();
        assert_eq!(k.scope, "operator");
        assert!(!t.is_empty());
    }
}
