//! `patronus interface list|set|up|down`: the Interfaces page from the command line.
//!
//! No logic of its own: it drives `patronus_network::interfaces_admin::InterfacesManager`, the
//! same code the web page uses (validation, the anti-lockout check, config history, apply, undo
//! when the apply fails). The anti-lockout check knows which port you are using when you are
//! connected over SSH (`$SSH_CONNECTION`).

use super::apply::open_store;
use super::fwrules::OUTPUT_JSON;
use super::secret::read_secret;
use crate::areas::interface::*;
use patronus_config::ApplyReport;
use patronus_network::dhcp_client;
use patronus_network::interfaces_admin::{
    BondBody, BridgeBody, InterfaceUpdate, InterfacesManager, OverlayBody, PppoeBody, VlanBody,
    LOCKOUT,
};
use patronus_network::netconf::NetConfig;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// The address of the person at the other end of an SSH session, if this is one.
fn ssh_client() -> Option<IpAddr> {
    std::env::var("SSH_CONNECTION")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn explain(e: anyhow::Error) -> anyhow::Error {
    let m = e.to_string();
    if m.starts_with(LOCKOUT) {
        anyhow::anyhow!("{m}\nNothing was changed. Add --force if you are sure.")
    } else if m.contains("no such interface") {
        anyhow::anyhow!("{m}. See `patronus interface list` for the port names")
    } else if m.contains("Invalid ") {
        anyhow::anyhow!(
            "{m}\nNothing was changed. See `patronus interface list` for the ports and `--help` for the allowed values"
        )
    } else if m.starts_with("failed to apply") {
        anyhow::anyhow!(
            "{m}\nNothing was changed: the previous settings were put back. Fix the settings and run the command again"
        )
    } else {
        e
    }
}

fn said(rep: &ApplyReport) {
    for w in &rep.warnings {
        eprintln!("warning: {w}");
    }
}

fn changes(old: &serde_json::Value, new: &serde_json::Value) -> Vec<String> {
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else {
        return Vec::new();
    };
    n.iter()
        .filter(|(k, _)| !matches!(k.as_str(), "force" | "repin"))
        .filter(|(k, v)| o.get(*k) != Some(v))
        .map(|(k, v)| {
            let was = o.get(k).cloned().unwrap_or_default();
            format!("{k}: {was} -> {v}")
        })
        .collect()
}

pub async fn run(action: InterfaceCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = Arc::new(open_store(db.as_deref()).await?);
    let firewall: Arc<dyn patronus_config::Applier> = Arc::new(patronus_config::DryGuard(
        Arc::new(patronus_firewall::FirewallApplier),
    ));
    let mgr = InterfacesManager::system(store.clone(), firewall).with_actor("cli");
    dispatch(&mgr, &store, action).await
}

/// Run one command against a manager (the real one, or one with a fake applier in the tests).
pub async fn dispatch(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    action: InterfaceCommands,
) -> anyhow::Result<()> {
    match action {
        InterfaceCommands::List { output } => list(mgr, &output).await,
        InterfaceCommands::Set(s) => set(mgr, store, s).await,
        InterfaceCommands::Up(s) => switch(mgr, store, s, true).await,
        InterfaceCommands::Down(s) => switch(mgr, store, s, false).await,
        InterfaceCommands::Vlan { action } => match action {
            VlanCommands::Add(a) => vlan_add(mgr, store, a).await,
            VlanCommands::Remove(r) => remove(mgr, "vlans", "VLAN", r).await,
        },
        InterfaceCommands::Bond { action } => match action {
            BondCommands::Add(a) => bond_add(mgr, store, a).await,
            BondCommands::Remove(r) => remove(mgr, "bonds", "bond", r).await,
        },
        InterfaceCommands::Bridge { action } => match action {
            BridgeCommands::Add(a) => bridge_add(mgr, store, a).await,
            BridgeCommands::Remove(r) => remove(mgr, "bridges", "bridge", r).await,
        },
        InterfaceCommands::Overlay { action } => match action {
            OverlayCommands::Add(a) => overlay_add(mgr, store, a).await,
            OverlayCommands::Remove(r) => remove(mgr, "overlays", "tunnel link", r).await,
        },
        InterfaceCommands::Pppoe { action } => match action {
            PppoeCommands::Set(a) => pppoe_set(mgr, store, a).await,
            PppoeCommands::Remove(r) => remove(mgr, "pppoe", "PPPoE line", r).await,
        },
        InterfaceCommands::DhcpClient(c) => dhcp_client_set(mgr, store, c).await,
        InterfaceCommands::InstallerNetwork(c) => installer_network_set(mgr, store, c).await,
    }
}

async fn load(store: &patronus_config::ConfigStore) -> anyhow::Result<NetConfig> {
    NetConfig::load(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// "added", "changed" or "already like this", from the stored row before and after.
fn outcome<T: PartialEq>(before: &Option<T>, after: &Option<T>) -> &'static str {
    match (before, after) {
        (Some(b), Some(a)) if b == a => "already",
        (Some(_), _) => "changed",
        _ => "added",
    }
}

fn report(what: &str, name: &str, how: &str, rep: &ApplyReport) {
    if how == "already" {
        println!("{what} {name} was already set up like this: nothing changed");
    } else {
        println!("{what} {name} {how} and applied");
    }
    said(rep);
}

fn gone_hint(e: anyhow::Error) -> anyhow::Error {
    explain(e)
}

async fn vlan_add(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    a: VlanAdd,
) -> anyhow::Result<()> {
    let name = a
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("{}.{}", a.parent, a.vlan_id));
    let find = |c: &NetConfig| c.vlans.iter().find(|v| v.name == name).cloned();
    let before = find(&load(store).await?);
    let rep = mgr
        .upsert_vlan(
            VlanBody {
                name: Some(name.clone()),
                parent: a.parent,
                vlan_id: a.vlan_id,
                protocol: Some(a.protocol),
                enabled: None,
                description: a.description,
                force: a.force,
            },
            ssh_client(),
        )
        .await
        .map_err(gone_hint)?;
    let after = find(&load(store).await?);
    report("VLAN", &name, outcome(&before, &after), &rep);
    Ok(())
}

async fn bond_add(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    a: BondAdd,
) -> anyhow::Result<()> {
    let name = a.name.trim().to_string();
    let find = |c: &NetConfig| c.bonds.iter().find(|v| v.name == name).cloned();
    let before = find(&load(store).await?);
    let rep = mgr
        .upsert_bond(
            BondBody {
                name: a.name,
                mode: Some(a.mode),
                miimon: Some(a.miimon),
                lacp_rate: a.lacp_rate,
                xmit_hash_policy: a.hash_policy,
                primary: a.primary,
                members: a.ports,
                enabled: None,
                description: a.description,
                force: a.force,
            },
            ssh_client(),
        )
        .await
        .map_err(gone_hint)?;
    let after = find(&load(store).await?);
    report("bond", &name, outcome(&before, &after), &rep);
    Ok(())
}

async fn bridge_add(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    a: BridgeAdd,
) -> anyhow::Result<()> {
    let name = a.name.trim().to_string();
    let find = |c: &NetConfig| c.bridges.iter().find(|v| v.name == name).cloned();
    let before = find(&load(store).await?);
    let rep = mgr
        .upsert_bridge(
            BridgeBody {
                name: a.name,
                stp: a.stp,
                members: a.ports,
                enabled: None,
                description: a.description,
                force: a.force,
            },
            ssh_client(),
        )
        .await
        .map_err(gone_hint)?;
    let after = find(&load(store).await?);
    report("bridge", &name, outcome(&before, &after), &rep);
    Ok(())
}

async fn overlay_add(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    a: OverlayAdd,
) -> anyhow::Result<()> {
    let name = a.name.trim().to_string();
    let find = |c: &NetConfig| c.overlays.iter().find(|v| v.name == name).cloned();
    let before = find(&load(store).await?);
    let rep = mgr
        .upsert_overlay(
            OverlayBody {
                name: a.name,
                kind: a.kind,
                local: a.local,
                remote: a.remote,
                key: a.key,
                port: None,
                ttl: None,
                enabled: None,
                description: a.description,
                force: a.force,
            },
            ssh_client(),
        )
        .await
        .map_err(gone_hint)?;
    let after = find(&load(store).await?);
    report("tunnel link", &name, outcome(&before, &after), &rep);
    Ok(())
}

async fn pppoe_set(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    a: PppoeSet,
) -> anyhow::Result<()> {
    let name = a.name.trim().to_string();
    let find = |c: &NetConfig| c.pppoe.iter().find(|v| v.name == name).cloned();
    let before = find(&load(store).await?);
    // a link that exists keeps its password unless a new one is given (as on the page)
    let password = if a.password_file.is_none() && before.is_some() {
        String::new()
    } else {
        read_secret("PPPoE password", a.password_file.as_deref(), true)?
    };
    let rep = mgr
        .upsert_pppoe(
            PppoeBody {
                name: a.name,
                parent: a.parent,
                username: a.username,
                password,
                service_name: a.service_name,
                mtu: Some(a.mtu),
                default_route: Some(a.default_route == "on"),
                use_peer_dns: Some(a.use_peer_dns == "on"),
                ipv6: a.ipv6,
                enabled: None,
                description: a.description,
                force: a.force,
            },
            ssh_client(),
        )
        .await
        .map_err(gone_hint)?;
    let after = find(&load(store).await?);
    report("PPPoE line", &name, outcome(&before, &after), &rep);
    Ok(())
}

async fn remove(
    mgr: &InterfacesManager,
    kind: &str,
    what: &str,
    r: VirtualRemove,
) -> anyhow::Result<()> {
    let rep = mgr
        .delete_virtual(kind, &r.name, ssh_client(), r.force)
        .await
        .map_err(|e| {
            let m = e.to_string();
            if m.contains("no ") && m.contains(" named ") {
                anyhow::anyhow!(
                    "there is no {what} named {:?}: nothing was removed. See `patronus interface list` for the names",
                    r.name
                )
            } else {
                gone_hint(e)
            }
        })?;
    println!("{what} {} removed and applied", r.name);
    said(&rep);
    Ok(())
}

async fn dhcp_client_set(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    c: DhcpClientSet,
) -> anyhow::Result<()> {
    let want = if c.client == "auto" {
        ""
    } else {
        c.client.as_str()
    };
    let now = store
        .load_system_config(dhcp_client::CLIENT_KEY)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .unwrap_or_default();
    if now == want {
        println!("The DHCP client is already {}: nothing changed", c.client);
        return Ok(());
    }
    let rep = mgr.set_dhcp_client(want).await.map_err(explain)?;
    println!("DHCP client set to {} and applied", c.client);
    said(&rep);
    Ok(())
}

async fn installer_network_set(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    c: InstallerNetworkSet,
) -> anyhow::Result<()> {
    let before = mgr.system_dhcpcd_settings().await?;
    let rep = mgr
        .set_system_dhcpcd(&c.mode, &c.conf, &c.run_dir)
        .await
        .map_err(explain)?;
    let after = mgr.system_dhcpcd_settings().await?;
    let _ = store;
    if before == after {
        println!(
            "The installer network is already set to {}: nothing changed",
            c.mode
        );
    } else {
        println!("Installer network set to {} and applied", c.mode);
    }
    said(&rep);
    Ok(())
}

async fn list(mgr: &InterfacesManager, output: &str) -> anyhow::Result<()> {
    let v = mgr.overview(ssh_client()).await?;
    let devices = v["devices"].as_array().cloned().unwrap_or_default();
    if output == OUTPUT_JSON {
        println!("{}", serde_json::to_string_pretty(&devices)?);
        return Ok(());
    }
    if devices.is_empty() {
        println!("No network ports found.");
        return Ok(());
    }
    println!(
        "{:<12} {:<10} {:<6} {:<8} {:<10} ADDRESSES",
        "NAME", "TYPE", "STATE", "ROLE", "IPV4"
    );
    for d in &devices {
        let s = |k: &str| d[k].as_str().unwrap_or("").to_string();
        let role = d["config"]["role"].as_str().unwrap_or("-");
        let mode = d["config"]["ipv4_mode"].as_str().unwrap_or("-");
        let addrs: Vec<String> = d["addresses"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x["address"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let state = if d["up"].as_bool().unwrap_or(false) {
            "up"
        } else {
            "down"
        };
        println!(
            "{:<12} {:<10} {:<6} {:<8} {:<10} {}",
            s("name"),
            s("kind"),
            state,
            role,
            mode,
            if addrs.is_empty() {
                "none".to_string()
            } else {
                addrs.join(", ")
            }
        );
    }
    if let Some(m) = v["missing"].as_array().filter(|m| !m.is_empty()) {
        let names: Vec<&str> = m.iter().filter_map(|x| x.as_str()).collect();
        println!(
            "Set up but not present: {} (card missing or link not created yet)",
            names.join(", ")
        );
    }
    Ok(())
}

async fn set(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    s: InterfaceSet,
) -> anyhow::Result<()> {
    let cfg = NetConfig::load(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let existing = cfg.iface(&s.name).cloned();
    let mut u = existing
        .as_ref()
        .map(InterfaceUpdate::from_config)
        .unwrap_or_default();
    if existing.is_none() {
        // a port that has no row yet: the web form starts from "enabled, not managed"
        u.enabled = None;
    }
    let before = serde_json::to_value(&u)?;
    if let Some(r) = s.role {
        u.role = Some(r).filter(|r| !r.trim().is_empty());
    }
    if let Some(m) = s.ipv4_mode {
        u.ipv4_mode = m;
    }
    if !s.ipv4.is_empty() {
        u.ipv4 = s.ipv4;
    }
    if let Some(g) = s.gateway4 {
        u.gateway4 = Some(g);
    }
    if let Some(m) = s.ipv6_mode {
        u.ipv6_mode = m;
    }
    if !s.ipv6.is_empty() {
        u.ipv6 = s.ipv6;
    }
    if let Some(g) = s.gateway6 {
        u.gateway6 = Some(g);
    }
    if !s.pd_downstream.is_empty() {
        u.pd_downstream = s.pd_downstream;
    }
    if let Some(m) = s.mtu {
        u.mtu = Some(m);
    }
    if let Some(m) = s.mac {
        u.mac = Some(m);
    }
    if let Some(d) = s.description {
        u.description = Some(d);
    }
    if let Some(m) = s.metric {
        u.metric = Some(m);
    }
    if let Some(r) = s.reply_to {
        u.reply_to = Some(r == "on");
    }
    if let Some(d) = s.dhcp6_duid {
        u.dhcp6_duid = Some(d);
    }
    if let Some(i) = s.dhcp6_iaid {
        u.dhcp6_iaid = Some(i);
    }
    u.repin = s.repin;
    u.force = s.force;
    let after = serde_json::to_value(&u)?;
    let diff = changes(&before, &after);
    if existing.is_some() && diff.is_empty() && !s.repin {
        println!("{} already has these settings: nothing changed", s.name);
        return Ok(());
    }
    let rep = mgr
        .update_interface(&s.name, u, ssh_client())
        .await
        .map_err(explain)?;
    println!("{} changed and applied:", s.name);
    if existing.is_none() {
        println!("  new port settings stored");
    }
    for c in diff {
        println!("  {c}");
    }
    if s.repin {
        println!("  card recorded for this name");
    }
    said(&rep);
    Ok(())
}

async fn switch(
    mgr: &InterfacesManager,
    store: &patronus_config::ConfigStore,
    s: InterfaceSwitch,
    on: bool,
) -> anyhow::Result<()> {
    let cfg = NetConfig::load(store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let word = if on { "on" } else { "off" };
    let stored_same = cfg.iface(&s.name).is_some_and(|i| i.enabled == on);
    if stored_same {
        let live = mgr
            .list_template()
            .await?
            .into_iter()
            .find(|i| i.name == s.name)
            .map(|i| i.enabled);
        if live == Some(on) {
            println!("{} is already switched {word}: nothing changed", s.name);
            return Ok(());
        }
    }
    let rep = mgr
        .set_enabled(&s.name, on, ssh_client(), s.force)
        .await
        .map_err(explain)?;
    println!("{} switched {word} and applied", s.name);
    said(&rep);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use patronus_config::{Applier, ConfigStore, Phase};
    use patronus_network::linkstate::Cmd;
    use patronus_network::system_dhcpcd;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// An applier that only counts: the store is what the tests read back.
    struct Count(AtomicU32);
    #[async_trait::async_trait]
    impl Applier for Count {
        fn name(&self) -> &'static str {
            "interfaces"
        }
        fn phase(&self) -> Phase {
            Phase::Interfaces
        }
        async fn apply(
            &self,
            _s: &patronus_config::ConfigStore,
        ) -> patronus_core::Result<ApplyReport> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &patronus_config::ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    /// A kernel that reports nothing: the ports are the ones the store already has.
    struct NoKernel;
    #[async_trait::async_trait]
    impl Cmd for NoKernel {
        async fn run(&self, prog: &str, _: &[String]) -> patronus_core::Result<String> {
            Err(patronus_core::Error::Network(format!("{prog}: not here")))
        }
    }

    #[derive(Parser)]
    struct Top {
        #[command(subcommand)]
        c: InterfaceCommands,
    }

    async fn rig() -> (InterfacesManager, Arc<ConfigStore>, Arc<Count>) {
        let store = Arc::new(ConfigStore::open_in_memory().await.unwrap());
        for (p, r) in [
            ("eth0", Some("wan")),
            ("eth1", None),
            ("eth2", None),
            ("eth3", None),
        ] {
            store.set_interface_role(p, r).await.unwrap();
        }
        let ap = Arc::new(Count(AtomicU32::new(0)));
        let fw = Arc::new(Count(AtomicU32::new(0)));
        let m = InterfacesManager::new(store.clone(), ap.clone(), fw, Arc::new(NoKernel))
            .with_actor("cli");
        (m, store, ap)
    }

    async fn run_cmd(m: &InterfacesManager, store: &ConfigStore, line: &str) -> anyhow::Result<()> {
        let mut argv = vec!["t"];
        argv.extend(line.split_whitespace());
        let top = Top::try_parse_from(argv).unwrap_or_else(|e| panic!("{line}: {e}"));
        dispatch(m, store, top.c).await
    }

    fn refused(line: &str) -> String {
        let mut argv = vec!["t"];
        argv.extend(line.split_whitespace());
        Top::try_parse_from(argv)
            .err()
            .expect("must be refused")
            .to_string()
    }

    #[tokio::test]
    #[cfg(feature = "vlan")]
    async fn vlan_add_stores_the_row_applies_and_a_rerun_changes_nothing() {
        let (m, store, ap) = rig().await;
        run_cmd(&m, &store, "vlan add eth1 --vlan-id 20")
            .await
            .unwrap();
        let c = NetConfig::load(&store).await.unwrap();
        let v = c
            .vlans
            .iter()
            .find(|v| v.name == "eth1.20")
            .expect("stored");
        assert_eq!(
            (v.parent.as_str(), v.vlan_id, v.protocol.as_str(), v.enabled),
            ("eth1", 20, "802.1q", true),
            "the default type is the shared one"
        );
        assert_eq!(ap.0.load(Ordering::SeqCst), 1, "applied once");
        run_cmd(
            &m,
            &store,
            "vlan add eth1 --vlan-id 21 --type 802.1ad --name guests --description Guests",
        )
        .await
        .unwrap();
        let c = NetConfig::load(&store).await.unwrap();
        let g = c.vlans.iter().find(|v| v.name == "guests").unwrap();
        assert_eq!(
            (g.protocol.as_str(), g.description.as_deref()),
            ("802.1ad", Some("Guests"))
        );
        assert_eq!(c.vlans.len(), 2);
        // same again: the stored row is the same
        let before = NetConfig::load(&store).await.unwrap().vlans;
        run_cmd(
            &m,
            &store,
            "vlan add eth1 --vlan-id 21 --type 802.1ad --name guests --description Guests",
        )
        .await
        .unwrap();
        assert_eq!(NetConfig::load(&store).await.unwrap().vlans, before);
    }

    #[tokio::test]
    #[cfg(feature = "vlan")]
    async fn vlan_add_refuses_bad_values_and_changes_nothing() {
        let (m, store, ap) = rig().await;
        assert!(refused("vlan add eth1 --vlan-id 5000").contains("5000"));
        assert!(refused("vlan add eth1 --vlan-id 0").contains("0"));
        let e = refused("vlan add eth1 --vlan-id 20 --type 802.1x");
        assert!(
            e.contains("802.1q") && e.contains("802.1ad"),
            "lists the allowed: {e}"
        );
        assert!(refused("vlan add eth1").contains("--vlan-id"));
        let e = run_cmd(&m, &store, "vlan add nosuchnic0 --vlan-id 20")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("nosuchnic0") && e.contains("Nothing was changed"),
            "{e}"
        );
        assert!(NetConfig::load(&store).await.unwrap().vlans.is_empty());
        assert_eq!(ap.0.load(Ordering::SeqCst), 0, "nothing was applied");
    }

    #[tokio::test]
    #[cfg(feature = "vlan")]
    async fn vlan_remove_deletes_the_row_and_an_unknown_name_is_an_error() {
        let (m, store, _) = rig().await;
        run_cmd(&m, &store, "vlan add eth1 --vlan-id 20")
            .await
            .unwrap();
        run_cmd(&m, &store, "vlan remove eth1.20").await.unwrap();
        assert!(NetConfig::load(&store).await.unwrap().vlans.is_empty());
        let e = run_cmd(&m, &store, "vlan remove eth1.20")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no VLAN named") && e.contains("interface list"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn bond_bridge_and_overlay_are_stored_with_the_shared_defaults() {
        let (m, store, _) = rig().await;
        run_cmd(&m, &store, "bond add bond0 --port eth1 --port eth2")
            .await
            .unwrap();
        run_cmd(&m, &store, "bridge add br0 --port eth3 --stp")
            .await
            .unwrap();
        run_cmd(
            &m,
            &store,
            "overlay add gre0 --kind gre --remote 203.0.113.9 --key 7",
        )
        .await
        .unwrap();
        let c = NetConfig::load(&store).await.unwrap();
        let b = &c.bonds[0];
        assert_eq!(
            (b.mode.as_str(), b.miimon, b.members.clone()),
            (
                netconf_default_mode(),
                patronus_network::netconf::DEFAULT_MIIMON,
                vec!["eth1".to_string(), "eth2".to_string()]
            )
        );
        assert!(c.bridges[0].stp && c.bridges[0].members == ["eth3"]);
        assert_eq!(
            (
                c.overlays[0].kind.as_str(),
                c.overlays[0].remote.as_str(),
                c.overlays[0].key
            ),
            ("gre", "203.0.113.9", Some(7))
        );
        // wrong values never reach the store
        assert!(refused("bond add b1 --port eth1 --mode fastest").contains("802.3ad"));
        assert!(refused("bond add b1").contains("--port"));
        assert!(refused("overlay add o1 --kind ipsec --remote 1.2.3.4").contains("vxlan"));
        let e = run_cmd(&m, &store, "bond add b1 --port eth1")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("already a member"), "{e}");
        run_cmd(&m, &store, "bond remove bond0").await.unwrap();
        run_cmd(&m, &store, "bridge remove br0").await.unwrap();
        run_cmd(&m, &store, "overlay remove gre0").await.unwrap();
        let c = NetConfig::load(&store).await.unwrap();
        assert!(c.bonds.is_empty() && c.bridges.is_empty() && c.overlays.is_empty());
    }

    fn netconf_default_mode() -> &'static str {
        patronus_network::netconf::DEFAULT_BOND_MODE
    }

    #[tokio::test]
    #[cfg(feature = "pppoe")]
    async fn pppoe_set_reads_the_password_from_a_file_and_keeps_it_on_a_change() {
        let (m, store, _) = rig().await;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("pw");
        std::fs::write(&f, "s3cret\n").unwrap();
        let line = format!(
            "pppoe set ppp0 --port eth0 --username me@isp --password-file {}",
            f.display()
        );
        run_cmd(&m, &store, &line).await.unwrap();
        let p = NetConfig::load(&store).await.unwrap().pppoe[0].clone();
        assert_eq!(
            (p.password.as_str(), p.mtu, p.default_route, p.use_peer_dns),
            (
                "s3cret",
                patronus_network::netconf::DEFAULT_PPPOE_MTU,
                true,
                true
            )
        );
        // a change without a password file keeps the stored one
        run_cmd(
            &m,
            &store,
            "pppoe set ppp0 --port eth0 --username me@isp --mtu 1400 --default-route off",
        )
        .await
        .unwrap();
        let p = NetConfig::load(&store).await.unwrap().pppoe[0].clone();
        assert_eq!(
            (p.password.as_str(), p.mtu, p.default_route),
            ("s3cret", 1400, false)
        );
        assert!(refused("pppoe set ppp0 --port eth0 --username x --mtu 100").contains("100"));
        assert!(refused("pppoe set ppp0 --port eth0").contains("--username"));
        run_cmd(&m, &store, "pppoe remove ppp0").await.unwrap();
        assert!(NetConfig::load(&store).await.unwrap().pppoe.is_empty());
    }

    #[tokio::test]
    async fn dhcp_client_and_installer_network_are_stored() {
        let (m, store, ap) = rig().await;
        run_cmd(&m, &store, "dhcp-client udhcpc").await.unwrap();
        assert_eq!(
            store
                .load_system_config(dhcp_client::CLIENT_KEY)
                .await
                .unwrap()
                .as_deref(),
            Some("udhcpc")
        );
        let n = ap.0.load(Ordering::SeqCst);
        run_cmd(&m, &store, "dhcp-client udhcpc").await.unwrap();
        assert_eq!(
            ap.0.load(Ordering::SeqCst),
            n,
            "already: nothing applied again"
        );
        run_cmd(&m, &store, "dhcp-client auto").await.unwrap();
        assert_eq!(
            store
                .load_system_config(dhcp_client::CLIENT_KEY)
                .await
                .unwrap()
                .as_deref(),
            Some("")
        );
        assert!(refused("dhcp-client dhclient").contains("udhcpc"));
        run_cmd(&m, &store, "installer-network leave")
            .await
            .unwrap();
        assert_eq!(
            store
                .load_system_config(system_dhcpcd::MODE_KEY)
                .await
                .unwrap()
                .as_deref(),
            Some("leave")
        );
        assert!(refused("installer-network sometimes").contains("release"));
    }
}
