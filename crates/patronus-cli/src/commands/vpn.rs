//! `patronus vpn wireguard ...`: WireGuard tunnels, peers and client configs from the command
//! line (USE=wireguard). Same code path as the VPN page and `/api/vpn/wireguard*`:
//! `patronus_network::wireguard` validates and stores, `patronus_network::vpn::change`
//! snapshots, applies (WireGuard + firewall), audits and undoes the change if the apply fails.

use super::apply::open_store;
use super::output::{print_json, print_table, Output};
use crate::areas::vpn::{
    Cmd, ConfigCommands, PeerCommands, TunnelCommands, VpnCommands, WireguardCommands,
};
use patronus_config::{Applier, ConfigStore};
use patronus_network::wireguard::{self as w, ClientConfigError};
use std::path::PathBuf;
use std::sync::Arc;

/// The WireGuard applier of this build and the firewall applier a VPN change runs.
pub struct Appliers<'a> {
    pub wireguard: &'a dyn Applier,
    pub firewall: &'a dyn Applier,
}

/// The error text without the "Configuration error: " wrapper of the library's error type.
fn plain(e: patronus_core::Error) -> anyhow::Error {
    match e {
        patronus_core::Error::Config(m) => anyhow::anyhow!("{m}"),
        e => anyhow::anyhow!("{e}"),
    }
}

pub async fn run(cmd: Cmd, db: Option<PathBuf>) -> anyhow::Result<()> {
    let Cmd::Vpn { action } = cmd;
    let VpnCommands::Wireguard { action } = action;
    let store = Arc::new(open_store(db.as_deref()).await?);
    let appliers = patronus_network::vpn_appliers();
    let wireguard = appliers
        .iter()
        .find(|a| a.name() == "wireguard")
        .ok_or_else(|| {
            anyhow::anyhow!(
                "WireGuard support is not built into this Patronus (rebuild with USE=wireguard)"
            )
        })?;
    let firewall = patronus_firewall::FirewallApplier;
    let env = Appliers {
        wireguard: wireguard.as_ref(),
        firewall: &firewall,
    };
    match action {
        WireguardCommands::Tunnel { action } => match action {
            TunnelCommands::List { output } => tunnel_list(&store, output).await,
            TunnelCommands::Add {
                name,
                listen_port,
                addresses,
                endpoint,
                client_dns,
                client_allowed_ips,
                mtu,
                description,
                disabled,
            } => {
                let input = w::InterfaceInput {
                    name,
                    enabled: disabled.then_some(false),
                    listen_port,
                    addresses,
                    mtu,
                    endpoint,
                    client_dns,
                    client_allowed_ips,
                    description,
                    regenerate_key: None,
                };
                println!("{}", tunnel_add(&store, &env, input).await?);
                Ok(())
            }
            TunnelCommands::Edit {
                name,
                new_name,
                listen_port,
                addresses,
                endpoint,
                client_dns,
                client_allowed_ips,
                mtu,
                description,
                enable,
                disable,
                new_key,
            } => {
                let input = w::InterfaceInput {
                    name: new_name,
                    enabled: if enable {
                        Some(true)
                    } else if disable {
                        Some(false)
                    } else {
                        None
                    },
                    listen_port,
                    addresses,
                    mtu,
                    endpoint,
                    client_dns,
                    client_allowed_ips,
                    description,
                    regenerate_key: new_key.then_some(true),
                };
                println!("{}", tunnel_edit(&store, &env, &name, input).await?);
                Ok(())
            }
            TunnelCommands::Delete { name } => {
                println!("{}", tunnel_delete(&store, &env, &name).await?);
                Ok(())
            }
        },
        WireguardCommands::Peer { action } => match action {
            PeerCommands::List { tunnel, output } => {
                peer_list(&store, tunnel.as_deref(), output).await
            }
            PeerCommands::Add {
                name,
                tunnel,
                public_key,
                allowed_ips,
                endpoint,
                persistent_keepalive,
                preshared_key,
                description,
                disabled,
            } => {
                let input = w::PeerInput {
                    interface: tunnel,
                    name: Some(name),
                    enabled: disabled.then_some(false),
                    public_key,
                    allowed_ips,
                    endpoint,
                    persistent_keepalive,
                    preshared_key: preshared_key.then_some(true),
                    description,
                };
                println!("{}", peer_add(&store, &env, input).await?);
                Ok(())
            }
            PeerCommands::Edit {
                id,
                name,
                tunnel,
                public_key,
                allowed_ips,
                endpoint,
                persistent_keepalive,
                preshared_key,
                no_preshared_key,
                description,
                enable,
                disable,
            } => {
                let input = w::PeerInput {
                    interface: tunnel,
                    name,
                    enabled: if enable {
                        Some(true)
                    } else if disable {
                        Some(false)
                    } else {
                        None
                    },
                    public_key,
                    allowed_ips,
                    endpoint,
                    persistent_keepalive,
                    preshared_key: if preshared_key {
                        Some(true)
                    } else if no_preshared_key {
                        Some(false)
                    } else {
                        None
                    },
                    description,
                };
                println!("{}", peer_edit(&store, &env, id, input).await?);
                Ok(())
            }
            PeerCommands::Delete { id } => {
                println!("{}", peer_delete(&store, &env, id).await?);
                Ok(())
            }
        },
        WireguardCommands::Config { action } => match action {
            ConfigCommands::Show { peer } => {
                print!("{}", config_show(&store, peer).await?);
                Ok(())
            }
        },
    }
}

fn yes(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

fn dash(s: &Option<String>) -> String {
    s.clone()
        .filter(|x| !x.is_empty())
        .unwrap_or_else(|| "-".into())
}

pub async fn tunnel_list(store: &ConfigStore, output: Output) -> anyhow::Result<()> {
    let tunnels = w::list_interfaces(store).await.map_err(plain)?;
    if output.is_json() {
        // the same objects as `wireguard.tunnels` of GET /api/vpn (no private key)
        return print_json(&tunnels);
    }
    if tunnels.is_empty() {
        println!("No WireGuard tunnels. Add one with `patronus vpn wireguard tunnel add`.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = tunnels
        .iter()
        .map(|t| {
            vec![
                t.name.clone(),
                yes(t.enabled),
                t.listen_port.to_string(),
                t.addresses.clone(),
                dash(&t.endpoint),
                t.public_key.clone(),
                dash(&t.description),
            ]
        })
        .collect();
    print_table(
        &[
            "Interface",
            "Enabled",
            "Listen port",
            "Tunnel addresses",
            "Public endpoint",
            "Public key",
            "Description",
        ],
        &rows,
    );
    Ok(())
}

pub async fn tunnel_add(
    store: &Arc<ConfigStore>,
    env: &Appliers<'_>,
    input: w::InterfaceInput,
) -> anyhow::Result<String> {
    let name = patronus_network::vpn::change(
        store,
        env.wireguard,
        env.firewall,
        "cli",
        "add WireGuard tunnel",
        |s| async move { w::save_interface(&s, None, &input).await },
    )
    .await
    .map_err(strip)?;
    let t = w::list_interfaces(store)
        .await
        .map_err(plain)?
        .into_iter()
        .find(|t| t.name == name);
    Ok(match t {
        Some(t) => {
            format!(
            "added WireGuard tunnel {} and applied it: listen port {}, addresses {}, public key {}",
            t.name,
            t.listen_port,
            if t.addresses.is_empty() { "none yet" } else { &t.addresses },
            t.public_key
        )
        }
        None => format!("added WireGuard tunnel {name} and applied it"),
    })
}

/// What differs between two listings of the same object, one `field: old -> new` per line.
fn differences(old: &serde_json::Value, new: &serde_json::Value) -> Vec<String> {
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else {
        return Vec::new();
    };
    n.iter()
        .filter(|(k, v)| o.get(*k) != Some(v))
        .map(|(k, v)| {
            let was = o.get(k).cloned().unwrap_or_default();
            format!("  {k}: {was} -> {v}")
        })
        .collect()
}

/// Change a tunnel: the options that are `Some` replace the stored value (the same merge the page's
/// PUT does). Says what changed, or that the tunnel already had these settings.
pub async fn tunnel_edit(
    store: &Arc<ConfigStore>,
    env: &Appliers<'_>,
    name: &str,
    input: w::InterfaceInput,
) -> anyhow::Result<String> {
    let find = |all: Vec<w::WgInterface>, n: &str| all.into_iter().find(|t| t.name == n);
    let Some(old) = find(w::list_interfaces(store).await.map_err(plain)?, name) else {
        anyhow::bail!("no WireGuard tunnel {name:?} (see `patronus vpn wireguard tunnel list`)");
    };
    let n = name.to_string();
    let new_name = patronus_network::vpn::change(
        store,
        env.wireguard,
        env.firewall,
        "cli",
        "edit WireGuard tunnel",
        |s| async move { w::save_interface(&s, Some(&n), &input).await },
    )
    .await
    .map_err(strip)?;
    let Some(new) = find(w::list_interfaces(store).await.map_err(plain)?, &new_name) else {
        anyhow::bail!("WireGuard tunnel {new_name} vanished after the change");
    };
    let diff = differences(&serde_json::to_value(&old)?, &serde_json::to_value(&new)?);
    Ok(if diff.is_empty() {
        format!("WireGuard tunnel {name} already has these settings: nothing changed")
    } else {
        format!(
            "changed WireGuard tunnel {name} and applied it:\n{}",
            diff.join("\n")
        )
    })
}

/// Change a peer, same merge as the page's PUT.
pub async fn peer_edit(
    store: &Arc<ConfigStore>,
    env: &Appliers<'_>,
    id: i64,
    input: w::PeerInput,
) -> anyhow::Result<String> {
    let find = |all: Vec<w::WgPeer>| all.into_iter().find(|p| p.id == id);
    let Some(old) = find(w::list_peers(store).await.map_err(plain)?) else {
        anyhow::bail!("no WireGuard peer {id} (see `patronus vpn wireguard peer list`)");
    };
    patronus_network::vpn::change(
        store,
        env.wireguard,
        env.firewall,
        "cli",
        "edit WireGuard peer",
        |s| async move { w::save_peer(&s, Some(id), &input).await },
    )
    .await
    .map_err(strip)?;
    let Some(new) = find(w::list_peers(store).await.map_err(plain)?) else {
        anyhow::bail!("WireGuard peer {id} vanished after the change");
    };
    let diff = differences(&serde_json::to_value(&old)?, &serde_json::to_value(&new)?);
    Ok(if diff.is_empty() {
        format!(
            "WireGuard peer {} (id {id}) already has these settings: nothing changed",
            old.name
        )
    } else {
        format!(
            "changed WireGuard peer {} (id {id}) and applied it:\n{}",
            old.name,
            diff.join("\n")
        )
    })
}

pub async fn tunnel_delete(
    store: &Arc<ConfigStore>,
    env: &Appliers<'_>,
    name: &str,
) -> anyhow::Result<String> {
    let peers = w::list_peers(store)
        .await
        .map_err(plain)?
        .into_iter()
        .filter(|p| p.interface == name)
        .count();
    if !w::list_interfaces(store)
        .await
        .map_err(plain)?
        .iter()
        .any(|t| t.name == name)
    {
        anyhow::bail!("no WireGuard tunnel {name:?} (see `patronus vpn wireguard tunnel list`)");
    }
    let n = name.to_string();
    let gone = patronus_network::vpn::change(
        store,
        env.wireguard,
        env.firewall,
        "cli",
        "delete WireGuard tunnel",
        |s| async move { w::delete_interface(&s, &n).await },
    )
    .await
    .map_err(strip)?;
    if !gone {
        anyhow::bail!("no WireGuard tunnel {name:?} (see `patronus vpn wireguard tunnel list`)");
    }
    Ok(format!(
        "deleted WireGuard tunnel {name} and its {peers} peer(s), and applied that"
    ))
}

pub async fn peer_list(
    store: &ConfigStore,
    tunnel: Option<&str>,
    output: Output,
) -> anyhow::Result<()> {
    let mut peers = w::list_peers(store).await.map_err(plain)?;
    if let Some(t) = tunnel {
        peers.retain(|p| p.interface == t);
    }
    if output.is_json() {
        // the same objects as `wireguard.peers` of GET /api/vpn (no keys)
        return print_json(&peers);
    }
    if peers.is_empty() {
        println!("No WireGuard peers. Add one with `patronus vpn wireguard peer add NAME`.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = peers
        .iter()
        .map(|p| {
            vec![
                p.id.to_string(),
                p.name.clone(),
                p.interface.clone(),
                p.allowed_ips.clone(),
                dash(&p.endpoint),
                p.persistent_keepalive.map_or("-".into(), |k| k.to_string()),
                yes(p.enabled),
                yes(p.exportable),
            ]
        })
        .collect();
    print_table(
        &[
            "ID",
            "Name",
            "Tunnel",
            "Allowed IPs",
            "Endpoint",
            "Keepalive s",
            "Enabled",
            "Config",
        ],
        &rows,
    );
    Ok(())
}

pub async fn peer_add(
    store: &Arc<ConfigStore>,
    env: &Appliers<'_>,
    input: w::PeerInput,
) -> anyhow::Result<String> {
    let id = patronus_network::vpn::change(
        store,
        env.wireguard,
        env.firewall,
        "cli",
        "add WireGuard peer",
        |s| async move { w::save_peer(&s, None, &input).await },
    )
    .await
    .map_err(strip)?;
    let p = w::list_peers(store)
        .await
        .map_err(plain)?
        .into_iter()
        .find(|p| p.id == id);
    Ok(match p {
        Some(p) => format!(
            "added WireGuard peer {} (id {}) to {} and applied it: allowed IPs {}{}",
            p.name,
            p.id,
            p.interface,
            p.allowed_ips,
            if p.exportable {
                format!(
                    "\nits client config: patronus vpn wireguard config show {}",
                    p.id
                )
            } else {
                String::new()
            }
        ),
        None => format!("added WireGuard peer {id} and applied it"),
    })
}

pub async fn peer_delete(
    store: &Arc<ConfigStore>,
    env: &Appliers<'_>,
    id: i64,
) -> anyhow::Result<String> {
    let Some(peer) = w::list_peers(store)
        .await
        .map_err(plain)?
        .into_iter()
        .find(|p| p.id == id)
    else {
        anyhow::bail!("no WireGuard peer {id} (see `patronus vpn wireguard peer list`)");
    };
    let gone = patronus_network::vpn::change(
        store,
        env.wireguard,
        env.firewall,
        "cli",
        "delete WireGuard peer",
        |s| async move { w::delete_peer(&s, id).await },
    )
    .await
    .map_err(strip)?;
    if !gone {
        anyhow::bail!("no WireGuard peer {id} (see `patronus vpn wireguard peer list`)");
    }
    Ok(format!(
        "deleted WireGuard peer {} (id {id}) from {}, and applied that",
        peer.name, peer.interface
    ))
}

/// The client config text (with the private key of the peer, like the web page's download).
pub async fn config_show(store: &ConfigStore, peer: i64) -> anyhow::Result<String> {
    match w::peer_client_config(store, peer).await {
        Ok((_, cfg)) => Ok(cfg),
        Err(ClientConfigError::NoPeer(id)) => {
            anyhow::bail!("no WireGuard peer {id} (see `patronus vpn wireguard peer list`)")
        }
        Err(e) => anyhow::bail!("{e}"),
    }
}

/// `change` wraps the library error in "Configuration error: ...": say it plainly.
fn strip(e: anyhow::Error) -> anyhow::Error {
    let m = e.to_string();
    match m.strip_prefix("Configuration error: ") {
        Some(rest) => anyhow::anyhow!("{rest}"),
        None => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_config::applier::{ApplyReport, Phase};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fake {
        fail: bool,
        runs: AtomicUsize,
    }
    impl Fake {
        fn new(fail: bool) -> Self {
            Self {
                fail,
                runs: AtomicUsize::new(0),
            }
        }
    }
    #[async_trait::async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, _: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(patronus_core::Error::Config(
                    "wg: operation not permitted".into(),
                ))
            } else {
                Ok(ApplyReport::default())
            }
        }
        async fn render(&self, _: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    async fn store() -> Arc<ConfigStore> {
        Arc::new(ConfigStore::open_in_memory().await.unwrap())
    }

    fn tun(name: &str) -> w::InterfaceInput {
        w::InterfaceInput {
            name: Some(name.into()),
            addresses: Some("10.99.0.1/24".into()),
            endpoint: Some("vpn.example.org".into()),
            ..Default::default()
        }
    }

    fn peer(name: &str, tunnel: &str) -> w::PeerInput {
        w::PeerInput {
            name: Some(name.into()),
            interface: Some(tunnel.into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn tunnels_and_peers_are_added_applied_shown_and_deleted() {
        let s = store().await;
        let (vpn, fw) = (Fake::new(false), Fake::new(false));
        let env = Appliers {
            wireguard: &vpn,
            firewall: &fw,
        };
        let m = tunnel_add(&s, &env, tun("wg0")).await.unwrap();
        assert!(
            m.contains("wg0") && m.contains("listen port 51820") && m.contains("public key"),
            "{m}"
        );
        assert_eq!(
            (
                vpn.runs.load(Ordering::SeqCst),
                fw.runs.load(Ordering::SeqCst)
            ),
            (1, 1)
        );
        let e = tunnel_add(&s, &env, tun("wg0"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("already exists") && !e.contains("Configuration error"),
            "{e}"
        );

        let m = peer_add(&s, &env, peer("laptop", "wg0")).await.unwrap();
        assert!(
            m.contains("10.99.0.2/32") && m.contains("config show 1"),
            "{m}"
        );
        // the client config carries the peer's private key, the listing never does
        let cfg = config_show(&s, 1).await.unwrap();
        assert!(
            cfg.contains("[Interface]")
                && cfg.contains("PrivateKey")
                && cfg.contains("vpn.example.org:51820"),
            "{cfg}"
        );
        let json = serde_json::to_string(&w::list_peers(&s).await.unwrap()).unwrap();
        assert!(
            !json.contains("private_key") && !json.contains("PrivateKey"),
            "{json}"
        );
        let json = serde_json::to_string(&w::list_interfaces(&s).await.unwrap()).unwrap();
        assert!(!json.contains("private_key"), "{json}");

        // a peer with its own public key has no config here
        let (_, pubkey) = w::generate_keypair();
        let mut own = peer("site-b", "wg0");
        own.public_key = Some(pubkey);
        peer_add(&s, &env, own).await.unwrap();
        let e = config_show(&s, 2).await.unwrap_err().to_string();
        assert!(e.contains("its own public key"), "{e}");

        let m = peer_delete(&s, &env, 1).await.unwrap();
        assert!(m.contains("laptop"), "{m}");
        assert!(peer_delete(&s, &env, 1)
            .await
            .unwrap_err()
            .to_string()
            .contains("no WireGuard peer 1"));
        let m = tunnel_delete(&s, &env, "wg0").await.unwrap();
        assert!(m.contains("wg0") && m.contains("1 peer"), "{m}");
        assert!(tunnel_delete(&s, &env, "wg0")
            .await
            .unwrap_err()
            .to_string()
            .contains("no WireGuard tunnel"));
        assert!(w::list_interfaces(&s).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn bad_input_is_refused_and_a_failed_apply_is_undone() {
        let s = store().await;
        let (ok, fw) = (Fake::new(false), Fake::new(false));
        let env = Appliers {
            wireguard: &ok,
            firewall: &fw,
        };
        let mut bad = tun("wg0");
        bad.listen_port = Some(0);
        assert!(tunnel_add(&s, &env, bad)
            .await
            .unwrap_err()
            .to_string()
            .contains("listen port"));
        let mut bad = tun("not a name!");
        bad.addresses = None;
        assert!(tunnel_add(&s, &env, bad).await.is_err());
        let e = peer_add(&s, &env, peer("x", "wg9"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("create a WireGuard tunnel first") || e.contains("no tunnel"),
            "{e}"
        );
        assert!(w::list_interfaces(&s).await.unwrap().is_empty());

        let broken = Fake::new(true);
        let env = Appliers {
            wireguard: &broken,
            firewall: &fw,
        };
        let e = tunnel_add(&s, &env, tun("wg1"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("operation not permitted"), "{e}");
        assert!(
            w::list_interfaces(&s).await.unwrap().is_empty(),
            "the failed change must be undone"
        );
    }

    #[tokio::test]
    async fn tunnel_and_peer_edits_change_only_what_is_given_and_are_applied() {
        let s = store().await;
        let (vpn, fw) = (Fake::new(false), Fake::new(false));
        let env = Appliers {
            wireguard: &vpn,
            firewall: &fw,
        };
        tunnel_add(&s, &env, tun("wg0")).await.unwrap();
        peer_add(&s, &env, peer("laptop", "wg0")).await.unwrap();
        let t0 = w::list_interfaces(&s).await.unwrap().remove(0);
        let runs = vpn.runs.load(Ordering::SeqCst);

        // tunnel: the options given change, the rest (and the key) stay; it is applied again
        let m = tunnel_edit(
            &s,
            &env,
            "wg0",
            w::InterfaceInput {
                mtu: Some(1400),
                endpoint: Some("vpn2.example.org".into()),
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(
            m.contains("mtu") && m.contains("endpoint") && m.contains("enabled"),
            "{m}"
        );
        let t1 = w::list_interfaces(&s).await.unwrap().remove(0);
        assert_eq!(
            (t1.mtu, t1.endpoint.as_deref(), t1.enabled),
            (Some(1400), Some("vpn2.example.org"), false)
        );
        assert_eq!(
            (&t1.addresses, t1.listen_port, &t1.public_key),
            (&t0.addresses, t0.listen_port, &t0.public_key)
        );
        assert!(
            vpn.runs.load(Ordering::SeqCst) > runs,
            "the change is applied"
        );

        // the same edit again: nothing changes and it says so
        let m = tunnel_edit(
            &s,
            &env,
            "wg0",
            w::InterfaceInput {
                mtu: Some(1400),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(m.contains("already has these settings"), "{m}");

        // a bad value and an unknown tunnel are refused, nothing is stored
        let e = tunnel_edit(
            &s,
            &env,
            "wg0",
            w::InterfaceInput {
                listen_port: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("listen port"), "{e}");
        let e = tunnel_edit(&s, &env, "wg9", w::InterfaceInput::default())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no WireGuard tunnel") && e.contains("tunnel list"),
            "{e}"
        );
        assert_eq!(w::list_interfaces(&s).await.unwrap()[0].mtu, Some(1400));

        // peer
        let p0 = w::list_peers(&s).await.unwrap().remove(0);
        let m = peer_edit(
            &s,
            &env,
            p0.id,
            w::PeerInput {
                persistent_keepalive: Some(25),
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(
            m.contains("persistent_keepalive") && m.contains("enabled"),
            "{m}"
        );
        let p1 = w::list_peers(&s).await.unwrap().remove(0);
        assert_eq!((p1.persistent_keepalive, p1.enabled), (Some(25), false));
        assert_eq!(
            (&p1.allowed_ips, &p1.public_key),
            (&p0.allowed_ips, &p0.public_key)
        );
        let m = peer_edit(
            &s,
            &env,
            p0.id,
            w::PeerInput {
                persistent_keepalive: Some(25),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(m.contains("already has these settings"), "{m}");
        let e = peer_edit(&s, &env, 99, w::PeerInput::default())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no WireGuard peer 99") && e.contains("peer list"),
            "{e}"
        );
        // an apply that fails puts the old value back
        let broken = Fake::new(true);
        let benv = Appliers {
            wireguard: &broken,
            firewall: &fw,
        };
        let e = peer_edit(
            &s,
            &benv,
            p0.id,
            w::PeerInput {
                persistent_keepalive: Some(40),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("operation not permitted"), "{e}");
        assert_eq!(
            w::list_peers(&s).await.unwrap()[0].persistent_keepalive,
            Some(25)
        );
    }
}
