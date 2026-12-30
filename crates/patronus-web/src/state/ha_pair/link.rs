//! Use a directly connected private point-to-point subnet. Never guess
//! between two links or send an invitation on a LAN or uplink.
use anyhow::{bail, ensure, Result};
use patronus_network::lan::{IfAddr, LanEnv};
use std::net::{IpAddr, Ipv4Addr};

pub struct Link {
    pub dev: String,
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
}

pub async fn discover(store: &patronus_config::ConfigStore) -> Result<Link> {
    let roles = store.interface_roles().await?;
    let live = LanEnv::system().addrs()?;
    select(&live, &roles)
}

fn select(live: &[IfAddr], roles: &[(String, String)]) -> Result<Link> {
    let mut candidates = Vec::new();
    for a in live {
        let IpAddr::V4(local) = a.addr else { continue };
        if !local.is_private()
            || roles
                .iter()
                .any(|(dev, role)| dev == &a.ifname && role != "sync" && role != "ha-sync")
        {
            continue;
        }
        let ip = u32::from(local);
        let peer = match a.prefix {
            30 if matches!(ip & 3, 1 | 2) => Ipv4Addr::from(ip ^ 3),
            31 => Ipv4Addr::from(ip ^ 1),
            _ => continue,
        };
        if live.iter().any(|b| b.addr == IpAddr::V4(peer)) {
            continue;
        }
        candidates.push(Link {
            dev: a.ifname.clone(),
            local,
            peer,
        });
    }
    ensure!(
        candidates.len() <= 1,
        "More than one possible sync link. Keep just one dedicated link connected."
    );
    let Some(link) = candidates.pop() else {
        bail!(
            "Connect a dedicated sync interface with a private /30 or /31 address on each router."
        );
    };
    Ok(link)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn addr(dev: &str, ip: &str, prefix: u8) -> IfAddr {
        IfAddr {
            ifname: dev.into(),
            addr: ip.parse().unwrap(),
            prefix,
        }
    }

    #[test]
    fn excludes_lan_wan_and_ambiguous_or_local_peers() {
        let a = addr("eth2", "10.66.70.1", 30);
        let b = addr("eth3", "192.168.8.0", 31);
        let mut live = vec![a.clone(), b.clone()];
        assert!(select(&live, &[]).is_err());
        for role in ["lan", "wan"] {
            let link = select(&live, &[("eth3".into(), role.into())]).unwrap();
            assert_eq!(link.peer.to_string(), "10.66.70.2");
            assert_eq!(link.dev, "eth2");
        }
        live.push(addr("eth4", "10.66.70.2", 30));
        let link = select(&live, &[]).unwrap();
        assert_eq!(link.local.to_string(), "192.168.8.0");
        assert_eq!(link.peer.to_string(), "192.168.8.1");
        assert!(select(&[addr("eth0", "10.0.0.1", 24)], &[]).is_err());
    }
}
