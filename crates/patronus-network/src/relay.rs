//! Inbound access through a relay (docs/INBOUND-RELAY.md).
//!
//! A WAN without a public address (carrier-grade NAT on a cellular or
//! satellite backup line, a double NAT) cannot accept connections, so a
//! road-warrior VPN, port forwards and remote access stop the moment the
//! router fails over to it. The relay is an always-on host with a public
//! address (any small Linux VPS with `wireguard-tools` + `nftables`):
//!
//! * the router keeps an OUTBOUND WireGuard tunnel to it (a normal Patronus
//!   WireGuard interface with one peer that has an endpoint and a
//!   keepalive), so the tunnel works through any NAT and re-handshakes from
//!   the new source address after a WAN failover;
//! * the relay forwards the configured public ports (`relay.forwards`)
//!   through that tunnel to the router's tunnel address and masquerades
//!   them, so replies go back the same way. A forwarded port reaches the
//!   router itself (its WireGuard hub listen port) or, with a port forward
//!   whose inbound interface is the relay tunnel, a LAN host;
//! * dynamic DNS publishes the relay's public address while the router has
//!   no public IPv4 (`relay.mode = fallback`, the default) or always
//!   (`relay.mode = always`).
//!
//! Settings live in `lan_settings` (`relay.*`, typed below, every value has a
//! documented default and is part of export/import and revisions); the
//! relay host's configuration is generated from them
//! (`patronus relay host-config`, `GET /api/vpn/relay/host-config`).

use crate::lan::{self, AddrSource};
use patronus_config::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const KEY_INTERFACE: &str = "relay.interface";
pub const KEY_PUBLIC_ADDRESS: &str = "relay.public_address";
pub const KEY_MODE: &str = "relay.mode";
pub const KEY_FORWARDS: &str = "relay.forwards";
pub const KEY_HOST_INTERFACE: &str = "relay.host_wan_interface";
pub const KEY_HOST_TUNNEL: &str = "relay.host_tunnel_interface";

/// `relay.mode` values.
pub const MODES: &[&str] = &["fallback", "always"];
pub const DEFAULT_MODE: &str = "fallback";
/// Public interface of the relay host the forwards arrive on (empty = any).
pub const DEFAULT_HOST_INTERFACE: &str = "";
/// Name of the WireGuard interface the generated relay-host config creates.
pub const DEFAULT_HOST_TUNNEL: &str = "patronus-relay";
/// At most this many forwards (each one is a DNAT rule on the relay host).
pub const MAX_FORWARDS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// One public port of the relay forwarded to the same port of the router's
/// tunnel address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub proto: Proto,
    pub port: u16,
}

impl std::fmt::Display for Forward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.proto.as_str(), self.port)
    }
}

fn invalid(m: impl Into<String>) -> Error {
    Error::Config(format!("Invalid relay setting: {}", m.into()))
}

/// Parse `udp/51820, tcp/443` (comma or space separated).
pub fn parse_forwards(s: &str) -> Result<Vec<Forward>> {
    let mut out: Vec<Forward> = Vec::new();
    for t in s.split([',', ' ']).map(str::trim).filter(|t| !t.is_empty()) {
        let (p, port) = t
            .split_once('/')
            .ok_or_else(|| invalid(format!("forward {t:?} is not proto/port (udp/51820)")))?;
        let proto = match p.to_ascii_lowercase().as_str() {
            "udp" => Proto::Udp,
            "tcp" => Proto::Tcp,
            _ => {
                return Err(invalid(format!(
                    "forward {t:?}: protocol must be tcp or udp"
                )))
            }
        };
        let port: u16 = port
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| invalid(format!("forward {t:?}: port must be 1-65535")))?;
        let f = Forward { proto, port };
        if !out.contains(&f) {
            out.push(f);
        }
    }
    if out.len() > MAX_FORWARDS {
        return Err(invalid(format!("at most {MAX_FORWARDS} forwards")));
    }
    Ok(out)
}

/// Parse the relay's public addresses (`192.0.2.10, 2001:db8::10`): at most
/// one IPv4 and one IPv6, both global unicast.
pub fn parse_public(s: &str) -> Result<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
    let (mut v4, mut v6) = (None, None);
    for t in s.split([',', ' ']).map(str::trim).filter(|t| !t.is_empty()) {
        let a: IpAddr = t
            .trim_matches(|c| c == '[' || c == ']')
            .parse()
            .map_err(|_| invalid(format!("public address {t:?} is not an IP address")))?;
        match a {
            IpAddr::V4(x) => {
                if is_private_v4(x) || x.is_unspecified() || x.is_multicast() || x.is_broadcast() {
                    return Err(invalid(format!("public address {x} is not a public IPv4")));
                }
                if v4.replace(x).is_some() {
                    return Err(invalid("give at most one IPv4 public address"));
                }
            }
            IpAddr::V6(x) => {
                if !is_global_v6(&x) {
                    return Err(invalid(format!("public address {x} is not a global IPv6")));
                }
                if v6.replace(x).is_some() {
                    return Err(invalid("give at most one IPv6 public address"));
                }
            }
        }
    }
    Ok((v4, v6))
}

/// RFC 1918, loopback, link-local and the shared (carrier-grade NAT) range
/// 100.64.0.0/10: an address nobody on the internet can connect to.
pub fn is_private_v4(a: Ipv4Addr) -> bool {
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || (a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
}

/// Global unicast (not loopback, link-local, ULA, multicast, documentation
/// is allowed so labs can use 2001:db8::/32).
pub fn is_global_v6(a: &Ipv6Addr) -> bool {
    let s0 = a.segments()[0];
    !a.is_loopback()
        && !a.is_unspecified()
        && !a.is_multicast()
        && (s0 & 0xffc0) != 0xfe80
        && (s0 & 0xfe00) != 0xfc00
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelaySettings {
    /// WireGuard interface (Patronus tunnel) that carries the relay link;
    /// empty = no relay configured.
    pub interface: String,
    /// The relay's public address(es) clients use (published by DDNS).
    pub public_address: String,
    /// `fallback` = DDNS publishes the relay only while no WAN has a public
    /// IPv4; `always` = DDNS always publishes the relay.
    pub mode: String,
    /// Public ports of the relay forwarded to the router (`udp/51820`).
    pub forwards: String,
    /// Relay-host side: its public interface (empty = any interface).
    pub host_wan_interface: String,
    /// Relay-host side: name of the WireGuard interface it creates.
    pub host_tunnel_interface: String,
}

impl Default for RelaySettings {
    fn default() -> Self {
        Self {
            interface: String::new(),
            public_address: String::new(),
            mode: DEFAULT_MODE.into(),
            forwards: String::new(),
            host_wan_interface: DEFAULT_HOST_INTERFACE.into(),
            host_tunnel_interface: DEFAULT_HOST_TUNNEL.into(),
        }
    }
}

fn check_ifname(what: &str, s: &str, allow_empty: bool) -> Result<String> {
    let s = s.trim();
    if s.is_empty() && allow_empty {
        return Ok(String::new());
    }
    if s.is_empty()
        || s.len() > 15
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(invalid(format!("{what} {s:?} is not an interface name")));
    }
    Ok(s.to_string())
}

impl RelaySettings {
    pub fn enabled(&self) -> bool {
        !self.interface.is_empty()
    }

    pub fn always(&self) -> bool {
        self.mode == "always"
    }

    /// Normalised copy, or the reason it is invalid.
    pub fn validated(&self) -> Result<RelaySettings> {
        let interface = check_ifname("relay interface", &self.interface, true)?;
        let mode = self.mode.trim().to_ascii_lowercase();
        let mode = if mode.is_empty() {
            DEFAULT_MODE.into()
        } else {
            mode
        };
        if !MODES.contains(&mode.as_str()) {
            return Err(invalid(format!("mode must be one of {}", MODES.join(", "))));
        }
        let (v4, v6) = parse_public(&self.public_address)?;
        let forwards = parse_forwards(&self.forwards)?;
        if !interface.is_empty() && v4.is_none() && v6.is_none() {
            return Err(invalid(
                "set the relay's public address (what clients connect to)",
            ));
        }
        let public_address = v4
            .map(|a| a.to_string())
            .into_iter()
            .chain(v6.map(|a| a.to_string()))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(RelaySettings {
            interface,
            public_address,
            mode,
            forwards: forwards
                .iter()
                .map(|f| f.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            host_wan_interface: check_ifname(
                "relay host WAN interface",
                &self.host_wan_interface,
                true,
            )?,
            host_tunnel_interface: check_ifname(
                "relay host tunnel interface",
                if self.host_tunnel_interface.trim().is_empty() {
                    DEFAULT_HOST_TUNNEL
                } else {
                    &self.host_tunnel_interface
                },
                false,
            )?,
        })
    }

    pub fn public_v4(&self) -> Option<Ipv4Addr> {
        parse_public(&self.public_address).ok().and_then(|p| p.0)
    }

    pub fn public_v6(&self) -> Option<Ipv6Addr> {
        parse_public(&self.public_address).ok().and_then(|p| p.1)
    }

    pub fn forward_list(&self) -> Vec<Forward> {
        parse_forwards(&self.forwards).unwrap_or_default()
    }
}

pub async fn load(store: &ConfigStore) -> Result<RelaySettings> {
    let d = RelaySettings::default();
    Ok(RelaySettings {
        interface: lan::setting_or(store, KEY_INTERFACE, &d.interface).await?,
        public_address: lan::setting_or(store, KEY_PUBLIC_ADDRESS, &d.public_address).await?,
        mode: lan::setting_or(store, KEY_MODE, &d.mode).await?,
        forwards: lan::setting_or(store, KEY_FORWARDS, &d.forwards).await?,
        host_wan_interface: lan::setting_or(store, KEY_HOST_INTERFACE, &d.host_wan_interface)
            .await?,
        host_tunnel_interface: lan::setting_or(store, KEY_HOST_TUNNEL, &d.host_tunnel_interface)
            .await?,
    })
}

pub async fn save(store: &ConfigStore, s: &RelaySettings) -> Result<RelaySettings> {
    let v = s.validated()?;
    for (k, val) in [
        (KEY_INTERFACE, &v.interface),
        (KEY_PUBLIC_ADDRESS, &v.public_address),
        (KEY_MODE, &v.mode),
        (KEY_FORWARDS, &v.forwards),
        (KEY_HOST_INTERFACE, &v.host_wan_interface),
        (KEY_HOST_TUNNEL, &v.host_tunnel_interface),
    ] {
        lan::set_setting(store, k, val).await?;
    }
    Ok(v)
}

/// What dynamic DNS should publish as the A record, given the best public
/// IPv4 found on the usable WAN interfaces (`wan_public`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V4Choice {
    /// The WAN's own public address.
    Wan(Ipv4Addr),
    /// The relay's public address.
    Relay(Ipv4Addr),
    /// Nothing reachable to publish (behind NAT, no relay configured).
    None,
}

pub fn choose_v4(s: &RelaySettings, wan_public: Option<Ipv4Addr>) -> V4Choice {
    let relay = if s.enabled() { s.public_v4() } else { None };
    match (s.always(), wan_public, relay) {
        (true, _, Some(r)) => V4Choice::Relay(r),
        (_, Some(w), _) => V4Choice::Wan(w),
        (false, None, Some(r)) => V4Choice::Relay(r),
        _ => V4Choice::None,
    }
}

// ---------------------------------------------------------------------------
// which WAN carries traffic now (shared with dynamic DNS)
// ---------------------------------------------------------------------------

/// Rank of a device whose gateway is down.
pub const RANK_DOWN: u32 = 1000;

/// Rank of each WAN device from the gateway monitor: 0 = its gateway is
/// usable and in the lowest tier of a gateway group (carries the default
/// route), 1 + tier for usable higher tiers, 1000 = its gateway is down.
/// Devices without a gateway are not in the map.
pub async fn gateway_ranks(store: &ConfigStore) -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    let Ok(cfg) = crate::routes::load(store).await else {
        return out;
    };
    let status = crate::routes::current_status().unwrap_or_default();
    let mut best_tier: BTreeMap<&str, u32> = BTreeMap::new();
    for g in &cfg.groups {
        for m in &g.members {
            let t = best_tier.entry(m.gateway.as_str()).or_insert(m.tier);
            *t = (*t).min(m.tier);
        }
    }
    // the lowest tier that has a usable member is the active one
    let up = |name: &str| {
        status
            .get(name)
            .map(|s| s.state != crate::routes::GwState::Down)
            .unwrap_or(true)
    };
    let active_tier = cfg
        .gateways
        .iter()
        .filter(|g| up(&g.name))
        .filter_map(|g| best_tier.get(g.name.as_str()).copied())
        .min();
    for g in &cfg.gateways {
        let Ok(devs) = lan::resolve_iface(store, &g.interface).await else {
            continue;
        };
        let rank = if !up(&g.name) {
            RANK_DOWN
        } else {
            match (best_tier.get(g.name.as_str()), active_tier) {
                (Some(t), Some(a)) if *t <= a => 0,
                (Some(t), _) => 1 + *t,
                (None, _) => 1,
            }
        };
        for d in devs {
            let e = out.entry(d).or_insert(rank);
            *e = (*e).min(rank);
        }
    }
    out
}

/// Sort devices by their gateway rank (stable: equal ranks keep the
/// configured order; devices without a gateway rank like an idle backup).
pub fn rank_devices(mut devs: Vec<String>, ranks: &BTreeMap<String, u32>) -> Vec<String> {
    devs.sort_by_key(|d| ranks.get(d).copied().unwrap_or(1));
    devs
}

// ---------------------------------------------------------------------------
// relay host configuration
// ---------------------------------------------------------------------------

/// The pieces of the router's relay tunnel the relay host needs.
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelInfo {
    /// The router's public key on the relay interface.
    pub router_public_key: String,
    /// The router's tunnel address(es) (first IPv4 is the forward target).
    pub router_addresses: Vec<ipnetwork::IpNetwork>,
    /// The relay peer's tunnel address(es) (its `allowed_ips` on the router).
    pub relay_addresses: Vec<ipnetwork::IpNetwork>,
    /// UDP port the relay listens on for the tunnel (port of the peer's endpoint).
    pub relay_listen_port: u16,
    pub mtu: Option<u32>,
}

#[cfg(any(feature = "wireguard", test))]
fn parse_nets(s: &str) -> Vec<ipnetwork::IpNetwork> {
    s.split([',', ' '])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .filter_map(|t| t.parse().ok())
        .collect()
}

/// Port of a WireGuard endpoint (`host:port`, `[v6]:port`).
pub fn endpoint_port(ep: &str) -> Option<u16> {
    ep.rsplit_once(':').and_then(|(_, p)| p.trim().parse().ok())
}

#[cfg(feature = "wireguard")]
pub async fn tunnel_info(store: &ConfigStore, s: &RelaySettings) -> Result<TunnelInfo> {
    use crate::wireguard;
    if !s.enabled() {
        return Err(invalid("no relay interface set (relay.interface)"));
    }
    let ifs = wireguard::list_interfaces(store).await?;
    let iface = ifs.iter().find(|i| i.name == s.interface).ok_or_else(|| {
        invalid(format!(
            "WireGuard interface {} does not exist",
            s.interface
        ))
    })?;
    let peers: Vec<_> = wireguard::list_peers(store)
        .await?
        .into_iter()
        .filter(|p| p.interface == s.interface && p.enabled)
        .collect();
    let [peer] = peers.as_slice() else {
        return Err(invalid(format!(
            "{} must have exactly one enabled peer (the relay host), it has {}",
            s.interface,
            peers.len()
        )));
    };
    let port = peer
        .endpoint
        .as_deref()
        .and_then(endpoint_port)
        .ok_or_else(|| {
            invalid(format!(
                "peer {} of {} needs an endpoint (relay address:port): the router dials out",
                peer.name, s.interface
            ))
        })?;
    Ok(TunnelInfo {
        router_public_key: iface.public_key.clone(),
        router_addresses: parse_nets(&iface.addresses),
        relay_addresses: parse_nets(&peer.allowed_ips),
        relay_listen_port: port,
        mtu: iface.mtu,
    })
}

/// `wg-quick` configuration for the relay host (works with the
/// `wg-quick@<name>` systemd unit and the OpenRC `wg-quick.<name>` service of
/// `wireguard-tools`). The relay's private key is never known to the router:
/// the config reads it from `/etc/wireguard/<name>.key` on the relay host.
pub fn render_host_config(s: &RelaySettings, t: &TunnelInfo) -> Result<String> {
    let target = t
        .router_addresses
        .iter()
        .find(|n| n.is_ipv4())
        .map(|n| n.ip())
        .ok_or_else(|| invalid(format!("{} has no IPv4 tunnel address", s.interface)))?;
    let own: Vec<String> = t
        .relay_addresses
        .iter()
        .map(|n| match n {
            ipnetwork::IpNetwork::V4(x) => {
                // the relay peer's /32 on the router lives inside the router's subnet
                let p = t
                    .router_addresses
                    .iter()
                    .find(|r| r.is_ipv4() && r.contains(IpAddr::V4(x.ip())))
                    .map(|r| r.prefix())
                    .unwrap_or(32);
                format!("{}/{}", x.ip(), p)
            }
            ipnetwork::IpNetwork::V6(x) => format!("{}/{}", x.ip(), x.prefix()),
        })
        .collect();
    if own.is_empty() {
        return Err(invalid(format!(
            "the relay peer on {} has no tunnel address (allowed IPs)",
            s.interface
        )));
    }
    let name = &s.host_tunnel_interface;
    let wan = if s.host_wan_interface.is_empty() {
        String::new()
    } else {
        format!("iifname \"{}\" ", s.host_wan_interface)
    };
    let fw = s.forward_list();
    let mut c = format!(
        "# Patronus inbound relay: relay-host side of tunnel {iface}.\n\
         # Generated by the router (patronus relay host-config); install as\n\
         # /etc/wireguard/{name}.conf and start wg-quick@{name} (systemd) or\n\
         # wg-quick.{name} (OpenRC). Create the key once: (umask 077; wg genkey >\n\
         # /etc/wireguard/{name}.key) and give the router `wg pubkey < /etc/wireguard/{name}.key`.\n\
         # Needs: wireguard-tools, nftables. The relay's own firewall must allow UDP\n\
         # {port} (tunnel) and every forwarded port below.\n\
         [Interface]\n\
         Address = {own}\n\
         ListenPort = {port}\n\
         PostUp = wg set %i private-key /etc/wireguard/%i.key\n",
        iface = s.interface,
        own = own.join(", "),
        port = t.relay_listen_port,
    );
    if let Some(m) = t.mtu {
        c.push_str(&format!("MTU = {m}\n"));
    }
    // one nft table, replaced as a whole: idempotent and removed on stop
    let mut nft = String::from(
        "add table inet patronus_relay; flush table inet patronus_relay; \
         add chain inet patronus_relay relay_pre { type nat hook prerouting priority dstnat; }; \
         add chain inet patronus_relay relay_post { type nat hook postrouting priority srcnat; }; \
         add chain inet patronus_relay relay_fwd { type filter hook forward priority filter - 1; }; ",
    );
    for f in &fw {
        nft.push_str(&format!(
            "add rule inet patronus_relay relay_pre {wan}{p} dport {port} dnat ip to {target}; ",
            p = f.proto.as_str(),
            port = f.port
        ));
    }
    nft.push_str(&format!(
        "add rule inet patronus_relay relay_post oifname \"%i\" ip daddr {target} masquerade; \
         add rule inet patronus_relay relay_fwd oifname \"%i\" ip daddr {target} accept; \
         add rule inet patronus_relay relay_fwd iifname \"%i\" ct state established,related accept"
    ));
    c.push_str("PostUp = sysctl -q -w net.ipv4.ip_forward=1\n");
    c.push_str(&format!("PostUp = nft '{nft}'\n"));
    c.push_str("PostDown = nft delete table inet patronus_relay\n");
    c.push_str(&format!(
        "\n[Peer]\n# the router (dials out to this relay; no endpoint needed here)\n\
         PublicKey = {}\nAllowedIPs = {}\n",
        t.router_public_key,
        t.router_addresses
            .iter()
            .map(|n| match n {
                ipnetwork::IpNetwork::V4(x) => format!("{}/32", x.ip()),
                ipnetwork::IpNetwork::V6(x) => format!("{}/128", x.ip()),
            })
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if fw.is_empty() {
        c.push_str("# (no forwards configured: set relay.forwards, e.g. udp/51820)\n");
    }
    Ok(c)
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

/// `wg show IF latest-handshakes` / `endpoints` lines: `<pubkey>\t<value>`.
pub fn parse_wg_pairs(out: &str) -> Vec<(String, String)> {
    out.lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// Live view for the UI / CLI: settings, the tunnel's last handshake and
/// endpoint, the WAN's public IPv4 (if any) and what dynamic DNS publishes.
pub async fn status(store: &ConfigStore) -> Result<serde_json::Value> {
    use serde_json::json;
    let s = load(store).await?;
    let v = s.validated();
    let mut out = json!({ "settings": s, "valid": v.is_ok() });
    if let Err(e) = &v {
        out["error"] = json!(e.to_string());
    }
    let s = v.unwrap_or_default();
    let ranks = gateway_ranks(store).await;
    let wan_devs = rank_devices(
        lan::resolve_iface(store, "@wan").await.unwrap_or_default(),
        &ranks,
    );
    let addrs = lan::LiveAddrs.addrs().unwrap_or_default();
    let mut wan = serde_json::Map::new();
    let mut public = None;
    for d in &wan_devs {
        let v4: Vec<String> = addrs
            .iter()
            .filter(|a| &a.ifname == d)
            .filter_map(|a| match a.addr {
                IpAddr::V4(x) => Some(x),
                _ => None,
            })
            .inspect(|x| {
                // a WAN whose gateway is down is not reachable now
                let down = ranks.get(d).is_some_and(|r| *r >= RANK_DOWN);
                if !is_private_v4(*x) && !down && public.is_none() {
                    public = Some(*x)
                }
            })
            .map(|x| x.to_string())
            .collect();
        wan.insert(d.clone(), json!(v4));
    }
    out["wan_ipv4"] = serde_json::Value::Object(wan);
    out["behind_nat"] = json!(public.is_none());
    out["ddns_publishes_ipv4"] = match choose_v4(&s, public) {
        V4Choice::Wan(a) => json!({ "address": a.to_string(), "source": "wan" }),
        V4Choice::Relay(a) => json!({ "address": a.to_string(), "source": "relay" }),
        V4Choice::None => json!(null),
    };
    if s.enabled() {
        let run = |what: &str| {
            std::process::Command::new("wg")
                .args(["show", &s.interface, what])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let hs = run("latest-handshakes").map(|o| parse_wg_pairs(&o));
        let ep = run("endpoints").map(|o| parse_wg_pairs(&o));
        out["tunnel"] = match hs {
            None => json!({ "up": false, "detail": format!("{} is not running", s.interface) }),
            Some(h) => {
                let last = h
                    .first()
                    .and_then(|(_, t)| t.parse::<i64>().ok())
                    .unwrap_or(0);
                let age = (last > 0).then(|| now - last);
                json!({
                    // a keepalive'd WireGuard session re-handshakes every 2 minutes
                    "up": age.is_some_and(|a| a < 180),
                    "last_handshake_secs_ago": age,
                    "relay_endpoint": ep.and_then(|e| e.first().map(|(_, v)| v.clone())),
                })
            }
        };
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s() -> RelaySettings {
        RelaySettings {
            interface: "relay0".into(),
            public_address: "192.0.2.10".into(),
            forwards: "udp/51820, TCP/443 udp/51820".into(),
            ..Default::default()
        }
    }

    #[test]
    fn forwards_parse_dedupe_and_reject() {
        let f = parse_forwards("udp/51820, TCP/443 udp/51820").unwrap();
        assert_eq!(
            f,
            vec![
                Forward {
                    proto: Proto::Udp,
                    port: 51820
                },
                Forward {
                    proto: Proto::Tcp,
                    port: 443
                }
            ]
        );
        assert!(parse_forwards("sctp/1").is_err());
        assert!(parse_forwards("udp/0").is_err());
        assert!(parse_forwards("udp").is_err());
        assert!(parse_forwards("").unwrap().is_empty());
    }

    #[test]
    fn public_addresses_must_be_public() {
        assert!(parse_public("10.0.0.1").is_err());
        assert!(
            parse_public("100.72.1.1").is_err(),
            "CGNAT range is not public"
        );
        assert!(parse_public("192.168.1.217").is_err());
        assert!(parse_public("fd00::1").is_err());
        assert!(parse_public("192.0.2.1, 198.51.100.1").is_err());
        let (a, b) = parse_public("[2001:db8::10] 192.0.2.10").unwrap();
        assert_eq!(a, Some("192.0.2.10".parse().unwrap()));
        assert_eq!(b, Some("2001:db8::10".parse().unwrap()));
    }

    #[test]
    fn validation_normalises_and_requires_an_address() {
        let v = s().validated().unwrap();
        assert_eq!(v.forwards, "udp/51820, tcp/443");
        assert_eq!(v.mode, "fallback");
        assert_eq!(v.host_tunnel_interface, DEFAULT_HOST_TUNNEL);
        let mut n = s();
        n.public_address.clear();
        assert!(n.validated().is_err());
        let mut m = s();
        m.mode = "sometimes".into();
        assert!(m.validated().is_err());
        // no relay at all is valid (feature off)
        assert!(RelaySettings::default().validated().is_ok());
        let mut bad = s();
        bad.interface = "relay0; rm -rf /".into();
        assert!(bad.validated().is_err());
    }

    #[test]
    fn v4_choice_follows_mode_and_wan() {
        let wan: Ipv4Addr = "203.0.113.5".parse().unwrap();
        let relay: Ipv4Addr = "192.0.2.10".parse().unwrap();
        let st = s();
        assert_eq!(choose_v4(&st, Some(wan)), V4Choice::Wan(wan));
        assert_eq!(choose_v4(&st, None), V4Choice::Relay(relay));
        let mut always = s();
        always.mode = "always".into();
        assert_eq!(choose_v4(&always, Some(wan)), V4Choice::Relay(relay));
        let off = RelaySettings::default();
        assert_eq!(choose_v4(&off, None), V4Choice::None);
        assert_eq!(choose_v4(&off, Some(wan)), V4Choice::Wan(wan));
    }

    #[test]
    fn host_config_forwards_to_the_router_tunnel_address() {
        let st = s().validated().unwrap();
        let t = TunnelInfo {
            router_public_key: "ROUTERPUB=".into(),
            router_addresses: parse_nets("10.69.70.2/30, fd00:70::2/64"),
            relay_addresses: parse_nets("10.69.70.1/32"),
            relay_listen_port: 61000,
            mtu: Some(1420),
        };
        let c = render_host_config(&st, &t).unwrap();
        assert!(c.contains("Address = 10.69.70.1/30\n"), "{c}");
        assert!(c.contains("ListenPort = 61000\n"));
        assert!(c.contains("MTU = 1420\n"));
        assert!(c.contains("udp dport 51820 dnat ip to 10.69.70.2;"), "{c}");
        assert!(c.contains("tcp dport 443 dnat ip to 10.69.70.2;"));
        assert!(c.contains("oifname \"%i\" ip daddr 10.69.70.2 masquerade"));
        assert!(c.contains("PublicKey = ROUTERPUB=\nAllowedIPs = 10.69.70.2/32, fd00:70::2/128\n"));
        assert!(
            !c.contains("PrivateKey"),
            "the router never knows the relay's key"
        );
        assert!(c.contains("PostDown = nft delete table inet patronus_relay"));
        let mut w = st.clone();
        w.host_wan_interface = "eth0".into();
        let c = render_host_config(&w, &t).unwrap();
        assert!(c.contains("iifname \"eth0\" udp dport 51820"));
        assert_eq!(endpoint_port("[2001:db8::1]:61000"), Some(61000));
        assert_eq!(endpoint_port("relay.example:51821"), Some(51821));
    }

    #[test]
    fn wg_show_pairs() {
        let p = parse_wg_pairs("AAA=\t1795918311\nBBB=\t(none)\n");
        assert_eq!(
            p,
            vec![
                ("AAA=".into(), "1795918311".into()),
                ("BBB=".into(), "(none)".into())
            ]
        );
    }
}
