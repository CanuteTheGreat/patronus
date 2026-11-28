//! Automatic firewall rules for the daemon-backed feature pages (IGMP proxy,
//! NAT64, L2TP, IDS in inline mode), rendered after the user's rules like the
//! VPN and HA rules. Everything is read from `lan_settings` / the feature
//! tables, and nothing is emitted for a feature that is switched off.
//!
//! - IGMP proxy: IGMP on the proxied interfaces (input) and multicast
//!   (224.0.0.0/4) upstream -> downstream (forward);
//! - NAT64: the clients' IPv6 traffic to the NAT64 prefix into `nat64`,
//!   translated IPv4 out of the WAN, and masquerade of the translation pool;
//! - L2TP: UDP 1701 on the listening interface;
//! - IDS inline mode: forwarded traffic of the watched interface goes through
//!   an NFQUEUE (own base chain ahead of the filter chain, `bypass` so the
//!   firewall keeps forwarding if the IDS is not running).

use crate::nftables::TABLE;
use crate::vpn_rules::VpnRules;
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use sqlx::Row;
use std::collections::BTreeMap;

pub const NAT64_DEV: &str = "nat64";
pub const IDS_QUEUE: u16 = 3;

async fn settings(store: &ConfigStore, prefix: &str) -> Result<BTreeMap<String, String>> {
    let rows = sqlx::query("SELECT key, value FROM lan_settings WHERE key LIKE ?")
        .bind(format!("{prefix}.%"))
        .fetch_all(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("read {prefix} settings: {e}")))?;
    Ok(rows
        .iter()
        .map(|r| {
            let k: String = r.get(0);
            (
                k.trim_start_matches(&format!("{prefix}.")).to_string(),
                r.get::<String, _>(1),
            )
        })
        .collect())
}

fn on(m: &BTreeMap<String, String>, k: &str) -> bool {
    m.get(k)
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
}

/// The UPnP `clients` list as nft-safe (IPv4 or IPv4/prefix entries, lowercase MACs); anything
/// else is dropped (the service page refuses it when it is saved).
fn upnp_clients(s: &str) -> (Vec<String>, Vec<String>) {
    let (mut ips, mut macs) = (Vec::new(), Vec::new());
    for t in s
        .split([',', ' ', '\n', ';'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let mac = t.split([':', '-']).collect::<Vec<_>>();
        if mac.len() == 6
            && mac
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            let m = mac.join(":").to_ascii_lowercase();
            if !macs.contains(&m) {
                macs.push(m);
            }
            continue;
        }
        let (a, p) = t.split_once('/').unwrap_or((t, "32"));
        if a.parse::<std::net::Ipv4Addr>().is_ok() && p.parse::<u8>().is_ok_and(|p| p <= 32) {
            let e = if p == "32" {
                a.to_string()
            } else {
                format!("{a}/{p}")
            };
            if !ips.contains(&e) {
                ips.push(e);
            }
        }
    }
    (ips, macs)
}

fn safe_dev(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 15
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// `tcp/853,udp/123,tcp/8000-8010` -> [("tcp", ["853", "8000-8010"]), ("udp", ["123"])];
/// anything that is not proto/digits[-digits] is dropped.
fn guest_ports(s: &str) -> Vec<(&'static str, Vec<String>)> {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for part in s.split(',').map(str::trim) {
        let Some((proto, ports)) = part.split_once('/') else {
            continue;
        };
        let ok = !ports.is_empty()
            && ports.split('-').count() <= 2
            && ports
                .split('-')
                .all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
        if !ok {
            continue;
        }
        match proto.to_ascii_lowercase().as_str() {
            "tcp" => tcp.push(ports.to_string()),
            "udp" => udp.push(ports.to_string()),
            _ => {}
        }
    }
    let mut v = Vec::new();
    if !tcp.is_empty() {
        v.push(("tcp", tcp));
    }
    if !udp.is_empty() {
        v.push(("udp", udp));
    }
    v
}

async fn devices(store: &ConfigStore, spec: &str) -> Vec<String> {
    let v = match spec.strip_prefix('@') {
        Some(role) => store.interfaces_with_role(role).await.unwrap_or_default(),
        None => vec![spec.to_string()],
    };
    v.into_iter().filter(|d| safe_dev(d)).collect()
}

fn safe_net(s: &str, v6: bool) -> Option<String> {
    let n: ipnetwork::IpNetwork = s.trim().parse().ok()?;
    match (n, v6) {
        (ipnetwork::IpNetwork::V4(_), false) | (ipnetwork::IpNetwork::V6(_), true) => {
            Some(format!("{}/{}", n.ip(), n.prefix()))
        }
        _ => None,
    }
}

pub async fn svc_rules(store: &ConfigStore) -> Result<VpnRules> {
    let mut out = VpnRules::default();
    let t = TABLE;

    // --- signed plugins: the port a verified, running plugin serves on the
    // LAN (expose_port is kept 0 by the plugins applier when it is not)
    if let Ok(rows) = sqlx::query(
        "SELECT name, expose_proto, expose_port FROM plugins WHERE enabled = 1 AND expose_port > 0",
    )
    .fetch_all(store.pool()?)
    .await
    {
        for r in rows {
            let (name, proto, port): (String, String, i64) = (r.get(0), r.get(1), r.get(2));
            if !matches!(proto.as_str(), "tcp" | "udp") || !(1024..=65535).contains(&port) {
                continue;
            }
            for d in devices(store, "@lan").await {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" {proto} dport {port} accept comment \"plugin {}\"",
                    name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect::<String>()
                ));
            }
        }
    }

    // --- parental time limits: the plain-HTTP "time's up" page. Devices that
    // ran out of time are redirected to it (table inet patronus_time), so the
    // port must be open on the segments that have devices.
    if let Ok(n) = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM seg_time_policies")
        .fetch_one(store.pool()?)
        .await
    {
        if n > 0 {
            let port = crate::seg_time::portal_port(store).await;
            let mut specs: Vec<String> =
                sqlx::query_scalar("SELECT DISTINCT segment FROM seg_devices")
                    .fetch_all(store.pool()?)
                    .await
                    .unwrap_or_default();
            if specs.is_empty() {
                specs.push("@lan".into());
            }
            let mut seen = Vec::new();
            for spec in specs {
                for d in devices(store, &spec).await {
                    if !seen.contains(&d) {
                        out.filter.push(format!(
                            "add rule {t} input iifname \"{d}\" tcp dport {port} accept comment \"time limit page\""
                        ));
                        seen.push(d);
                    }
                }
            }
        }
    }

    // --- DNS served on extra interfaces (`dns.interfaces`, e.g. a WireGuard
    // tunnel): the LAN already reaches the router; every other listed
    // interface gets DNS (udp/tcp 53) and nothing else.
    {
        let dns = settings(store, "dns").await.unwrap_or_default();
        let mode = dns
            .get("mode")
            .map(|m| m.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let ifs = dns.get("interfaces").cloned().unwrap_or_default();
        if !matches!(mode.as_str(), "off" | "disabled" | "none") && !ifs.trim().is_empty() {
            let lan = devices(store, "@lan").await;
            let mut seen = Vec::new();
            for spec in ifs
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty() && *x != "@lan")
            {
                for d in devices(store, spec).await {
                    if lan.contains(&d) || seen.contains(&d) {
                        continue;
                    }
                    for proto in ["udp", "tcp"] {
                        out.filter.push(format!(
                            "add rule {t} input iifname \"{d}\" {proto} dport 53 accept comment \"DNS on {d}\""
                        ));
                    }
                    seen.push(d);
                }
            }
        }
    }

    // --- IGMP proxy
    let igmp = settings(store, "igmp").await?;
    if on(&igmp, "enabled") {
        let up = devices(
            store,
            igmp.get("upstream").map(String::as_str).unwrap_or("@wan"),
        )
        .await;
        let rows = sqlx::query("SELECT iface FROM igmp_interfaces WHERE enabled = 1")
            .fetch_all(store.pool()?)
            .await
            .map_err(|e| Error::Config(format!("read igmp_interfaces: {e}")))?;
        let mut down = Vec::new();
        for r in rows {
            for d in devices(store, &r.get::<String, _>(0)).await {
                if !up.contains(&d) && !down.contains(&d) {
                    down.push(d);
                }
            }
        }
        if let Some(u) = up.first() {
            for d in std::iter::once(u).chain(down.iter()) {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" ip protocol igmp accept comment \"IGMP proxy\""
                ));
            }
            for d in &down {
                out.filter.push(format!(
                    "add rule {t} forward iifname \"{u}\" oifname \"{d}\" ip daddr 224.0.0.0/4 accept comment \"IGMP proxy multicast\""
                ));
            }
        }
    }

    // --- mDNS repeater: avahi-daemon receives 224.0.0.251 / ff02::fb on
    // every reflected interface (the table may not exist on old stores)
    let mdns = settings(store, "mdns").await?;
    if on(&mdns, "enabled") {
        let rows = sqlx::query("SELECT iface FROM mdns_interfaces WHERE enabled = 1")
            .fetch_all(store.pool()?)
            .await
            .unwrap_or_default();
        let mut devs: Vec<String> = Vec::new();
        for r in rows {
            for d in devices(store, &r.get::<String, _>(0)).await {
                if !devs.contains(&d) {
                    devs.push(d);
                }
            }
        }
        if devs.len() >= 2 {
            for d in &devs {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" udp dport 5353 ip daddr 224.0.0.251 accept comment \"mDNS repeater\""
                ));
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" udp dport 5353 ip6 daddr ff02::fb accept comment \"mDNS repeater\""
                ));
            }
        }
    }

    // --- NAT64
    let n = settings(store, "nat64").await?;
    if on(&n, "enabled") {
        let prefix = n
            .get("prefix")
            .and_then(|p| safe_net(p, true))
            .unwrap_or_else(|| "64:ff9b::/96".into());
        let pool = n.get("pool").and_then(|p| safe_net(p, false));
        let clients = devices(
            store,
            n.get("clients").map(String::as_str).unwrap_or("@lan"),
        )
        .await;
        let wan = devices(store, "@wan").await;
        for c in &clients {
            out.filter.push(format!(
                "add rule {t} forward iifname \"{c}\" oifname \"{NAT64_DEV}\" ip6 daddr {prefix} accept comment \"NAT64 clients\""
            ));
        }
        for w in &wan {
            out.filter.push(format!(
                "add rule {t} forward iifname \"{NAT64_DEV}\" oifname \"{w}\" accept comment \"NAT64 translated\""
            ));
            if let Some(p) = &pool {
                out.nat_exempt.push(format!(
                    "add rule {t} postrouting ip saddr {p} oifname \"{w}\" masquerade comment \"NAT64 pool\""
                ));
            }
        }
        for c in &clients {
            out.filter.push(format!(
                "add rule {t} forward iifname \"{NAT64_DEV}\" oifname \"{c}\" ct state established,related accept comment \"NAT64 replies\""
            ));
        }
    }

    // --- UPnP / NAT-PMP (off by default): discovery + control on the LAN
    // side only; connections miniupnpd mapped (DNAT) may reach the LAN
    let u = settings(store, "upnp").await?;
    if on(&u, "enabled") {
        let lan_devs = devices(
            store,
            u.get("interface").map(String::as_str).unwrap_or("@lan"),
        )
        .await;
        let wan_devs = devices(
            store,
            u.get("ext_interface").map(String::as_str).unwrap_or("@wan"),
        )
        .await;
        // Only the listed clients may talk to the daemon (fail closed: an empty list opens
        // nothing). IPv4 entries match the source address, MAC entries the Ethernet source.
        let (ips, macs) = upnp_clients(u.get("clients").map(String::as_str).unwrap_or(""));
        let mut who: Vec<String> = Vec::new();
        if !ips.is_empty() {
            who.push(format!("ip saddr {{ {} }}", ips.join(", ")));
        }
        if !macs.is_empty() {
            who.push(format!("ether saddr {{ {} }}", macs.join(", ")));
        }
        for d in &lan_devs {
            for w in &who {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" {w} udp dport {{ 1900, 5351 }} accept comment \"UPnP/NAT-PMP\""
                ));
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" {w} tcp dport 5000 accept comment \"UPnP control\""
                ));
            }
            for w in &wan_devs {
                out.filter.push(format!(
                    "add rule {t} forward iifname \"{w}\" oifname \"{d}\" ct status dnat accept comment \"UPnP mapped ports\""
                ));
            }
        }
    }

    // --- Guest network: the accepts the isolated network needs in the main table
    // (the `inet patronus_guest` table drops everything else first). Defaults
    // are the ones of `patronus_network::guest` (bridge br-guest, internet @wan).
    let g = settings(store, "guest").await?;
    if on(&g, "enabled") {
        let br = g
            .get("bridge")
            .map(String::as_str)
            .filter(|b| !b.is_empty())
            .unwrap_or("br-guest");
        if safe_dev(br) {
            out.filter.push(format!(
                "add rule {t} input iifname \"{br}\" udp sport 68 udp dport 67 accept comment \"guest DHCP\""
            ));
            if g.get("dns_servers")
                .map(|v| v.trim().is_empty())
                .unwrap_or(true)
            {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{br}\" meta l4proto {{ tcp, udp }} th dport 53 accept comment \"guest DNS\""
                ));
            }
            if g.get("allow_ping")
                .map(|v| on(&g, "allow_ping") || v.trim().is_empty())
                .unwrap_or(true)
            {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{br}\" icmp type echo-request accept comment \"guest ping\""
                ));
            }
            for (proto, ports) in
                guest_ports(g.get("router_ports").map(String::as_str).unwrap_or(""))
            {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{br}\" {proto} dport {{ {} }} accept comment \"guest router service\"",
                    ports.join(", ")
                ));
            }
            let wan_spec = g
                .get("internet_interface")
                .map(String::as_str)
                .filter(|b| !b.is_empty())
                .unwrap_or("@wan");
            for w in devices(store, wan_spec).await {
                out.filter.push(format!(
                    "add rule {t} forward iifname \"{br}\" oifname \"{w}\" accept comment \"guest to the internet\""
                ));
            }
        }
    }

    // --- OpenVPN server: the listen port, and the tunnel may reach the LAN
    let ov = settings(store, "openvpn").await?;
    if on(&ov, "enabled") {
        let proto = if ov.get("proto").map(String::as_str) == Some("tcp") {
            "tcp"
        } else {
            "udp"
        };
        let port: u16 = ov.get("port").and_then(|p| p.parse().ok()).unwrap_or(1194);
        for d in devices(
            store,
            ov.get("interface").map(String::as_str).unwrap_or("@wan"),
        )
        .await
        {
            out.filter.push(format!(
                "add rule {t} input iifname \"{d}\" {proto} dport {port} accept comment \"OpenVPN server\""
            ));
        }
        if ov.get("lan_route").is_some_and(|r| !r.is_empty()) {
            for d in devices(store, "@lan").await {
                out.filter.push(format!(
                    "add rule {t} forward iifname \"pat-ovpn\" oifname \"{d}\" accept comment \"OpenVPN clients to the LAN\""
                ));
            }
        }
    }

    // --- reverse proxy (HAProxy): every enabled frontend's port, on the interface
    // chosen for it; a listen address other than a wildcard is matched too
    let rp = settings(store, "revproxy").await?;
    if on(&rp, "enabled") {
        let rows = sqlx::query(
            "SELECT name, interface, bind, port FROM revproxy_frontends WHERE enabled = 1 ORDER BY id",
        )
        .fetch_all(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("read revproxy_frontends: {e}")))?;
        for r in rows {
            let name: String = r.get(0);
            let iface: Option<String> = r.get(1);
            let bind: Option<String> = r.get(2);
            let port: i64 = r.get(3);
            if !(1..=65535).contains(&port)
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                continue;
            }
            let daddr = match bind
                .as_deref()
                .and_then(|b| b.parse::<std::net::IpAddr>().ok())
            {
                Some(std::net::IpAddr::V4(a)) if !a.is_unspecified() => format!("ip daddr {a} "),
                Some(std::net::IpAddr::V6(a)) if !a.is_unspecified() => format!("ip6 daddr {a} "),
                _ => String::new(),
            };
            for d in devices(
                store,
                iface.as_deref().filter(|i| !i.is_empty()).unwrap_or("@wan"),
            )
            .await
            {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" {daddr}tcp dport {port} accept comment \"reverse proxy {name}\""
                ));
            }
        }
    }

    // --- web proxy: the proxy ports on the LAN side; optional interception
    let px = settings(store, "proxy").await?;
    if on(&px, "enabled") {
        let port: u16 = px.get("port").and_then(|p| p.parse().ok()).unwrap_or(3128);
        let icpt = on(&px, "transparent");
        for d in devices(
            store,
            px.get("interface").map(String::as_str).unwrap_or("@lan"),
        )
        .await
        {
            out.filter.push(format!(
                "add rule {t} input iifname \"{d}\" tcp dport {port} accept comment \"web proxy\""
            ));
            if icpt {
                out.filter.push(format!(
                    "add rule {t} input iifname \"{d}\" tcp dport 3129 accept comment \"web proxy (intercepted HTTP)\""
                ));
                // the router's own web server must stay reachable: only
                // traffic to other hosts is redirected
                out.nat_pre.push(format!(
                    "add rule {t} prerouting iifname \"{d}\" fib daddr type != local tcp dport 80 redirect to :3129 comment \"web proxy intercept\""
                ));
            }
        }
    }

    // --- L2TP
    let l = settings(store, "l2tp").await?;
    if on(&l, "enabled") {
        for d in devices(
            store,
            l.get("interface").map(String::as_str).unwrap_or("@wan"),
        )
        .await
        {
            out.filter.push(format!(
                "add rule {t} input iifname \"{d}\" udp dport 1701 accept comment \"L2TP\""
            ));
        }
    }

    // --- IP tunnels (IPIP / 6in4 / GIF): the encapsulated protocol from each
    // enabled tunnel's remote endpoint (and to its local one when pinned), and
    // ICMP / ICMPv6 on the tunnel link (path MTU discovery, neighbour discovery,
    // ping). Everything else over a tunnel is the user's firewall rules.
    if let Ok(rows) = sqlx::query(
        "SELECT name, kind, remote, local FROM ip_tunnels WHERE enabled = 1 ORDER BY id",
    )
    .fetch_all(store.pool()?)
    .await
    {
        for r in rows {
            let (name, kind, remote, local): (String, String, String, Option<String>) =
                (r.get(0), r.get(1), r.get(2), r.get(3));
            let Ok(remote) = remote.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            if name.is_empty()
                || name.len() > 11
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                continue;
            }
            let proto = match kind.as_str() {
                "ipip" => "4",
                "sit" => "41",
                "gif" => "{ 4, 41 }",
                _ => continue,
            };
            let to = local
                .as_deref()
                .and_then(|l| l.parse::<std::net::Ipv4Addr>().ok())
                .map(|l| format!(" ip daddr {l}"))
                .unwrap_or_default();
            out.filter.push(format!(
                "add rule {t} input ip saddr {remote}{to} meta l4proto {proto} accept comment \"tunnel {name}\""
            ));
            out.filter.push(format!(
                "add rule {t} input iifname \"tn-{name}\" meta l4proto {{ icmp, ipv6-icmp }} accept comment \"tunnel {name} ICMP\""
            ));
        }
    }

    // --- dynamic routing (FRR): BGP sessions from the configured neighbours, OSPF on its interfaces
    let f = settings(store, "frr").await?;
    if on(&f, "bgp_enabled") {
        let rows = sqlx::query("SELECT address FROM frr_bgp_neighbors WHERE enabled = 1")
            .fetch_all(store.pool()?)
            .await
            .map_err(|e| Error::Config(format!("read frr_bgp_neighbors: {e}")))?;
        for r in rows {
            let a: String = r.get(0);
            match a.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(v4)) => out.filter.push(format!(
                    "add rule {t} input ip saddr {v4} tcp dport 179 accept comment \"BGP neighbour\""
                )),
                Ok(std::net::IpAddr::V6(v6)) => out.filter.push(format!(
                    "add rule {t} input ip6 saddr {v6} tcp dport 179 accept comment \"BGP neighbour\""
                )),
                Err(_) => {}
            }
        }
    }
    if on(&f, "ospf_enabled") {
        let rows = sqlx::query("SELECT iface FROM frr_ospf_interfaces WHERE enabled = 1")
            .fetch_all(store.pool()?)
            .await
            .map_err(|e| Error::Config(format!("read frr_ospf_interfaces: {e}")))?;
        let mut done = Vec::new();
        for r in rows {
            for d in devices(store, &r.get::<String, _>(0)).await {
                if !done.contains(&d) {
                    out.filter.push(format!(
                        "add rule {t} input iifname \"{d}\" meta l4proto 89 accept comment \"OSPF\""
                    ));
                    done.push(d);
                }
            }
        }
    }

    // --- SD-WAN edge: the overlay tunnel may reach the LAN and answer pings
    // (the agent measures peers with ICMP over the tunnel); user rules come first
    let ed = settings(store, "edge").await?;
    if on(&ed, "enabled") {
        for c in devices(store, "@lan").await {
            out.filter.push(format!(
                "add rule {t} forward iifname \"sdwan0\" oifname \"{c}\" accept comment \"SD-WAN overlay to LAN\""
            ));
        }
        out.filter.push(format!(
            "add rule {t} input iifname \"sdwan0\" icmp type echo-request accept comment \"SD-WAN overlay ping\""
        ));
    }

    // --- IDS inline mode
    let i = settings(store, "ids").await?;
    if on(&i, "enabled") && i.get("mode").map(String::as_str) == Some("ips") {
        let devs = devices(
            store,
            i.get("interface").map(String::as_str).unwrap_or("@wan"),
        )
        .await;
        if !devs.is_empty() {
            out.filter.push(format!(
                "add chain {t} ids_ips {{ type filter hook forward priority -10 ; policy accept ; }}"
            ));
            for d in devs {
                out.filter.push(format!(
                    "add rule {t} ids_ips iifname \"{d}\" queue num {IDS_QUEUE} bypass comment \"IDS inline in\""
                ));
                out.filter.push(format!(
                    "add rule {t} ids_ips oifname \"{d}\" queue num {IDS_QUEUE} bypass comment \"IDS inline out\""
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn put(s: &ConfigStore, k: &str, v: &str) {
        sqlx::query(
            "INSERT OR REPLACE INTO lan_settings (key, value, updated_at) VALUES (?, ?, 0)",
        )
        .bind(k)
        .bind(v)
        .execute(s.pool().unwrap())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn upnp_is_opened_for_the_listed_clients_on_the_lan_side_only() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth0", Some("wan")).await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        put(&s, "upnp.enabled", "1").await;
        // on, but nobody listed: no input rule at all
        let r = svc_rules(&s).await.unwrap();
        assert!(
            !r.filter
                .iter()
                .any(|l| l.contains("dport 5000") || l.contains("1900")),
            "{r:?}"
        );
        put(
            &s,
            "upnp.clients",
            "10.0.0.5, 02:00:00:00:00:01,10.0.1.0/24, junk; drop table",
        )
        .await;
        let r = svc_rules(&s).await.unwrap();
        let up: Vec<&String> = r.filter.iter().filter(|l| l.contains("UPnP")).collect();
        assert!(up.iter().any(|l| l.contains("iifname \"eth1\" ip saddr { 10.0.0.5, 10.0.1.0/24 } udp dport { 1900, 5351 } accept")), "{up:?}");
        assert!(
            up.iter().any(|l| l.contains(
                "iifname \"eth1\" ether saddr { 02:00:00:00:00:01 } tcp dport 5000 accept"
            )),
            "{up:?}"
        );
        assert!(
            !up.iter().any(|l| l.contains("eth0\" ip saddr")
                || l.contains("junk")
                || l.contains("drop table")),
            "never on the WAN, never raw text: {up:?}"
        );
        assert!(
            up.iter()
                .any(|l| l
                    .contains("forward iifname \"eth0\" oifname \"eth1\" ct status dnat accept"))
        );
    }

    #[tokio::test]
    async fn nothing_for_features_that_are_off() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth0", Some("wan")).await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        assert_eq!(svc_rules(&s).await.unwrap(), VpnRules::default());
        put(&s, "igmp.enabled", "0").await;
        put(&s, "nat64.enabled", "0").await;
        assert_eq!(svc_rules(&s).await.unwrap(), VpnRules::default());
    }

    #[tokio::test]
    async fn reverse_proxy_opens_each_enabled_frontend_port_on_its_interface_only() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth0", Some("wan")).await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        let fe = |name: &str, iface: &str, bind: &str, port: i64, en: i64| {
            let (n, i, b) = (name.to_string(), iface.to_string(), bind.to_string());
            let s = &s;
            async move {
                sqlx::query("INSERT INTO revproxy_frontends (name, enabled, interface, bind, port, mode, updated_at) VALUES (?, ?, ?, ?, ?, 'http', 0)")
                    .bind(n).bind(en).bind(i).bind(b).bind(port)
                    .execute(s.pool().unwrap()).await.unwrap();
            }
        };
        fe("site", "@wan", "0.0.0.0", 443, 1).await;
        fe("intranet", "@lan", "192.168.50.1", 8080, 1).await;
        fe("off", "@wan", "0.0.0.0", 9999, 0).await;
        assert_eq!(
            svc_rules(&s).await.unwrap(),
            VpnRules::default(),
            "feature off: nothing"
        );
        put(&s, "revproxy.enabled", "1").await;
        let f = svc_rules(&s).await.unwrap().filter.join("\n");
        assert!(
            f.contains(
                "input iifname \"eth0\" tcp dport 443 accept comment \"reverse proxy site\""
            ),
            "{f}"
        );
        assert!(
            f.contains("input iifname \"eth1\" ip daddr 192.168.50.1 tcp dport 8080 accept"),
            "{f}"
        );
        assert!(
            !f.contains("9999"),
            "a disabled frontend opens nothing: {f}"
        );
    }

    #[tokio::test]
    async fn guest_network_opens_only_dhcp_dns_ping_and_the_internet_leg() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth0", Some("wan")).await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        put(&s, "guest.enabled", "0").await;
        assert_eq!(
            svc_rules(&s).await.unwrap(),
            VpnRules::default(),
            "off: nothing"
        );
        put(&s, "guest.enabled", "1").await;
        put(
            &s,
            "guest.router_ports",
            "tcp/853, udp/123, tcp/8000-8010, tcp/80; flush ruleset, icmp/1",
        )
        .await;
        let f = svc_rules(&s).await.unwrap().filter.join("\n");
        assert!(
            f.contains("input iifname \"br-guest\" udp sport 68 udp dport 67 accept"),
            "{f}"
        );
        assert!(
            f.contains("input iifname \"br-guest\" meta l4proto { tcp, udp } th dport 53 accept"),
            "{f}"
        );
        assert!(
            f.contains("input iifname \"br-guest\" icmp type echo-request accept"),
            "{f}"
        );
        assert!(f.contains("tcp dport { 853, 8000-8010 } accept"), "{f}");
        assert!(f.contains("udp dport { 123 } accept"), "{f}");
        assert!(
            !f.contains("flush ruleset") && !f.contains("icmp/1"),
            "bad entries never reach nft: {f}"
        );
        assert!(
            f.contains("forward iifname \"br-guest\" oifname \"eth0\" accept"),
            "{f}"
        );
        assert!(
            !f.contains("oifname \"eth1\""),
            "never towards the LAN: {f}"
        );
        // DNS handed out elsewhere, ping off, another bridge name
        put(&s, "guest.dns_servers", "9.9.9.9").await;
        put(&s, "guest.allow_ping", "0").await;
        put(&s, "guest.bridge", "gst0").await;
        let f = svc_rules(&s).await.unwrap().filter.join("\n");
        assert!(
            !f.contains("th dport 53")
                && !f.contains("echo-request")
                && f.contains("iifname \"gst0\""),
            "{f}"
        );
        put(&s, "guest.bridge", "gst0\" accept #").await;
        assert!(
            !svc_rules(&s)
                .await
                .unwrap()
                .filter
                .join("\n")
                .contains("accept #"),
            "an unsafe device name emits nothing"
        );
    }

    #[tokio::test]
    async fn mdns_repeater_accepts_5353_on_each_reflected_interface() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth0", Some("wan")).await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        put(&s, "mdns.enabled", "1").await;
        sqlx::query(
            "INSERT INTO mdns_interfaces (iface, enabled, updated_at) VALUES ('@lan', 1, 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        // one interface is not a repeater: nothing opened
        assert_eq!(svc_rules(&s).await.unwrap(), VpnRules::default());
        sqlx::query(
            "INSERT INTO mdns_interfaces (iface, enabled, updated_at) VALUES ('eth2', 1, 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        let f = svc_rules(&s).await.unwrap().filter.join("\n");
        for d in ["eth1", "eth2"] {
            assert!(
                f.contains(&format!(
                    "input iifname \"{d}\" udp dport 5353 ip daddr 224.0.0.251 accept"
                )),
                "{f}"
            );
            assert!(
                f.contains(&format!(
                    "input iifname \"{d}\" udp dport 5353 ip6 daddr ff02::fb accept"
                )),
                "{f}"
            );
        }
        assert!(
            !f.contains("\"eth0\" udp dport 5353"),
            "never on the WAN: {f}"
        );
        put(&s, "mdns.enabled", "0").await;
        assert_eq!(svc_rules(&s).await.unwrap(), VpnRules::default());
    }

    #[tokio::test]
    async fn dns_on_extra_interfaces_opens_port_53_there_only() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth0", Some("wan")).await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        put(&s, "dns.interfaces", "@lan,wg0").await;
        let r = svc_rules(&s).await.unwrap().filter;
        assert_eq!(
            r,
            vec![
                "add rule inet patronus input iifname \"wg0\" udp dport 53 accept comment \"DNS on wg0\"".to_string(),
                "add rule inet patronus input iifname \"wg0\" tcp dport 53 accept comment \"DNS on wg0\"".to_string(),
            ]
        );
        put(&s, "dns.mode", "off").await;
        assert!(svc_rules(&s).await.unwrap().filter.is_empty());
        put(&s, "dns.mode", "forwarder").await;
        put(&s, "dns.interfaces", "@lan, eth0;x").await;
        assert!(
            svc_rules(&s).await.unwrap().filter.is_empty(),
            "unsafe device names are dropped"
        );
    }

    #[tokio::test]
    async fn tunnels_accept_their_protocol_from_the_remote_endpoint_only() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        sqlx::query(
            "INSERT INTO ip_tunnels (name, kind, remote, local, enabled, updated_at) VALUES \
             ('he', 'sit', '203.0.113.9', '198.51.100.2', 1, 0), \
             ('site', 'ipip', '203.0.113.20', NULL, 1, 0), \
             ('both', 'gif', '203.0.113.30', NULL, 1, 0), \
             ('off', 'sit', '203.0.113.40', NULL, 0, 0), \
             ('bad;x', 'sit', '203.0.113.50', NULL, 1, 0), \
             ('junk', 'sit', 'not-an-ip', NULL, 1, 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        let f = svc_rules(&s).await.unwrap().filter.join("\n");
        assert!(
            f.contains("input ip saddr 203.0.113.9 ip daddr 198.51.100.2 meta l4proto 41 accept"),
            "{f}"
        );
        assert!(
            f.contains("input ip saddr 203.0.113.20 meta l4proto 4 accept"),
            "{f}"
        );
        assert!(
            f.contains("input ip saddr 203.0.113.30 meta l4proto { 4, 41 } accept"),
            "{f}"
        );
        assert!(
            f.contains("input iifname \"tn-he\" meta l4proto { icmp, ipv6-icmp } accept"),
            "{f}"
        );
        assert!(
            !f.contains("203.0.113.40"),
            "disabled tunnels open nothing: {f}"
        );
        assert!(
            !f.contains("bad;x") && !f.contains("203.0.113.50") && !f.contains("not-an-ip"),
            "{f}"
        );
    }

    #[tokio::test]
    async fn each_enabled_feature_opens_exactly_what_it_needs() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_interface_role("eth0", Some("wan")).await.unwrap();
        s.set_interface_role("eth1", Some("lan")).await.unwrap();
        put(&s, "igmp.enabled", "1").await;
        sqlx::query(
            "INSERT INTO igmp_interfaces (iface, enabled, updated_at) VALUES ('@lan', 1, 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        put(&s, "nat64.enabled", "1").await;
        put(&s, "nat64.pool", "192.168.255.0/24").await;
        put(&s, "l2tp.enabled", "1").await;
        put(&s, "ids.enabled", "1").await;
        put(&s, "ids.mode", "ips").await;
        put(&s, "edge.enabled", "1").await;
        put(&s, "frr.bgp_enabled", "1").await;
        put(&s, "frr.ospf_enabled", "1").await;
        sqlx::query("INSERT INTO frr_bgp_neighbors (address, remote_as, enabled, updated_at) VALUES ('203.0.113.1', 65000, 1, 0), ('2001:db8::1', 65000, 1, 0), ('not-an-ip', 1, 1, 0)")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO frr_ospf_interfaces (iface, enabled, updated_at) VALUES ('@lan', 1, 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        let r = svc_rules(&s).await.unwrap();
        let f = r.filter.join("\n");
        assert!(
            f.contains("input iifname \"eth1\" ip protocol igmp accept"),
            "{f}"
        );
        assert!(
            f.contains("forward iifname \"eth0\" oifname \"eth1\" ip daddr 224.0.0.0/4 accept"),
            "{f}"
        );
        assert!(
            f.contains("forward iifname \"eth1\" oifname \"nat64\" ip6 daddr 64:ff9b::/96 accept"),
            "{f}"
        );
        assert!(
            f.contains("input iifname \"eth0\" udp dport 1701 accept"),
            "{f}"
        );
        assert!(
            f.contains("ids_ips iifname \"eth0\" queue num 3 bypass"),
            "{f}"
        );
        assert!(
            f.contains("input ip saddr 203.0.113.1 tcp dport 179 accept"),
            "{f}"
        );
        assert!(
            f.contains("input ip6 saddr 2001:db8::1 tcp dport 179 accept"),
            "{f}"
        );
        assert!(!f.contains("not-an-ip"), "{f}");
        assert!(
            f.contains("input iifname \"eth1\" meta l4proto 89 accept"),
            "{f}"
        );
        assert_eq!(r.nat_exempt.len(), 1);
        assert!(r.nat_exempt[0].contains("ip saddr 192.168.255.0/24 oifname \"eth0\" masquerade"));
    }

    #[test]
    fn only_clean_networks_and_devices_pass() {
        assert_eq!(safe_net("10.0.0.0/8", false).as_deref(), Some("10.0.0.0/8"));
        assert_eq!(safe_net("10.0.0.0/8", true), None);
        assert_eq!(safe_net("x; drop", false), None);
        assert!(!safe_dev("eth0\" accept #"));
    }
}
