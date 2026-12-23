//! UPnP IGD / NAT-PMP / PCP for LAN clients (USE=upnp, off by default).
//!
//! `miniupnpd` (nftables backend) runs through the supervisor with a
//! generated config. It lets LAN clients ask for port mappings on the WAN
//! address; in secure mode a client may only map its own address, and only
//! ports inside the range set here. miniupnpd keeps its mappings in its own
//! nftables table; the Patronus firewall opens the discovery/control ports on
//! the LAN side only and forwards mapped (DNAT'ed) traffic towards the LAN.

use crate::lan;
use crate::supervise::{which, Supervisor};
use crate::svc::{self, Field, Kind, Settings, Spec, Svc};
use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};

pub const INSTANCE: &str = "miniupnpd";

static FIELDS: [Field; 11] = [
    Field::new("enabled", "UPnP / NAT-PMP", Kind::Bool)
        .def("0")
        .help("Off by default: any program on the LAN can open WAN ports while this is on"),
    Field::new("interface", "Serve clients on", Kind::Iface)
        .def("@lan")
        .help("SSDP (UDP 1900), the control URL (TCP 5000) and NAT-PMP (UDP 5351) are opened on this interface only"),
    Field::new("ext_interface", "WAN interface", Kind::Iface).def("@wan"),
    Field::new("upnp", "UPnP IGD", Kind::Bool).def("1"),
    Field::new("natpmp", "NAT-PMP / PCP", Kind::Bool).def("1"),
    Field::new("ext_ip", "Announce this public address", Kind::Ipv4)
        .help("optional: for 1:1 NAT or double NAT, where the WAN address is private; miniupnpd refuses private WAN addresses otherwise"),
    Field::new("clients", "Allowed clients", Kind::Text)
        .help("Who may open ports: IPv4 addresses, IPv4/prefix networks or MAC addresses, comma separated (for example the two consoles). Empty = nobody (the daemon runs but refuses every request); 0.0.0.0/0 = every LAN client. A MAC is resolved to its current DHCP lease at every apply, so give the device a DHCP reservation"),
    Field::new("ports", "Mappable ports", Kind::Ports)
        .help("Ports (and ranges) a client may map, for example 88,500,3074,3544,4500,9000-9999 for Xbox Live + Fortnite. Empty = the lowest..highest range below"),
    Field::new("secure_mode", "Clients map only their own address", Kind::Bool).def("1"),
    Field::new("port_min", "Lowest mappable external port", Kind::Int(1024, 65535)).def("1024"),
    Field::new("port_max", "Highest mappable external port", Kind::Int(1024, 65535)).def("65535"),
];

static SPEC: Spec = Spec {
    slug: "upnp",
    title: "UPnP / NAT-PMP",
    blurb:
        "Lets LAN programs (games, VoIP, torrent clients) open WAN port mappings by themselves. \
            Runs miniupnpd. Off by default: enable it only on trusted LANs.",
    applier: "upnp",
    fields: &FIELDS,
    colls: &[],
    actions: &[],
};

pub struct UpnpSvc;

#[async_trait]
impl Svc for UpnpSvc {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    async fn put(&self, store: &ConfigStore, body: &Value) -> Result<()> {
        let cur = Settings::load(store, &SPEC).await?;
        let n = |k: &str| {
            body.get(k)
                .and_then(|v| {
                    v.as_str()
                        .map(|s| s.to_string())
                        .or_else(|| v.as_i64().map(|i| i.to_string()))
                })
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or_else(|| cur.n(k))
        };
        if let Some(c) = body.get("clients").and_then(Value::as_str) {
            parse_clients(c)?;
        }
        if n("port_min") > n("port_max") {
            return Err(lan::invalid(
                "UPnP: the lowest mappable port is above the highest",
            ));
        }
        svc::put_settings(store, &SPEC, body).await
    }
}

/// miniupnpd.conf. `lan_dev`/`wan_dev` are device names; `ext_ip` declares the WAN address
/// when the WAN address is private (double NAT), where miniupnpd refuses to
/// map unless told otherwise.
pub fn render_conf(
    s: &Settings,
    lan_devs: &[String],
    wan_dev: &str,
    ext_ip: Option<&str>,
    lease: &str,
    client_nets: &[String],
) -> String {
    let mut c = lan::header("#", "miniupnpd");
    c.push_str(&format!("ext_ifname={wan_dev}\n"));
    for d in lan_devs {
        c.push_str(&format!("listening_ip={d}\n"));
    }
    c.push_str("port=5000\nenable_natpmp=");
    c.push_str(if s.b("natpmp") { "yes\n" } else { "no\n" });
    c.push_str("enable_upnp=");
    c.push_str(if s.b("upnp") { "yes\n" } else { "no\n" });
    c.push_str(&format!(
        "secure_mode={}\nsystem_uptime=yes\nlease_file={lease}\nclean_ruleset_interval=600\n",
        if s.b("secure_mode") { "yes" } else { "no" }
    ));
    if let Some(ip) = ext_ip {
        // a private or reserved WAN address: declare it as the public one
        c.push_str(&format!("ext_ip={ip}\n"));
    }
    c.push_str("friendly_name=Patronus\n");
    // The allow list below is IPv4 only. IGDv2 IPv6 pinholes are not checked against it, so any LAN host could open
    // an inbound IPv6 hole to itself (found live: two hosts that were on no list had TCP 8333 open from the WAN).
    c.push_str("ipv6_disable=yes\n");
    // miniupnpd's nftables backend writes into chains that must already
    // exist; it never creates them. They live in a table of Patronus' own.
    c.push_str(&format!(
        "upnp_table_name={NFT_TABLE}\nupnp_nat_table_name={NFT_TABLE}\nupnp_forward_chain=forward_miniupnpd\nupnp_nat_chain=prerouting_miniupnpd\nupnp_nat_postrouting_chain=postrouting_miniupnpd\n"
    ));
    // only the listed clients (fail closed: none listed = nothing allowed) and only the configured EXTERNAL ports; the
    // internal port is free (a console whose 3074 is taken asks for another external port and keeps 3074 inside).
    // Everything else is denied (miniupnpd takes the first matching rule).
    for net in client_nets {
        for (lo, hi) in mappable_ports(s) {
            c.push_str(&format!("allow {lo}-{hi} {net} 1-65535\n"));
        }
    }
    c.push_str("deny 0-65535 0.0.0.0/0 0-65535\n");
    c
}

/// The ports a client may map: the `ports` list, else `port_min`..`port_max`.
pub fn mappable_ports(s: &Settings) -> Vec<(u16, u16)> {
    let list = s.s("ports");
    if !list.trim().is_empty() {
        if let Ok(p) = svc::parse_ports(&list) {
            return p;
        }
    }
    vec![(
        s.n("port_min").clamp(1024, 65535) as u16,
        s.n("port_max").clamp(1024, 65535) as u16,
    )]
}

/// One entry of the `clients` ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Client {
    /// IPv4 address (`/32`) or network.
    Net(std::net::Ipv4Addr, u8),
    /// Hardware address, lowercase `aa:bb:cc:dd:ee:ff`.
    Mac(String),
}

/// Parse the `clients` setting (comma/space separated). Anything that is not an IPv4 address,
/// an IPv4/prefix or a MAC is an error: the list ends up in a daemon config and nft rules.
pub fn parse_clients(s: &str) -> Result<Vec<Client>> {
    let mut out = Vec::new();
    for t in s
        .split([',', ' ', '\n', ';'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let c = if t.contains(':') || t.contains('-') {
            Client::Mac(lan::check_mac(t)?)
        } else {
            let (a, p) = match t.split_once('/') {
                Some((a, p)) => (a, p.parse::<u8>().ok().filter(|p| *p <= 32)),
                None => (t, Some(32)),
            };
            match (a.parse::<std::net::Ipv4Addr>(), p) {
                (Ok(ip), Some(p)) => Client::Net(ip, p),
                _ => {
                    return Err(lan::invalid(format!(
                        "UPnP clients: {t:?} is not an IPv4 address, IPv4/prefix or MAC address"
                    )))
                }
            }
        };
        if !out.contains(&c) {
            out.push(c);
        }
    }
    if out.len() > 16 {
        return Err(lan::invalid("UPnP clients: at most 16 entries"));
    }
    Ok(out)
}

/// The `ip/prefix` list for miniupnpd's allow rules. A MAC is looked up in dnsmasq lease text
/// (`expiry mac ip host id`) and then in `ip neigh` output (`ip dev x lladdr mac STATE`);
/// the MACs that match nothing are returned too so the caller can say so.
pub fn client_nets(clients: &[Client], leases: &str, neigh: &str) -> (Vec<String>, Vec<String>) {
    let mut nets: Vec<String> = Vec::new();
    let mut missing = Vec::new();
    let mut add = |n: String| {
        if !nets.contains(&n) {
            nets.push(n)
        }
    };
    for c in clients {
        match c {
            Client::Net(ip, p) => add(format!("{ip}/{p}")),
            Client::Mac(m) => {
                let mut ips: Vec<String> = Vec::new();
                for l in leases.lines() {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    if f.len() >= 3
                        && f[1].eq_ignore_ascii_case(m)
                        && f[2].parse::<std::net::Ipv4Addr>().is_ok()
                    {
                        ips.push(f[2].to_string());
                    }
                }
                for l in neigh.lines() {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    if let (Some(ip), Some(i)) = (f.first(), f.iter().position(|x| *x == "lladdr"))
                    {
                        if f.get(i + 1).is_some_and(|x| x.eq_ignore_ascii_case(m))
                            && ip.parse::<std::net::Ipv4Addr>().is_ok()
                            && !f.contains(&"FAILED")
                        {
                            ips.push((*ip).to_string());
                        }
                    }
                }
                if ips.is_empty() {
                    missing.push(m.clone());
                }
                for ip in ips {
                    add(format!("{ip}/32"));
                }
            }
        }
    }
    (nets, missing)
}

/// The nft table holding miniupnpd's mapping chains (kernel state, not
/// persisted by the firewall applier: recreated here at every apply).
pub const NFT_TABLE: &str = "patronus_upnp";

const NFT_SKELETON: &str = "table inet patronus_upnp {
  chain forward { type filter hook forward priority -10; policy accept; jump forward_miniupnpd; }
  chain forward_miniupnpd { }
  chain prerouting { type nat hook prerouting priority dstnat; policy accept; jump prerouting_miniupnpd; }
  chain prerouting_miniupnpd { }
  chain postrouting { type nat hook postrouting priority srcnat; policy accept; jump postrouting_miniupnpd; }
  chain postrouting_miniupnpd { }
}
";

fn nft_table_exists() -> bool {
    std::process::Command::new("nft")
        .args(["list", "table", "inet", NFT_TABLE])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Create the mapping chains once (a later apply keeps live mappings).
fn ensure_nft_table() -> Result<()> {
    use std::io::Write;
    if nft_table_exists() {
        return Ok(());
    }
    let mut child = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| Error::Service(format!("nft: {e}")))?;
    child
        .stdin
        .take()
        .ok_or_else(|| Error::Service("nft: no stdin".into()))?
        .write_all(NFT_SKELETON.as_bytes())
        .map_err(|e| Error::Service(format!("nft: {e}")))?;
    let out = child
        .wait_with_output()
        .map_err(|e| Error::Service(format!("nft: {e}")))?;
    if !out.status.success() {
        return Err(Error::Service(format!(
            "UPnP: nft table: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn drop_nft_table() {
    if nft_table_exists() {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", NFT_TABLE])
            .output();
    }
}

#[derive(Clone)]
pub struct UpnpApplier {
    sup: Supervisor,
}

impl Default for UpnpApplier {
    fn default() -> Self {
        Self {
            sup: Supervisor::detect(),
        }
    }
}

impl UpnpApplier {
    pub fn with_supervisor(sup: Supervisor) -> Self {
        Self { sup }
    }
}

#[async_trait]
impl Applier for UpnpApplier {
    fn name(&self) -> &'static str {
        "upnp"
    }

    fn phase(&self) -> Phase {
        Phase::Services
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let mut rep = ApplyReport::default();
        let s = Settings::load(store, &SPEC).await?;
        if !s.b("enabled") {
            let was = self.sup.stop(svc::DAEMON_SERVICE, INSTANCE).await?;
            drop_nft_table();
            rep.applied(if was {
                "UPnP/NAT-PMP stopped"
            } else {
                "UPnP/NAT-PMP is off"
            });
            return Ok(rep);
        }
        let bin = which("miniupnpd").ok_or_else(|| {
            Error::Service(
                "UPnP needs miniupnpd, which is not installed (emerge net-misc/miniupnpd, USE=upnp)".into(),
            ).tag_missing("miniupnpd")
        })?;
        let lan_devs = lan::resolve_iface(store, &s.s("interface")).await?;
        let wan_devs = lan::resolve_iface(store, &s.s("ext_interface")).await?;
        let (Some(wan), false) = (wan_devs.first(), lan_devs.is_empty()) else {
            return Err(lan::invalid(
                "UPnP: the LAN and WAN interfaces need a role (Interfaces page)",
            ));
        };
        let conf = self.sup.paths.state_dir.join("miniupnpd.conf");
        let lease = self.sup.paths.state_dir.join("upnp.leases");
        let clients = parse_clients(&s.s("clients"))?;
        let leases = std::fs::read_to_string("/var/lib/misc/dnsmasq.leases").unwrap_or_default();
        let neigh = std::process::Command::new("ip")
            .args(["-4", "neigh", "show"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let (nets, unresolved) = client_nets(&clients, &leases, &neigh);
        if clients.is_empty() {
            rep.warn("UPnP is on but no client is allowed (Allowed clients is empty): every request is refused");
        }
        for m in &unresolved {
            rep.warn(format!("UPnP: no DHCP lease or neighbour entry for {m} yet, it is refused until the device appears and the service is applied again"));
        }
        let text = render_conf(
            &s,
            &lan_devs,
            wan,
            Some(s.s("ext_ip")).filter(|a| !a.is_empty()).as_deref(),
            &lease.to_string_lossy(),
            &nets,
        );
        ensure_nft_table()?;
        let started = svc::ensure_daemon(
            &self.sup,
            INSTANCE,
            vec![
                bin.to_string_lossy().into(),
                "-d".into(),
                "-f".into(),
                conf.to_string_lossy().into(),
            ],
            vec![(conf, text, 0o644)],
        )
        .await?;
        rep.applied(format!(
            "miniupnpd {} (WAN {wan}, clients on {})",
            if started {
                "(re)started"
            } else {
                "running, unchanged"
            },
            lan_devs.join(", ")
        ));
        Ok(rep)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        let s = Settings::load(store, &SPEC).await?;
        if !s.b("enabled") {
            return Ok("# UPnP/NAT-PMP off\n".into());
        }
        let lan_devs = lan::resolve_iface(store, &s.s("interface"))
            .await
            .unwrap_or_default();
        let wan = lan::resolve_iface(store, &s.s("ext_interface"))
            .await
            .unwrap_or_default();
        Ok(render_conf(
            &s,
            &lan_devs,
            wan.first().map(String::as_str).unwrap_or("?"),
            None,
            "upnp.leases",
            &parse_clients(&s.s("clients"))
                .map(|c| client_nets(&c, "", "").0)
                .unwrap_or_default(),
        ))
    }

    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        let s = Settings::load(store, &SPEC).await?;
        Ok(json!({
            "enabled": s.b("enabled"),
            "installed": which("miniupnpd").is_some(),
            "running": self.sup.is_running(svc::DAEMON_SERVICE, INSTANCE),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(pairs: &[(&str, &str)]) -> Settings {
        let mut m = serde_json::Map::new();
        for (k, v) in pairs {
            m.insert((*k).into(), json!(v));
        }
        Settings(m)
    }

    #[test]
    fn config_follows_the_settings() {
        let s = settings(&[
            ("natpmp", "1"),
            ("upnp", "0"),
            ("secure_mode", "1"),
            ("port_min", "2000"),
            ("port_max", "3000"),
        ]);
        let nets = vec!["10.0.0.5/32".to_string()];
        let c = render_conf(
            &s,
            &["eth1".into()],
            "eth0",
            Some("10.0.0.2"),
            "/x/leases",
            &nets,
        );
        assert!(c.contains("ext_ifname=eth0\nlistening_ip=eth1\n"));
        assert!(c.contains("enable_natpmp=yes\n") && c.contains("enable_upnp=no\n"));
        assert!(c.contains("secure_mode=yes\n") && c.contains("ext_ip=10.0.0.2\n"));
        assert!(c.contains("allow 2000-3000 10.0.0.5/32 1-65535\ndeny 0-65535"));
        assert!(!c.contains("allow 2000-3000 0.0.0.0/0"));
        // IPv6 pinholes bypass the IPv4 allow list, so they are always off
        assert!(c.contains("ipv6_disable=yes\n"));
        assert!(c.contains("upnp_table_name=patronus_upnp\nupnp_nat_table_name=patronus_upnp\n"));
        assert!(c.contains("upnp_nat_chain=prerouting_miniupnpd\n"));
        for chain in [
            "forward_miniupnpd",
            "prerouting_miniupnpd",
            "postrouting_miniupnpd",
        ] {
            assert!(
                NFT_SKELETON.contains(&format!("chain {chain} {{ }}")),
                "{chain}"
            );
        }
        assert!(!render_conf(&s, &["eth1".into()], "eth0", None, "l", &nets).contains("ext_ip"));
    }

    #[test]
    fn no_clients_means_deny_everything() {
        let s = settings(&[("port_min", "1024"), ("port_max", "65535")]);
        let c = render_conf(&s, &["eth1".into()], "eth0", None, "l", &[]);
        assert!(!c.contains("allow "));
        assert!(c.trim_end().ends_with("deny 0-65535 0.0.0.0/0 0-65535"));
    }

    #[test]
    fn port_list_beats_the_range_and_every_client_gets_every_port() {
        let s = settings(&[
            ("ports", "3074,3544,9000-9999"),
            ("port_min", "1024"),
            ("port_max", "65535"),
        ]);
        assert_eq!(
            mappable_ports(&s),
            vec![(3074, 3074), (3544, 3544), (9000, 9999)]
        );
        let nets = vec!["10.0.0.5/32".to_string(), "10.0.0.6/32".to_string()];
        let c = render_conf(&s, &["eth1".into()], "eth0", None, "l", &nets);
        assert_eq!(c.matches("\nallow ").count(), 6);
        assert!(c.contains("allow 9000-9999 10.0.0.6/32 1-65535\n"));
        // no list: the range (clamped to unprivileged ports)
        let s = settings(&[("port_min", "10"), ("port_max", "70000")]);
        assert_eq!(mappable_ports(&s), vec![(1024, 65535)]);
    }

    #[test]
    fn clients_are_parsed_strictly() {
        let c = parse_clients("10.0.0.5, 02:00:00:00:00:01 10.0.1.0/24;02-00-00-00-00-02").unwrap();
        assert_eq!(c.len(), 4);
        assert_eq!(c[1], Client::Mac("02:00:00:00:00:01".into()));
        assert_eq!(c[3], Client::Mac("02:00:00:00:00:02".into()));
        assert!(parse_clients("").unwrap().is_empty());
        for bad in [
            "10.0.0.1/33",
            "10.0.0.256",
            "evil\nallow 1-2 0.0.0.0/0",
            "10.0.0.1/8x",
            "zz:zz:zz:zz:zz:zz",
            "fe80::1",
            "host.example",
        ] {
            assert!(parse_clients(bad).is_err(), "{bad}");
        }
        let many = (1..=17)
            .map(|i| format!("10.0.0.{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_clients(&many).is_err());
    }

    #[test]
    fn a_mac_resolves_through_leases_then_neighbours_and_unknown_ones_are_reported() {
        let leases = "1796637796 02:00:00:00:00:01 10.0.0.5 XBOX 01:02:00:00:00:00:01\n1796637785 02:00:00:00:00:02 10.0.0.6 * 01:e8\n";
        let neigh = "10.0.0.77 dev ens18 lladdr aa:bb:cc:dd:ee:ff STALE\n10.0.0.78 dev ens18 lladdr 11:22:33:44:55:66 FAILED\nfe80::1 dev ens18 lladdr aa:bb:cc:dd:ee:ff STALE\n";
        let c = parse_clients("02:00:00:00:00:01,02:00:00:00:00:02,aa:bb:cc:dd:ee:ff,11:22:33:44:55:66,192.168.1.0/24").unwrap();
        let (nets, missing) = client_nets(&c, leases, neigh);
        assert_eq!(
            nets,
            vec![
                "10.0.0.5/32",
                "10.0.0.6/32",
                "10.0.0.77/32",
                "192.168.1.0/24"
            ]
        );
        assert_eq!(missing, vec!["11:22:33:44:55:66"]);
    }

    #[tokio::test]
    async fn put_refuses_a_bad_client_list_and_a_backwards_range() {
        let st = ConfigStore::open_in_memory().await.unwrap();
        assert!(UpnpSvc
            .put(&st, &json!({"clients": "10.0.0.1, nonsense"}))
            .await
            .is_err());
        assert!(UpnpSvc.put(&st, &json!({"ports": "3074,0"})).await.is_err());
        UpnpSvc
            .put(
                &st,
                &json!({"clients": "10.0.0.1,02:00:00:00:00:01", "ports": "3074,9000-9999"}),
            )
            .await
            .unwrap();
        let s = Settings::load(&st, &SPEC).await.unwrap();
        assert_eq!(s.s("ports"), "3074,9000-9999");
        assert!(!s.b("enabled"), "off by default");
    }
}
