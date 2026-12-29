//! `patronus import-pfsense | import-opnsense | import-xml <config.xml>`
//!
//! Reads a pfSense or OPNsense `config.xml` export offline and turns it into Patronus store
//! resources. Dry run is the default: it prints a coverage table (found / imported / skipped per
//! area), the list of everything skipped with the reason, and a row diff of what the store would
//! look like afterwards. `--apply` takes a configuration generation (kind `import`), writes the
//! store, and applies it through the normal apply path with the usual revert-on-failure (and
//! `--confirm-in N` for a commit-confirmed trial). `--stage` only writes the store.
//!
//! | config.xml | Patronus |
//! |---|---|
//! | `interfaces` (+ `vlans`) | NetConfig interfaces (role wan/lan/optN), static/DHCP v4, VLAN interfaces |
//! | `dhcpd`, OPNsense `dnsmasq` ranges/hosts | DHCP pools + static leases |
//! | `aliases` (host/network/port) | firewall aliases (nft sets) |
//! | `filter` rules, OPNsense `Filter` rules | firewall rules (aliases as `$name`) |
//! | `nat` port forwards / outbound rules | port forwards, masquerade/SNAT |
//! | `staticroutes`, `gateways`, gateway groups | static routes, gateways, gateway groups |
//! | hostname, domain, timezone, DNS servers, NTP servers, DNS host overrides | general, DNS and NTP settings, DNS hosts |
//!
//! Never imported: password hashes, private keys, certificates, pre-shared keys (the report names
//! them as skipped). Anything without a mapping ends in the skipped list with its reason.

use super::import_uci::{
    self, GroupPlan, GwPlan, IfacePlan, Plan, PoolPlan, RoutePlan, StaticPlan,
};
use anyhow::{bail, Context, Result};
use patronus_core::types::{
    ChainType, FirewallAction, FirewallRule, IpVersion, NatRule, NatType, PortSpec, Protocol,
};
use patronus_network::ipnetwork::IpNetwork;
use patronus_network::netconf::{NetConfig, V4Mode, V6Mode, VlanConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

#[path = "import_xml_parse.rs"]
mod xml;
pub use xml::{parse_xml, Node, MAX_BYTES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Pfsense,
    Opnsense,
}

impl Flavor {
    pub fn name(self) -> &'static str {
        match self {
            Flavor::Pfsense => "pfSense",
            Flavor::Opnsense => "OPNsense",
        }
    }
    pub fn parse(s: &str) -> Result<Option<Flavor>> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(None),
            "pfsense" => Ok(Some(Flavor::Pfsense)),
            "opnsense" => Ok(Some(Flavor::Opnsense)),
            o => bail!("--flavor {o:?} (auto, pfsense or opnsense)"),
        }
    }
}

/// The root element names the product.
pub fn detect(root: &Node) -> Option<Flavor> {
    match root.name.as_str() {
        "pfsense" => Some(Flavor::Pfsense),
        "opnsense" => Some(Flavor::Opnsense),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// plan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct AliasPlan {
    pub name: String,
    pub port: bool,
    pub entries: Vec<String>,
    pub description: Option<String>,
}

#[derive(Debug, Default)]
pub struct XPlan {
    /// Interfaces, DHCP, rules, NAT, routes, gateways, DNS/NTP: the shared (UCI importer) plan.
    pub base: Plan,
    pub vlans: Vec<VlanConfig>,
    pub aliases: Vec<AliasPlan>,
    /// area -> (found, imported)
    pub counts: BTreeMap<&'static str, (usize, usize)>,
    /// (area, item, reason)
    pub skipped: Vec<(String, String, String)>,
    /// Top-level sections without any mapping: (name, reason)
    pub sections: Vec<(String, String)>,
    pub flavor: Option<&'static str>,
}

const AREAS: &[&str] = &[
    "interfaces",
    "vlans",
    "dhcp pools",
    "dhcp static leases",
    "aliases",
    "firewall rules",
    "port forwards",
    "outbound nat",
    "static routes",
    "gateways",
    "gateway groups",
    "dns hosts",
    "system (hostname, dns, ntp)",
    "users and groups",
];

struct Cx<'a> {
    root: &'a Node,
    flavor: Flavor,
    maps: &'a BTreeMap<String, String>,
    x: XPlan,
    /// logical name -> info
    ifs: BTreeMap<String, If>,
    /// vlanif -> (parent, tag)
    vlanif: BTreeMap<String, (String, u16)>,
    gws: BTreeMap<String, Gw>,
    host_aliases: BTreeSet<String>,
    port_aliases: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct If {
    device: String,
    /// `@wan` or the device
    spec: String,
    net: Option<IpNetwork>,
    addr: Option<Ipv4Addr>,
}

#[derive(Debug, Clone)]
struct Gw {
    addr: Option<IpAddr>,
}

impl<'a> Cx<'a> {
    fn found(&mut self, area: &'static str, n: usize) {
        self.x.counts.entry(area).or_default().0 += n;
    }
    fn imported(&mut self, area: &'static str, n: usize) {
        self.x.counts.entry(area).or_default().1 += n;
    }
    fn skip(&mut self, area: &str, item: impl Into<String>, why: impl Into<String>) {
        self.x
            .skipped
            .push((area.to_string(), item.into(), why.into()));
    }
    /// The config.xml node holding the OPNsense MVC model `OPNsense/<model>` (or None).
    fn opn(&self, path: &str) -> Option<&'a Node> {
        self.root.at(&format!("OPNsense/{path}"))
    }
}

fn truthy(s: &str) -> bool {
    !matches!(
        s.to_ascii_lowercase().as_str(),
        "0" | "no" | "false" | "off"
    )
}

fn parse_ports(s: &str, port_aliases: &BTreeSet<String>) -> Result<PortSpec, String> {
    let s = s.trim();
    if port_aliases.contains(s) {
        return Ok(PortSpec::Alias(s.to_string()));
    }
    let one = |p: &str| p.trim().parse::<u16>().ok().filter(|n| *n != 0);
    if let Some((a, b)) = s.split_once(['-', ':']) {
        return match (one(a), one(b)) {
            (Some(a), Some(b)) if a <= b => Ok(PortSpec::Range(a, b)),
            _ => Err(format!("port range {s:?}")),
        };
    }
    one(s)
        .map(PortSpec::Single)
        .ok_or_else(|| format!("port {s:?} (a number, a range or a port alias)"))
}

fn net_of(addr: Ipv4Addr, prefix: u8) -> Option<IpNetwork> {
    let n = IpNetwork::new(IpAddr::V4(addr), prefix).ok()?;
    IpNetwork::new(n.network(), prefix).ok()
}

/// Build the plan. `maps`: logical name (`wan`, `opt1`) or physical device (`em0`) -> Patronus device.
pub fn build_plan(root: &Node, flavor: Flavor, maps: &BTreeMap<String, String>) -> Result<XPlan> {
    let mut cx = Cx {
        root,
        flavor,
        maps,
        x: XPlan {
            flavor: Some(flavor.name()),
            ..Default::default()
        },
        ifs: BTreeMap::new(),
        vlanif: BTreeMap::new(),
        gws: BTreeMap::new(),
        host_aliases: BTreeSet::new(),
        port_aliases: BTreeSet::new(),
    };
    for a in AREAS {
        cx.x.counts.entry(a).or_default();
    }
    vlans(&mut cx);
    gateways(&mut cx);
    interfaces(&mut cx);
    system(&mut cx);
    aliases(&mut cx);
    dhcp(&mut cx);
    dns_hosts(&mut cx);
    filter_rules(&mut cx);
    nat(&mut cx);
    routes(&mut cx);
    users(&mut cx);
    sections(&mut cx);
    let mut x = cx.x;
    x.base.ext.gateways.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(x)
}

fn dev_of(cx: &Cx, logical: &str, physical: &str) -> String {
    if let Some(d) = cx.maps.get(logical).or_else(|| cx.maps.get(physical)) {
        return d.clone();
    }
    // a VLAN parent is named by its physical device: follow the mapping of the interface that owns it
    if let Some(owner) = cx
        .root
        .at("interfaces")
        .and_then(|i| i.kids.iter().find(|k| k.t("if") == Some(physical)))
    {
        if let Some(d) = cx.maps.get(&owner.name) {
            return d.clone();
        }
    }
    if let Some((parent, tag)) = cx.vlanif.get(physical) {
        return format!("{}.{tag}", dev_of(cx, "", parent));
    }
    physical.to_string()
}

fn vlans(cx: &mut Cx) {
    let list: Vec<&Node> = cx
        .root
        .at("vlans")
        .map(|v| v.kids_named("vlan").collect())
        .unwrap_or_default();
    cx.found("vlans", list.len());
    let mut out = Vec::new();
    for v in list {
        let (Some(parent), Some(tag)) = (v.t("if"), v.t("tag").and_then(|t| t.parse::<u16>().ok()))
        else {
            let n = v.t("vlanif").unwrap_or("?").to_string();
            cx.skip("vlans", n, "no parent interface or no valid tag");
            continue;
        };
        if !(1..=4094).contains(&tag) {
            cx.skip(
                "vlans",
                format!("{parent} tag {tag}"),
                "VLAN id outside 1-4094",
            );
            continue;
        }
        let vif = v
            .t("vlanif")
            .map(str::to_string)
            .unwrap_or_else(|| format!("{parent}.{tag}"));
        cx.vlanif.insert(vif, (parent.to_string(), tag));
        out.push((
            parent.to_string(),
            tag,
            v.t("descr").map(str::to_string),
            v.t("proto").map(str::to_string),
        ));
    }
    for (parent, tag, descr, proto) in out {
        let pdev = dev_of(cx, "", &parent);
        cx.x.vlans.push(VlanConfig {
            name: format!("{pdev}.{tag}"),
            parent: pdev,
            vlan_id: tag,
            protocol: match proto.as_deref() {
                Some("802.1ad") | Some("ad") => "802.1ad".into(),
                _ => "802.1q".into(),
            },
            enabled: true,
            description: descr
                .or_else(|| Some(format!("imported from {} VLAN {tag}", cx.flavor.name()))),
        });
        cx.imported("vlans", 1);
    }
}

fn gateways(cx: &mut Cx) {
    // pfSense: gateways/gateway_item; OPNsense 26.x: OPNsense/Gateways/gateway_item
    let items: Vec<&Node> = match cx.flavor {
        Flavor::Pfsense => cx
            .root
            .at("gateways")
            .map(|g| g.kids_named("gateway_item").collect())
            .unwrap_or_default(),
        Flavor::Opnsense => cx
            .opn("Gateways")
            .map(|g| g.kids_named("gateway_item").collect())
            .unwrap_or_default(),
    };
    let groups: Vec<&Node> = cx
        .root
        .at("gateways")
        .map(|g| g.kids_named("gateway_group").collect())
        .unwrap_or_default();
    cx.found("gateways", items.len());
    cx.found("gateway groups", groups.len());
    // names first (interfaces need the addresses), the interface devices are resolved afterwards
    let mut pending = Vec::new();
    for g in items {
        let Some(name) = g.t("name") else { continue };
        if g.on("disabled") {
            cx.skip("gateways", name, "disabled in the source");
            continue;
        }
        let addr = g.t("gateway").and_then(|a| a.parse::<IpAddr>().ok());
        cx.gws.insert(name.to_string(), Gw { addr });
        pending.push((name.to_string(), g));
    }
    let gnodes: Vec<(String, Option<String>, String, Vec<String>)> = pending
        .iter()
        .map(|(n, g)| {
            let mon = g.t("monitor").map(str::to_string).or_else(|| {
                g.t("gateway")
                    .filter(|a| a.parse::<IpAddr>().is_ok())
                    .map(str::to_string)
            });
            (
                n.clone(),
                g.t("interface").map(str::to_string),
                match g.t("ipprotocol") {
                    Some("inet6") => "inet6".to_string(),
                    _ => "inet".to_string(),
                },
                mon.into_iter().collect(),
            )
        })
        .collect();
    // device names of interfaces are resolved in `interfaces`, which runs next: keep the logical name
    // in `interface` for now and fix it there
    for (n, iface, fam, mon) in gnodes {
        let Some(iface) = iface else {
            cx.skip("gateways", n, "no interface");
            continue;
        };
        cx.x.base.ext.gateways.push(GwPlan {
            name: n,
            interface: iface,
            family: fam,
            monitor_ips: mon,
            reliability: 1,
            interval: 5,
            down: 5,
            up: 5,
        });
        cx.imported("gateways", 1);
    }
    for g in groups {
        let Some(name) = g.t("name") else { continue };
        let mut members: Vec<(String, u32, u32)> = Vec::new();
        for k in g.kids.iter().filter(|k| k.name.starts_with("item")) {
            if k.text.is_empty() {
                continue;
            }
            let (gw, tier, _) = match cx.flavor {
                Flavor::Pfsense => {
                    // `GW|tier|virtual-ip`
                    let mut p = k.text.split('|');
                    let gw = p.next().unwrap_or("").to_string();
                    let tier = p.next().and_then(|t| t.parse().ok()).unwrap_or(1u32);
                    (gw, tier, 0)
                }
                Flavor::Opnsense => {
                    // `item` = tier 1, `item2` = tier 2, ...
                    let tier = k.name.trim_start_matches("item").parse().unwrap_or(1u32);
                    (k.text.clone(), tier, 0)
                }
            };
            members.push((gw, tier.clamp(1, 5), 1));
        }
        members.retain(|(m, _, _)| cx.gws.contains_key(m));
        if members.is_empty() {
            cx.skip("gateway groups", name, "no member gateway was imported");
            continue;
        }
        cx.x.base.ext.groups.push(GroupPlan {
            name: name.to_string(),
            members,
            default4: false,
        });
        cx.imported("gateway groups", 1);
    }
}

fn interfaces(cx: &mut Cx) {
    let Some(ifs) = cx.root.at("interfaces") else {
        return;
    };
    let list: Vec<&Node> = ifs.kids.iter().collect();
    cx.found("interfaces", list.len());
    let mut plans = Vec::new();
    for n in list {
        let logical = n.name.clone();
        let Some(phys) = n.t("if") else {
            cx.skip("interfaces", &logical, "no `if` (physical device)");
            continue;
        };
        const NOPE: &[&str] = &[
            "lo",
            "enc",
            "openvpn",
            "wireguard",
            "wg",
            "ovpn",
            "tun",
            "ipsec",
            "pflog",
            "pfsync",
        ];
        if n.on("internal_dynamic") || n.on("virtual") || NOPE.iter().any(|p| phys.starts_with(p)) {
            // loopback / VPN group placeholders: not an interface of the router
            cx.x.counts.get_mut("interfaces").unwrap().0 -= 1;
            continue;
        }
        const TYPES: &[(&str, &str)] = &[
            (
                "bridge",
                "bridge devices are not imported (create the bridge on the Interfaces page)",
            ),
            (
                "lagg",
                "LAGG devices are not imported (create the bond on the Interfaces page)",
            ),
            ("gif", "gif tunnels have no Patronus equivalent"),
            ("gre", "GRE tunnels are not imported"),
            ("ppp", "PPP/modem devices are not imported"),
            (
                "pppoe",
                "PPPoE uplinks are not imported (credentials are not copied; use the PPPoE page)",
            ),
            ("l2tp", "L2TP uplinks are not imported"),
            ("pptp", "PPTP uplinks are not imported"),
        ];
        if let Some((_, why)) = TYPES.iter().find(|(p, _)| phys.starts_with(p)) {
            cx.skip("interfaces", format!("{logical} ({phys})"), *why);
            continue;
        }
        let device = dev_of(cx, &logical, phys);
        let role = match logical.as_str() {
            "wan" | "lan" => Some(logical.clone()),
            l if l.starts_with("opt")
                && l[3..].chars().all(|c| c.is_ascii_digit())
                && l.len() > 3 =>
            {
                Some(logical.clone())
            }
            _ => None,
        };
        let enabled = n.on("enable");
        let mut ip = IfacePlan {
            uci: logical.clone(),
            device: device.clone(),
            role: role.clone(),
            enabled,
            v4: V4Mode::Unmanaged,
            addrs: Vec::new(),
            gateway4: None,
            v6: V6Mode::Unmanaged,
            mtu: n.t("mtu").and_then(|m| m.parse().ok()),
        };
        let mut info = If {
            device: device.clone(),
            spec: role
                .as_ref()
                .map(|r| format!("@{r}"))
                .unwrap_or_else(|| device.clone()),
            net: None,
            addr: None,
        };
        match n.t("ipaddr") {
            Some("dhcp") => ip.v4 = V4Mode::Dhcp,
            Some(a) => match a.parse::<Ipv4Addr>() {
                Ok(addr) => match n
                    .t("subnet")
                    .and_then(|s| s.parse::<u8>().ok())
                    .filter(|s| *s <= 32)
                {
                    Some(p) => {
                        ip.v4 = V4Mode::Static;
                        if let Ok(net) = IpNetwork::new(IpAddr::V4(addr), p) {
                            ip.addrs.push(net);
                        }
                        info.addr = Some(addr);
                        info.net = net_of(addr, p);
                        if let Some(g) = n
                            .t("gateway")
                            .and_then(|g| cx.gws.get(g))
                            .and_then(|g| g.addr)
                        {
                            ip.gateway4 = Some(g);
                        }
                    }
                    None => cx.skip(
                        "interfaces",
                        &logical,
                        format!("IPv4 address {a} without a valid subnet"),
                    ),
                },
                Err(_) => cx.skip(
                    "interfaces",
                    &logical,
                    format!("IPv4 mode {a:?} (PPPoE and tunnels are not imported)"),
                ),
            },
            None => {}
        }
        match n.t("ipaddrv6") {
            Some("dhcp6") => ip.v6 = V6Mode::Dhcp6,
            Some("slaac") => ip.v6 = V6Mode::Slaac,
            Some(t @ ("track6" | "idassoc6" | "6rd" | "6to4")) => cx.skip(
                "interfaces",
                format!("{logical}: IPv6 {t}"),
                "prefix tracking / delegation follows is configured on the WAN interface page, not imported",
            ),
            Some(a) => match (a.parse::<std::net::Ipv6Addr>(), n.t("subnetv6").and_then(|s| s.parse::<u8>().ok())) {
                (Ok(v6), Some(p)) => {
                    if let Ok(net) = IpNetwork::new(IpAddr::V6(v6), p) {
                        cx.x.base.ext.iface6.entry(device.clone()).or_default().addrs.push(net);
                        ip.v6 = V6Mode::Static;
                    }
                }
                _ => cx.skip("interfaces", format!("{logical}: IPv6 {a}"), "unsupported IPv6 mode"),
            },
            None => {}
        }
        cx.ifs.insert(logical.clone(), info);
        plans.push(ip);
        cx.imported("interfaces", 1);
    }
    // gateways: the interface column holds a logical name, make it a device
    let gws = std::mem::take(&mut cx.x.base.ext.gateways);
    cx.x.base.ext.gateways = gws
        .into_iter()
        .filter_map(|mut g| match cx.ifs.get(&g.interface) {
            Some(i) => {
                g.interface = i.device.clone();
                Some(g)
            }
            None => {
                let n = g.name.clone();
                let i = g.interface.clone();
                cx.skip("gateways", n, format!("interface {i} was not imported"));
                cx.x.counts.get_mut("gateways").unwrap().1 -= 1;
                None
            }
        })
        .collect();
    cx.x.base.ifaces = plans;
}

fn system(cx: &mut Cx) {
    let sys = match cx.root.at("system") {
        Some(s) => s,
        None => return,
    };
    cx.found("system (hostname, dns, ntp)", 1);
    let host = sys.t("hostname").map(str::to_string);
    let tz = sys.t("timezone").map(str::to_string);
    if host.is_some() || tz.is_some() {
        cx.x.base.ext.general = Some((host, tz));
    }
    if let Some(d) = sys.t("domain") {
        cx.x.base
            .ext
            .lan_settings
            .push(("dns.local_domain".into(), d.to_string(), false));
    }
    let dns: Vec<String> = sys
        .kids_named("dnsserver")
        .filter(|n| !n.text.is_empty())
        .map(|n| n.text.clone())
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .collect();
    if !dns.is_empty() {
        cx.x.base
            .ext
            .lan_settings
            .push(("dns.upstreams".into(), dns.join(","), false));
    }
    let servers: Vec<String> = sys
        .t("timeservers")
        .map(|t| t.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    if !servers.is_empty() {
        let serve = cx.root.at("ntpd").is_some_and(|n| !n.on("disable"));
        cx.x.base.ext.ntp = Some((serve, servers, Vec::new()));
    }
    cx.imported("system (hostname, dns, ntp)", 1);
    if sys.at("webgui").is_some() {
        cx.skip(
            "system (hostname, dns, ntp)",
            "webgui",
            "web UI listeners are Patronus' own ([web] in patronus.toml)",
        );
    }
}

fn aliases(cx: &mut Cx) {
    let list: Vec<&Node> = match cx.flavor {
        Flavor::Pfsense => cx
            .root
            .at("aliases")
            .map(|a| a.kids_named("alias").collect())
            .unwrap_or_default(),
        Flavor::Opnsense => cx
            .opn("Firewall/Alias/aliases")
            .map(|a| a.kids_named("alias").collect())
            .unwrap_or_default(),
    };
    cx.found("aliases", list.len());
    // pass 1: names and kinds (so entries can name other aliases)
    for a in &list {
        let (Some(name), Some(t)) = (a.t("name"), a.t("type")) else {
            continue;
        };
        match t {
            "host" | "network" => {
                cx.host_aliases.insert(name.to_string());
            }
            "port" => {
                cx.port_aliases.insert(name.to_string());
            }
            _ => {}
        }
    }
    for a in list {
        let Some(name) = a.t("name") else { continue };
        let t = a.t("type").unwrap_or("host");
        if cx.flavor == Flavor::Opnsense && !a.on("enabled") && a.kid("enabled").is_some() {
            cx.skip("aliases", name, "disabled in the source");
            continue;
        }
        if !patronus_firewall::nftables::is_valid_alias_name(name) {
            cx.skip(
                "aliases",
                name,
                "name is not valid for an nft set (a letter, then letters, digits, _; at most 31)",
            );
            continue;
        }
        let port = match t {
            "host" | "network" => false,
            "port" => true,
            other => {
                let why = match other {
                    "url" | "url_ports" | "urltable" | "urltable_ports" => {
                        "URL-table aliases are not imported (create a URL feed alias)"
                    }
                    "geoip" => "GeoIP aliases are not imported (create a GeoIP feed alias)",
                    "networkgroup" => "nested aliases are not imported (list the entries directly)",
                    "external" | "mac" | "dynipv6host" | "interface" | "authgroup" | "asn"
                    | "bgpasn" | "internal" => "alias type has no Patronus equivalent",
                    _ => "unknown alias type",
                };
                cx.skip("aliases", format!("{name} ({other})"), why);
                continue;
            }
        };
        let raw = a.t("address").or_else(|| a.t("content")).unwrap_or("");
        let mut entries = Vec::new();
        for e in raw.split_whitespace() {
            // an entry naming another alias of the same kind is flattened one level
            if let Some(inner) = cx.root_alias_entries(e, port) {
                entries.extend(inner);
                continue;
            }
            let ok = if port {
                parse_ports(e, &BTreeSet::new()).is_ok()
            } else {
                e.parse::<IpAddr>().is_ok()
                    || e.parse::<IpNetwork>().is_ok()
                    || is_ip_range(e)
                    // host names are resolved periodically into the set (FQDN aliases)
                    || (t == "host" && patronus_firewall::fqdn::check_hostname(e).is_ok())
            };
            if ok {
                // a host name is stored lower case without a trailing dot, as the alias validator would
                let norm = patronus_firewall::fqdn::check_hostname(e)
                    .ok()
                    .filter(|_| t == "host" && e.parse::<IpAddr>().is_err());
                entries.push(norm.unwrap_or_else(|| e.to_string()));
            } else {
                cx.skip(
                    "aliases",
                    format!("{name}: {e}"),
                    "entry is not an address, network, range, host name or port",
                );
            }
        }
        cx.x.aliases.push(AliasPlan {
            name: name.to_string(),
            port,
            entries,
            description: a
                .t("descr")
                .or_else(|| a.t("description"))
                .map(str::to_string),
        });
        cx.imported("aliases", 1);
    }
}

fn is_ip_range(e: &str) -> bool {
    e.split_once('-')
        .is_some_and(|(a, b)| a.parse::<IpAddr>().is_ok() && b.parse::<IpAddr>().is_ok())
}

impl Cx<'_> {
    /// Entries of the alias named `e` (flattened one level), if it is one and of the same kind.
    fn root_alias_entries(&self, e: &str, port: bool) -> Option<Vec<String>> {
        let same = if port {
            &self.port_aliases
        } else {
            &self.host_aliases
        };
        if !same.contains(e) {
            return None;
        }
        let nodes: Vec<&Node> = match self.flavor {
            Flavor::Pfsense => self.root.at("aliases")?.kids_named("alias").collect(),
            Flavor::Opnsense => self
                .opn("Firewall/Alias/aliases")?
                .kids_named("alias")
                .collect(),
        };
        let n = nodes.into_iter().find(|a| a.t("name") == Some(e))?;
        let raw = n.t("address").or_else(|| n.t("content")).unwrap_or("");
        Some(raw.split_whitespace().map(str::to_string).collect())
    }
}

fn dhcp(cx: &mut Cx) {
    // ISC-style `dhcpd` (pfSense, OPNsense legacy)
    let mut pools: Vec<PoolPlan> = Vec::new();
    let mut statics: Vec<StaticPlan> = Vec::new();
    let mut dns_by_dev: BTreeMap<String, String> = BTreeMap::new();
    if let Some(d) = cx.root.at("dhcpd") {
        for p in &d.kids {
            let logical = &p.name;
            if !p.on("enable") {
                continue;
            }
            cx.found("dhcp pools", 1);
            let Some(info) = cx.ifs.get(logical).cloned() else {
                cx.skip("dhcp pools", logical, "interface was not imported");
                continue;
            };
            let (Some(from), Some(to)) = (
                p.t("range/from").and_then(|a| a.parse::<Ipv4Addr>().ok()),
                p.t("range/to").and_then(|a| a.parse::<Ipv4Addr>().ok()),
            ) else {
                cx.skip("dhcp pools", logical, "no IPv4 range");
                continue;
            };
            let router = p
                .t("gateway")
                .and_then(|g| g.parse::<Ipv4Addr>().ok())
                .or(info.addr);
            let Some(router) = router else {
                cx.skip(
                    "dhcp pools",
                    logical,
                    "interface has no static IPv4 address",
                );
                continue;
            };
            if pools.iter().any(|q| q.device == info.device) {
                cx.skip("dhcp pools", logical, "a second pool on the same interface");
                continue;
            }
            pools.push(PoolPlan {
                uci: logical.clone(),
                device: info.device.clone(),
                start: from,
                end: to,
                lease_time: p.t("defaultleasetime").and_then(|v| v.parse().ok()),
                router,
                domain: p.t("domain").map(str::to_string),
            });
            let dns: Vec<String> = p
                .kids_named("dnsserver")
                .map(|n| n.text.clone())
                .filter(|s| s.parse::<Ipv4Addr>().is_ok())
                .collect();
            if !dns.is_empty() {
                dns_by_dev.insert(info.device.clone(), dns.join(","));
            }
            cx.imported("dhcp pools", 1);
            for s in p.kids_named("staticmap") {
                cx.found("dhcp static leases", 1);
                let (Some(mac), Some(ip)) = (
                    s.t("mac"),
                    s.t("ipaddr").and_then(|a| a.parse::<Ipv4Addr>().ok()),
                ) else {
                    cx.skip(
                        "dhcp static leases",
                        s.t("hostname").unwrap_or("?"),
                        "no MAC (client-id only) or no IPv4 address",
                    );
                    continue;
                };
                statics.push(StaticPlan {
                    device: info.device.clone(),
                    name: s.t("hostname").map(str::to_string),
                    mac: mac.to_ascii_lowercase(),
                    ip,
                });
                cx.imported("dhcp static leases", 1);
            }
        }
    }
    // OPNsense dnsmasq (the 26.x default DHCP service)
    if cx.flavor == Flavor::Opnsense {
        if let Some(dm) = cx.root.at("dnsmasq") {
            if dm.on("enable") {
                for r in dm.kids_named("dhcp_ranges") {
                    let (Some(from), Some(to)) = (
                        r.t("start_addr").and_then(|a| a.parse::<Ipv4Addr>().ok()),
                        r.t("end_addr").and_then(|a| a.parse::<Ipv4Addr>().ok()),
                    ) else {
                        continue; // an IPv6 range (RA / DHCPv6 are not imported)
                    };
                    cx.found("dhcp pools", 1);
                    let logical = r.t("interface").unwrap_or("lan").to_string();
                    let Some(info) = cx.ifs.get(&logical).cloned() else {
                        cx.skip("dhcp pools", logical, "interface was not imported");
                        continue;
                    };
                    let Some(router) = info.addr else {
                        cx.skip(
                            "dhcp pools",
                            logical,
                            "interface has no static IPv4 address",
                        );
                        continue;
                    };
                    if pools.iter().any(|p| p.device == info.device) {
                        cx.skip(
                            "dhcp pools",
                            logical,
                            "a second IPv4 range on the same interface (Patronus has one pool per interface)",
                        );
                        continue;
                    }
                    pools.push(PoolPlan {
                        uci: logical,
                        device: info.device.clone(),
                        start: from,
                        end: to,
                        lease_time: r.t("lease_time").and_then(|v| v.parse().ok()),
                        router,
                        domain: r.t("domain").map(str::to_string),
                    });
                    cx.imported("dhcp pools", 1);
                }
                for h in dm.kids_named("hosts") {
                    let Some(mac) = h.t("hwaddr") else { continue };
                    cx.found("dhcp static leases", 1);
                    let name = h.t("host").unwrap_or("?").to_string();
                    if h.on("ignore") {
                        cx.skip("dhcp static leases", name, "marked ignore in the source");
                        continue;
                    }
                    let Some(ip) = h.t("ip").and_then(|a| a.parse::<Ipv4Addr>().ok()) else {
                        cx.skip("dhcp static leases", name, "no IPv4 address");
                        continue;
                    };
                    let dev = cx
                        .ifs
                        .values()
                        .find(|i| i.net.is_some_and(|n| n.contains(IpAddr::V4(ip))))
                        .map(|i| i.device.clone());
                    let Some(device) = dev else {
                        cx.skip(
                            "dhcp static leases",
                            name,
                            format!("{ip} is in no imported interface subnet"),
                        );
                        continue;
                    };
                    statics.push(StaticPlan {
                        device,
                        name: Some(name),
                        mac: mac.to_ascii_lowercase(),
                        ip,
                    });
                    cx.imported("dhcp static leases", 1);
                }
            }
        }
        if cx.root.at("OPNsense/Kea").is_some_and(|k| k.count() > 3) {
            cx.skip(
                "dhcp pools",
                "OPNsense/Kea",
                "Kea DHCP is not imported (dnsmasq and ISC-style dhcpd are)",
            );
        }
    }
    if cx.root.at("dhcpdv6").is_some_and(|d| !d.kids.is_empty()) {
        cx.skip(
            "dhcp pools",
            "dhcpdv6",
            "DHCPv6 / router advertisement settings are not imported",
        );
    }
    cx.x.base.pools = pools;
    cx.x.base.statics = statics;
    cx.x.base.ext.pool_dns = dns_by_dev;
}

fn dns_hosts(cx: &mut Cx) {
    let mut out: Vec<(String, String, IpAddr)> = Vec::new();
    let mut nodes: Vec<(&Node, &str, &str, &str)> = Vec::new();
    for path in ["unbound", "dnsmasq"] {
        if let Some(u) = cx.root.at(path) {
            for h in u.kids_named("hosts") {
                if h.t("hwaddr").is_some() {
                    continue; // a DHCP static entry, imported as a lease
                }
                nodes.push((h, "host", "domain", "ip"));
            }
        }
    }
    if let Some(u) = cx.opn("unboundplus") {
        if let Some(hs) = u.kid("hosts") {
            for h in hs.kids_named("host") {
                if h.t("rr").is_some_and(|r| r != "A" && r != "AAAA") {
                    continue;
                }
                nodes.push((h, "hostname", "domain", "server"));
            }
        }
    }
    for (h, hn, dn, ipn) in nodes {
        cx.found("dns hosts", 1);
        let (Some(host), Some(domain), Some(ip)) = (
            h.t(hn),
            h.t(dn),
            h.t(ipn).and_then(|a| a.parse::<IpAddr>().ok()),
        ) else {
            cx.skip(
                "dns hosts",
                h.t(hn).unwrap_or("?"),
                "needs host name, domain and an address",
            );
            continue;
        };
        out.push((host.to_string(), domain.to_string(), ip));
        cx.imported("dns hosts", 1);
    }
    cx.x.base.ext.hosts = out;
}

// ----- firewall rules ------------------------------------------------------

enum Addr {
    Any,
    This,
    Spec(String),
}

impl Cx<'_> {
    fn addr(&self, s: &str) -> Result<Addr, String> {
        let s = s.trim();
        if s.is_empty() || s == "any" {
            return Ok(Addr::Any);
        }
        if s == "(self)" || s.ends_with("ip") && self.ifs.contains_key(&s[..s.len() - 2]) {
            return Ok(Addr::This);
        }
        if let Some(i) = self.ifs.get(s) {
            return i.net.map(|n| Addr::Spec(n.to_string())).ok_or_else(|| {
                format!("interface net {s:?} (the interface has no static IPv4 address)")
            });
        }
        if s.parse::<IpAddr>().is_ok() || s.parse::<IpNetwork>().is_ok() {
            return Ok(Addr::Spec(s.to_string()));
        }
        if self.host_aliases.contains(s) {
            return Ok(Addr::Spec(format!("${s}")));
        }
        Err(format!(
            "address {s:?} (not an address, network, interface or imported alias)"
        ))
    }
}

struct Raw {
    seq: i64,
    action: String,
    ifs: Vec<String>,
    ipproto: Option<IpVersion>,
    proto: Vec<Option<Protocol>>,
    src: String,
    sport: Option<String>,
    dst: String,
    dport: Option<String>,
    not: bool,
    disabled: bool,
    log: bool,
    descr: String,
    gateway: Option<String>,
    floating: bool,
    outbound: bool,
    /// `icmptype` of the rule (pfSense/OPNsense, comma list of their type names)
    icmp: Option<String>,
    /// protocol was icmpv6 / ipv6-icmp (implies IPv6)
    v6proto: bool,
}

fn is_v6_icmp(p: &str) -> bool {
    matches!(p.to_ascii_lowercase().as_str(), "icmpv6" | "ipv6-icmp")
}

/// One ICMP type of a pfSense/OPNsense rule as a Patronus plain name. Only ping is
/// expressible; everything else is refused by the caller (never widened to all ICMP).
fn icmp_name(list: &str) -> Result<Option<String>, String> {
    let toks: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty() && *t != "any")
        .collect();
    match toks.as_slice() {
        [] => Ok(None),
        ["echoreq"] => Ok(Some("ping".into())),
        ["echorep"] => Ok(Some("ping-reply".into())),
        other => Err(format!(
            "ICMP type {} is not imported (only ping and ping reply)",
            other.join(", ")
        )),
    }
}

fn proto_list(p: &str) -> Result<Vec<Option<Protocol>>, String> {
    Ok(match p.to_ascii_lowercase().as_str() {
        "" | "any" => vec![None],
        "tcp" => vec![Some(Protocol::Tcp)],
        "udp" => vec![Some(Protocol::Udp)],
        "tcp/udp" | "tcpudp" => vec![Some(Protocol::Tcp), Some(Protocol::Udp)],
        "icmp" | "icmpv6" | "ipv6-icmp" => vec![Some(Protocol::Icmp)],
        o => return Err(format!("protocol {o:?}")),
    })
}

fn raw_rules(cx: &Cx) -> Vec<Raw> {
    let mut v = Vec::new();
    match cx.flavor {
        Flavor::Pfsense => {
            for (n, r) in cx
                .root
                .at("filter")
                .map(|f| f.kids_named("rule").enumerate().collect::<Vec<_>>())
                .unwrap_or_default()
            {
                let side = |name: &str| -> (String, Option<String>, bool) {
                    match r.kid(name) {
                        Some(s) => {
                            let a = s
                                .t("network")
                                .or_else(|| s.t("address"))
                                .map(str::to_string)
                                .unwrap_or_else(|| "any".into());
                            (a, s.t("port").map(str::to_string), s.kid("not").is_some())
                        }
                        None => ("any".into(), None, false),
                    }
                };
                let (src, sport, snot) = side("source");
                let (dst, dport, dnot) = side("destination");
                v.push(Raw {
                    seq: n as i64,
                    action: r.t("type").unwrap_or("pass").to_string(),
                    ifs: r
                        .t("interface")
                        .map(|i| i.split(',').map(str::to_string).collect())
                        .unwrap_or_default(),
                    ipproto: match r.t("ipprotocol") {
                        Some("inet") => Some(IpVersion::V4),
                        Some("inet6") => Some(IpVersion::V6),
                        _ => None,
                    },
                    proto: proto_list(r.t("protocol").unwrap_or("any")).unwrap_or_else(|_| vec![]),
                    src,
                    sport,
                    dst,
                    dport,
                    not: snot || dnot,
                    disabled: r.kid("disabled").is_some(),
                    log: r.kid("log").is_some(),
                    descr: r.t("descr").unwrap_or("").to_string(),
                    gateway: r.t("gateway").map(str::to_string),
                    floating: r.t("floating") == Some("yes"),
                    outbound: r.t("direction") == Some("out"),
                    icmp: r.t("icmptype").or(r.t("icmp6-type")).map(str::to_string),
                    v6proto: is_v6_icmp(r.t("protocol").unwrap_or("")),
                });
            }
        }
        Flavor::Opnsense => {
            if let Some(rs) = cx.opn("Firewall/Filter/rules") {
                for (n, r) in rs.kids_named("rule").enumerate() {
                    let pr = r.t("protocol").unwrap_or("any");
                    v.push(Raw {
                        seq: r
                            .t("sequence")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(n as i64),
                        action: r.t("action").unwrap_or("pass").to_string(),
                        ifs: r
                            .t("interface")
                            .map(|i| i.split(',').map(str::to_string).collect())
                            .unwrap_or_default(),
                        ipproto: match r.t("ipprotocol") {
                            Some("inet") => Some(IpVersion::V4),
                            Some("inet6") => Some(IpVersion::V6),
                            _ => None,
                        },
                        proto: proto_list(pr).unwrap_or_else(|_| vec![]),
                        src: r.t("source_net").unwrap_or("any").to_string(),
                        sport: r.t("source_port").map(str::to_string),
                        dst: r.t("destination_net").unwrap_or("any").to_string(),
                        dport: r.t("destination_port").map(str::to_string),
                        not: r.t("source_not").is_some_and(truthy)
                            || r.t("destination_not").is_some_and(truthy),
                        disabled: r.t("enabled").is_some_and(|e| !truthy(e)),
                        log: r.t("log").is_some_and(truthy),
                        descr: r.t("description").unwrap_or("").to_string(),
                        gateway: r.t("gateway").map(str::to_string),
                        floating: r.t("interface").is_none(),
                        outbound: r.t("direction") == Some("out"),
                        icmp: r.t("icmptype").or(r.t("icmp6-type")).map(str::to_string),
                        v6proto: is_v6_icmp(pr),
                    });
                }
            }
        }
    }
    v.sort_by_key(|r| r.seq);
    v
}

fn filter_rules(cx: &mut Cx) {
    let raws = raw_rules(cx);
    cx.found("firewall rules", raws.len());
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    for (n, r) in raws.into_iter().enumerate() {
        let base = if r.descr.is_empty() {
            format!("rule {}", n + 1)
        } else {
            r.descr.clone()
        };
        let item = base.clone();
        let skip = |cx: &mut Cx, why: String| cx.skip("firewall rules", item.clone(), why);
        if r.floating {
            skip(
                cx,
                "floating rule (re-create it on the Floating rules page)".into(),
            );
            continue;
        }
        if r.outbound {
            skip(
                cx,
                "direction out (Patronus rules match the inbound interface)".into(),
            );
            continue;
        }
        if r.not {
            skip(cx, "inverted (not) address match".into());
            continue;
        }
        let action = match r.action.as_str() {
            "pass" => FirewallAction::Accept,
            "block" => FirewallAction::Drop,
            "reject" => FirewallAction::Reject,
            o => {
                skip(cx, format!("action {o:?}"));
                continue;
            }
        };
        if r.proto.is_empty() {
            skip(cx, "protocol is not tcp, udp, icmp or any".into());
            continue;
        }
        if r.ifs.is_empty() {
            skip(cx, "no interface".into());
            continue;
        }
        // ICMP is two protocols: icmpv6 is IPv6 by itself; the type names are Patronus' plain ones
        let ipproto = match (r.v6proto, r.ipproto) {
            (true, Some(IpVersion::V4)) => {
                skip(cx, "protocol icmpv6 with address family IPv4".into());
                continue;
            }
            (true, _) => Some(IpVersion::V6),
            (false, fam) => fam,
        };
        let icmp_type = match icmp_name(r.icmp.as_deref().unwrap_or("")) {
            Ok(t) => t,
            Err(why) => {
                skip(cx, why);
                continue;
            }
        };
        let src = match cx.addr(&r.src) {
            Ok(Addr::This) => {
                skip(cx, "source is the firewall itself".into());
                continue;
            }
            Ok(Addr::Any) => None,
            Ok(Addr::Spec(s)) => Some(s),
            Err(e) => {
                skip(cx, e);
                continue;
            }
        };
        let (dst, input) = match cx.addr(&r.dst) {
            Ok(Addr::This) => (None, true),
            Ok(Addr::Any) => (None, false),
            Ok(Addr::Spec(s)) => (Some(s), false),
            Err(e) => {
                skip(cx, e);
                continue;
            }
        };
        let ports = |cx: &Cx, p: &Option<String>| -> Result<Option<PortSpec>, String> {
            match p {
                None => Ok(None),
                Some(p) => parse_ports(p, &cx.port_aliases).map(Some),
            }
        };
        let (sport, dport) = match (ports(cx, &r.sport), ports(cx, &r.dport)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                skip(cx, e);
                continue;
            }
        };
        if (sport.is_some() || dport.is_some())
            && !r
                .proto
                .iter()
                .all(|p| matches!(p, Some(Protocol::Tcp | Protocol::Udp)))
        {
            skip(cx, "a port needs protocol tcp or udp".into());
            continue;
        }
        let gateway = match &r.gateway {
            Some(g)
                if cx.x.base.ext.gateways.iter().any(|x| &x.name == g)
                    || cx.x.base.ext.groups.iter().any(|x| &x.name == g) =>
            {
                Some(g.clone())
            }
            Some(g) => {
                cx.x.base.notes.push(format!("firewall: rule '{item}' policy-routes via gateway '{g}', which was not imported: imported without it"));
                None
            }
            None => None,
        };
        let mut specs = Vec::new();
        let mut bad = None;
        for i in &r.ifs {
            match cx.ifs.get(i) {
                Some(f) => specs.push(f.spec.clone()),
                None => bad = Some(format!("interface {i:?} is not an imported interface (VPN groups and tunnels are not imported)")),
            }
        }
        if let Some(b) = bad {
            skip(cx, b);
            continue;
        }
        let many = specs.len() * r.proto.len() > 1;
        let mut made = 0;
        for spec in &specs {
            for p in &r.proto {
                let mut name = base.clone();
                let cnt = names.entry(name.clone()).or_insert(0);
                *cnt += 1;
                if *cnt > 1 || many {
                    name = format!("{base} #{}", *cnt);
                }
                let mut f = FirewallRule::new(
                    name,
                    if input {
                        ChainType::Input
                    } else {
                        ChainType::Forward
                    },
                    action.clone(),
                );
                f.enabled = !r.disabled;
                f.protocol = p.clone();
                f.source = src.clone();
                f.destination = dst.clone();
                f.sport = sport.clone();
                f.dport = dport.clone();
                f.interface_in = Some(spec.clone());
                f.ip_version = ipproto;
                if p == &Some(Protocol::Icmp) {
                    f.icmp_type = icmp_type.clone();
                }
                f.log = r.log;
                f.gateway = gateway.clone();
                f.comment = Some(format!("imported from {} config.xml", cx.flavor.name()));
                cx.x.base.fw_rules.push(f);
                made += 1;
            }
        }
        if made > 0 {
            cx.imported("firewall rules", 1);
        }
    }
}

fn nat(cx: &mut Cx) {
    let Some(nat) = cx.root.at("nat") else { return };
    let mode = nat.t("outbound/mode").unwrap_or("automatic").to_string();
    // port forwards: <nat><rule> with a `target`; outbound rules live in <nat><outbound><rule>
    let forwards: Vec<&Node> = nat.kids_named("rule").collect();
    cx.found("port forwards", forwards.len());
    for r in forwards {
        let name = r.t("descr").unwrap_or("port forward").to_string();
        let skip = |cx: &mut Cx, why: String| cx.skip("port forwards", name.clone(), why);
        if r.on("nordr") {
            skip(cx, "no-redirect exception rule".into());
            continue;
        }
        let Some(ifn) = r.t("interface").and_then(|i| cx.ifs.get(i).cloned()) else {
            skip(cx, "interface was not imported".into());
            continue;
        };
        let Some(target) = r.t("target").and_then(|t| t.parse::<IpAddr>().ok()) else {
            skip(
                cx,
                "target is not an IP address (alias targets are not imported)".into(),
            );
            continue;
        };
        let dst = match r.at("destination") {
            Some(d) => d
                .t("address")
                .or_else(|| d.t("network"))
                .map(str::to_string),
            None => None,
        };
        let dport_s = r.t("destination/port").map(str::to_string);
        let dport = match &dport_s {
            None => None,
            Some(p) => match parse_ports(p, &BTreeSet::new()) {
                Ok(p) => Some(p),
                Err(e) => {
                    skip(cx, e);
                    continue;
                }
            },
        };
        let to_port = match r.t("local-port") {
            None => None,
            Some(p) => match p
                .split(['-', ':'])
                .next()
                .and_then(|a| a.parse::<u16>().ok())
            {
                Some(p) => Some(p),
                None => {
                    skip(cx, format!("local port {p:?}"));
                    continue;
                }
            },
        };
        let destination = match dst.as_deref() {
            None | Some("any") | Some("(self)") => None,
            Some(d) if d.ends_with("ip") && cx.ifs.contains_key(&d[..d.len() - 2]) => None,
            Some(d) if d.parse::<IpAddr>().is_ok() || d.parse::<IpNetwork>().is_ok() => {
                Some(d.to_string())
            }
            Some(d) => {
                skip(cx, format!("destination {d:?}"));
                continue;
            }
        };
        let source = match r
            .at("source")
            .and_then(|s| s.t("address").or_else(|| s.t("network")))
        {
            None | Some("any") => None,
            Some(s) if s.parse::<IpAddr>().is_ok() || s.parse::<IpNetwork>().is_ok() => {
                Some(s.to_string())
            }
            Some(s) => {
                skip(cx, format!("source {s:?}"));
                continue;
            }
        };
        let protos = match proto_list(r.t("protocol").unwrap_or("tcp")) {
            Ok(p) => p,
            Err(e) => {
                skip(cx, e);
                continue;
            }
        };
        if dport.is_some()
            && !protos
                .iter()
                .all(|p| matches!(p, Some(Protocol::Tcp | Protocol::Udp)))
        {
            skip(cx, "a port needs protocol tcp or udp".into());
            continue;
        }
        let refl = matches!(r.t("natreflection"), Some("enable") | Some("purenat"));
        // A forward with NO external port ("any port" -> local port N, what OPNsense exports for a
        // web forward) means every tcp/udp port goes to N: the same as the explicit range 1-65535.
        // Without tcp/udp (protocol any, icmp) a port cannot be rendered at all: the rule is kept
        // switched off, with the reason, instead of being dropped or widened.
        let any_port = dport.is_none() && to_port.is_some();
        let l4_only = protos
            .iter()
            .all(|p| matches!(p, Some(Protocol::Tcp | Protocol::Udp)));
        let dport = if any_port && l4_only {
            Some(PortSpec::Range(1, 65535))
        } else {
            dport
        };
        let park = any_port && !l4_only;
        if park {
            cx.x.base.notes.push(format!(
                "port forward '{name}': it has no external port and its protocol is not tcp or udp, so a local port cannot be applied to it; imported SWITCHED OFF, set the protocol and the external port, then enable it"
            ));
        }
        for p in &protos {
            let label = p.as_ref().map(|p| format!(" ({p})")).unwrap_or_default();
            let mut n = NatRule::new(
                if protos.len() > 1 {
                    format!("{name}{label}")
                } else {
                    name.clone()
                },
                NatType::Dnat {
                    to_address: target,
                    to_port,
                },
            );
            n.enabled = !r.on("disabled") && !park;
            n.protocol = p.clone();
            n.dport = dport.clone();
            n.interface_in = Some(ifn.spec.clone());
            n.source = source.clone();
            n.destination = destination.clone();
            n.reflection = refl;
            n.comment = Some(if park {
                format!(
                    "imported from {} config.xml, switched off: no external port and not tcp/udp",
                    cx.flavor.name()
                )
            } else if any_port {
                format!(
                    "imported from {} config.xml (any external port -> local port)",
                    cx.flavor.name()
                )
            } else {
                format!("imported from {} config.xml", cx.flavor.name())
            });
            cx.x.base.nat_rules.push(n);
        }
        cx.imported("port forwards", 1);
    }
    // outbound
    match mode.as_str() {
        "automatic" => cx
            .x
            .base
            .covered
            .push("nat: outbound mode automatic (masquerade on the WAN is a Patronus default)".into()),
        "disabled" => cx.x.base.notes.push(
            "nat: outbound NAT is disabled in the source; Patronus keeps masquerade on the WAN, turn it off on the NAT page".into(),
        ),
        _ => {}
    }
    if matches!(mode.as_str(), "hybrid" | "advanced") {
        let rules: Vec<&Node> = nat
            .at("outbound")
            .map(|o| o.kids_named("rule").collect())
            .unwrap_or_default();
        cx.found("outbound nat", rules.len());
        for r in rules {
            let name = r.t("descr").unwrap_or("outbound nat").to_string();
            let skip = |cx: &mut Cx, why: String| cx.skip("outbound nat", name.clone(), why);
            if r.on("disabled") {
                skip(cx, "disabled in the source".into());
                continue;
            }
            if r.kid("nonat").is_some() {
                skip(cx, "no-NAT exception".into());
                continue;
            }
            let Some(ifn) = r.t("interface").and_then(|i| cx.ifs.get(i).cloned()) else {
                skip(cx, "interface was not imported".into());
                continue;
            };
            let source = match r
                .at("source")
                .and_then(|s| s.t("network").or_else(|| s.t("address")))
            {
                None | Some("any") => None,
                Some(s) => match cx.addr(s) {
                    Ok(Addr::Spec(s)) => Some(s),
                    _ => {
                        skip(cx, format!("source {s:?}"));
                        continue;
                    }
                },
            };
            let nt = match r
                .t("target")
                .or_else(|| r.t("targetip"))
                .and_then(|t| t.parse::<IpAddr>().ok())
            {
                Some(a) => NatType::Snat { to_address: a },
                None => NatType::Masquerade,
            };
            let mut n = NatRule::new(name, nt);
            n.source = source;
            n.interface_out = Some(ifn.spec.clone());
            n.comment = Some(format!("imported from {} config.xml", cx.flavor.name()));
            cx.x.base.nat_rules.push(n);
            cx.imported("outbound nat", 1);
        }
    }
}

fn routes(cx: &mut Cx) {
    let list: Vec<&Node> = cx
        .root
        .at("staticroutes")
        .map(|r| r.kids_named("route").collect())
        .unwrap_or_default();
    cx.found("static routes", list.len());
    let mut out = Vec::new();
    for r in list {
        let net = r.t("network").unwrap_or("?").to_string();
        if r.on("disabled") || r.t("enabled").is_some_and(|e| !truthy(e)) {
            cx.skip("static routes", net, "disabled in the source");
            continue;
        }
        if net.parse::<IpNetwork>().is_err() {
            cx.skip(
                "static routes",
                net,
                "destination is not a network (alias destinations are not imported)",
            );
            continue;
        }
        let Some(gw) = r
            .t("gateway")
            .and_then(|g| cx.gws.get(g))
            .and_then(|g| g.addr)
        else {
            cx.skip(
                "static routes",
                net,
                format!(
                    "gateway {:?} is unknown, disabled or dynamic",
                    r.t("gateway").unwrap_or("")
                ),
            );
            continue;
        };
        out.push(RoutePlan {
            destination: net,
            gateway: Some(gw.to_string()),
            interface: None,
            metric: None,
        });
        cx.imported("static routes", 1);
    }
    cx.x.base.ext.routes = out;
}

fn users(cx: &mut Cx) {
    let Some(sys) = cx.root.at("system") else {
        return;
    };
    let users: Vec<&Node> = sys.kids_named("user").collect();
    let groups = sys.kids_named("group").count();
    cx.found("users and groups", users.len() + groups);
    let names: Vec<&str> = users.iter().filter_map(|u| u.t("name")).collect();
    for n in names {
        cx.skip(
            "users and groups",
            format!("user {n}"),
            "not imported: the source holds only a password hash (bcrypt) and Patronus accounts are created with their own password or key; add the account on the Users page",
        );
    }
    if groups > 0 {
        cx.skip(
            "users and groups",
            format!("{groups} group(s)"),
            "group privileges (page-all, ...) have no Patronus equivalent",
        );
    }
}

fn sections(cx: &mut Cx) {
    const HANDLED: &[&str] = &[
        "system",
        "interfaces",
        "vlans",
        "staticroutes",
        "gateways",
        "dhcpd",
        "aliases",
        "filter",
        "nat",
        "dnsmasq",
        "unbound",
    ];
    const META: &[&str] = &[
        "version",
        "revision",
        "lastchange",
        "theme",
        "trigger_initial_wizard",
        "widgets",
        "ntpd",
        "dhcpdv6",
        "diag",
        "syslog",
        "rrd",
        "notifications",
    ];
    let why = |n: &str| -> &'static str {
        match n {
            "ipsec" => "IPsec tunnels (keys and pre-shared keys are never copied): re-create under VPN > IPsec",
            "openvpn" => "OpenVPN servers/clients, certificates and keys are not converted: re-create under VPN > OpenVPN",
            "cert" | "ca" | "crl" => "certificates and private keys are not imported (import them on the Certificates page)",
            "cron" => "cron jobs are not imported (the Cron page owns them)",
            "snmpd" => "SNMP settings (community strings) are not imported",
            "shaper" | "dnshaper" | "queues" | "trafficshaper" => "traffic shaper / limiters are not converted",
            "captiveportal" | "voucher" => "captive portal is not converted (Patronus has its own guest portal)",
            "virtualip" => "virtual IPs / CARP are not imported (use the HA pages)",
            "bridges" | "laggs" | "gifs" | "gres" | "ppps" | "wireless" => "device type not imported (see interfaces)",
            "sysctl" => "system tunables are not copied (FreeBSD sysctls do not apply to Linux)",
            "hasync" | "load_balancer" => "HA sync / load balancer is not converted",
            "installedpackages" | "ifgroups" => "package data / interface groups are not converted",
            "proxyarp" | "dyndnses" | "dhcrelay" => "no equivalent imported",
            _ => "no mapping",
        }
    };
    let mut seen = Vec::new();
    for k in &cx.root.kids {
        if HANDLED.contains(&k.name.as_str()) || META.contains(&k.name.as_str()) {
            continue;
        }
        if k.name == "OPNsense" {
            for m in &k.kids {
                let handled = matches!(m.name.as_str(), "Firewall" | "Gateways" | "unboundplus");
                if handled {
                    for f in &m.kids {
                        if m.name == "Firewall" && matches!(f.name.as_str(), "Filter" | "Alias") {
                            continue;
                        }
                        if m.name == "Firewall" {
                            seen.push((
                                format!("OPNsense/Firewall/{}", f.name),
                                "no mapping".to_string(),
                            ));
                        }
                    }
                    continue;
                }
                let r = match m.name.to_ascii_lowercase().as_str() {
                    "wireguard" => "WireGuard instances and peers (private keys are never copied): re-create under VPN > WireGuard",
                    "ipsec" | "swanctl" => "IPsec (keys are never copied): re-create under VPN > IPsec",
                    "openvpnexport" | "openvpn" => "OpenVPN is not converted",
                    "kea" => "Kea DHCP is not converted",
                    "trafficshaper" => "traffic shaper is not converted",
                    "syslog" | "cron" | "monit" | "ids" | "netflow" => "service settings are not converted",
                    _ => "no mapping",
                };
                seen.push((format!("OPNsense/{}", m.name), r.to_string()));
            }
            continue;
        }
        seen.push((k.name.clone(), why(&k.name).to_string()));
    }
    cx.x.sections = seen;
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------

pub fn render(x: &XPlan, dry_run: bool) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "patronus import-xml ({}){}",
        x.flavor.unwrap_or("?"),
        if dry_run {
            " (dry run, nothing is written)"
        } else {
            ""
        }
    );
    let _ = writeln!(o, "\ncoverage:");
    let _ = writeln!(
        o,
        "  {:<30} {:>6} {:>9} {:>8}",
        "area", "found", "imported", "skipped"
    );
    for a in AREAS {
        let (f, i) = x.counts.get(a).copied().unwrap_or((0, 0));
        if f == 0 && i == 0 {
            continue;
        }
        let sk = x.skipped.iter().filter(|(ar, _, _)| ar == a).count();
        let _ = writeln!(o, "  {a:<30} {f:>6} {i:>9} {sk:>8}");
    }
    let body = import_uci::render(&x.base, dry_run);
    // reuse the shared body without its title line
    for l in body.lines().skip(1) {
        let _ = writeln!(o, "{l}");
    }
    let _ = writeln!(o, "\nvlans (would write):");
    for v in &x.vlans {
        let _ = writeln!(
            o,
            "  {} on {} id {} {}",
            v.name, v.parent, v.vlan_id, v.protocol
        );
    }
    let _ = writeln!(o, "\naliases ({} would write):", x.aliases.len());
    for a in &x.aliases {
        let _ = writeln!(
            o,
            "  {} {} [{}]",
            if a.port { "port" } else { "host" },
            a.name,
            a.entries.join(" ")
        );
    }
    let _ = writeln!(o, "\nskipped ({}):", x.skipped.len());
    for (a, i, w) in &x.skipped {
        let _ = writeln!(o, "  {a}: {i}: {w}");
    }
    let _ = writeln!(o, "\nsections without a mapping ({}):", x.sections.len());
    for (n, w) in &x.sections {
        let _ = writeln!(o, "  {n}: {w}");
    }
    let _ = writeln!(
        o,
        "\nnever imported: password hashes, private keys, certificates, pre-shared keys"
    );
    o
}

// ---------------------------------------------------------------------------
// store writes
// ---------------------------------------------------------------------------

pub async fn apply(store: &patronus_config::store::ConfigStore, x: &XPlan) -> Result<Vec<String>> {
    let e = |x: patronus_core::Error| anyhow::anyhow!("{x}");
    let mut out = Vec::new();
    if !x.vlans.is_empty() {
        let mut cfg = NetConfig::load(store).await.map_err(e)?;
        for v in &x.vlans {
            // the VLAN's parent and its own row must exist as interfaces
            cfg.iface_mut(&v.parent);
            match cfg.vlans.iter_mut().find(|c| c.name == v.name) {
                Some(c) => *c = v.clone(),
                None => cfg.vlans.push(v.clone()),
            }
        }
        cfg.save(store).await.map_err(e)?;
        out.push(format!("vlans: {} written", x.vlans.len()));
    }
    out.extend(import_uci::apply(store, &x.base).await?);
    use patronus_firewall::aliases as al;
    let have: BTreeSet<String> = al::load_aliases(store)
        .await
        .map_err(e)?
        .into_iter()
        .map(|a| a.name)
        .collect();
    for a in &x.aliases {
        if have.contains(&a.name) {
            out.push(format!("alias {}: already present", a.name));
            continue;
        }
        let v = al::Alias {
            name: a.name.clone(),
            kind: al::parse_kind(if a.port { "port" } else { "host" }).map_err(e)?,
            entries: a.entries.clone(),
            description: a.description.clone(),
            source: None,
            resolved: Vec::new(),
        }
        .validated();
        match v {
            Ok(v) => {
                al::save_alias(store, &v).await.map_err(e)?;
                out.push(format!(
                    "alias {}: created ({} entries)",
                    a.name,
                    a.entries.len()
                ));
            }
            Err(err) => out.push(format!("alias {}: skipped ({err})", a.name)),
        }
    }
    Ok(out)
}

/// The row diff of the store before and after, computed on a scratch copy (nothing is written).
pub async fn preview_diff(live: &patronus_config::store::ConfigStore, x: &XPlan) -> Result<String> {
    use patronus_config::{gendiff, genfile};
    let e = |x: patronus_core::Error| anyhow::anyhow!("{x}");
    let before = live.export_json().await.map_err(e)?;
    let keys = live.table_keys().await.map_err(e)?;
    let scratch = patronus_config::store::ConfigStore::open_in_memory()
        .await
        .map_err(e)?;
    scratch.import_json(&before).await.map_err(e)?;
    let lines = apply(&scratch, x).await?;
    let after = scratch.export_json().await.map_err(e)?;
    let d = gendiff::unified_diff(
        &genfile::to_yaml(&before, &keys, false).map_err(e)?,
        &genfile::to_yaml(&after, &keys, false).map_err(e)?,
        "live",
        "after import",
    );
    let mut o = String::new();
    let _ = writeln!(o, "\nstore changes (diff, secrets redacted):");
    if d.trim().is_empty() {
        let _ = writeln!(o, "  (none: everything is already present)");
    } else {
        for l in d.lines() {
            let _ = writeln!(o, "  {l}");
        }
    }
    let _ = writeln!(o, "\napply results on the scratch copy:");
    for l in lines {
        let _ = writeln!(o, "  {l}");
    }
    Ok(o)
}

// ---------------------------------------------------------------------------
// entry point
// ---------------------------------------------------------------------------

pub struct Options {
    pub db: Option<PathBuf>,
    pub input: PathBuf,
    pub flavor: Option<Flavor>,
    pub maps: Vec<String>,
    pub apply: bool,
    pub stage: bool,
    pub confirm_in: Option<i64>,
}

pub fn read_xml(path: &Path) -> Result<Node> {
    let meta = std::fs::metadata(path).with_context(|| format!("{}", path.display()))?;
    if meta.len() > MAX_BYTES {
        bail!(
            "{} is {} bytes, the limit is {MAX_BYTES}",
            path.display(),
            meta.len()
        );
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    parse_xml(&text).with_context(|| format!("{}", path.display()))
}

pub async fn run(o: Options) -> Result<()> {
    let root = read_xml(&o.input)?;
    let detected = detect(&root);
    let flavor = match (o.flavor, detected) {
        (Some(f), Some(d)) if f != d => bail!(
            "{} is a {} config.xml but --flavor {} was given",
            o.input.display(),
            d.name(),
            f.name()
        ),
        (Some(f), _) => f,
        (None, Some(d)) => d,
        (None, None) => bail!(
            "{}: root element <{}> is neither <pfsense> nor <opnsense>",
            o.input.display(),
            root.name
        ),
    };
    let maps = import_uci::parse_maps(&o.maps)?;
    let plan = build_plan(&root, flavor, &maps)?;
    let write = o.apply || o.stage;
    print!("{}", render(&plan, !write));
    let store = super::apply::open_store(o.db.as_deref()).await;
    if !write {
        match &store {
            Ok(s) => match preview_diff(s, &plan).await {
                Ok(d) => print!("{d}"),
                Err(e) => println!("\n(no store diff: {e})"),
            },
            Err(e) => println!("\n(no store diff: could not open the store: {e})"),
        }
        println!("\ndry run: nothing was written. Add --apply to write the store and apply it (as a configuration generation), or --stage to only write the store.");
        return Ok(());
    }
    let store = store?;
    if o.confirm_in.is_some() {
        super::generations::require_watchdog().await?;
    }
    let before = store
        .export_json()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let prev = store
        .snapshot_kind(
            "cli",
            &format!("import of {} config.xml", flavor.name()),
            "import",
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("\nstore:");
    match apply(&store, &plan).await {
        Ok(lines) => {
            for l in lines {
                println!("  {l}");
            }
        }
        Err(e) => {
            store.import_json(&before).await.map_err(|e2| {
                anyhow::anyhow!("{e}; restoring the previous configuration failed too: {e2}")
            })?;
            bail!("{e} (nothing was imported, the previous configuration is back)");
        }
    }
    if !o.apply {
        store.close().await;
        println!(
            "\nstaged in the store; review with `patronus apply --dry-run`, then `patronus apply`"
        );
        return Ok(());
    }
    store.close().await;
    let opts = super::apply::ApplyOptions {
        db: o.db.clone(),
        bootstrap: None,
        phases: None,
        dry_run: false,
    };
    super::apply::apply_or_revert(opts, before).await?;
    let store = super::apply::open_store(o.db.as_deref()).await?;
    super::generations::arm(&store, prev, o.confirm_in).await?;
    store.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_config::store::ConfigStore;

    const PF: &str = include_str!("../../../../ci/fixtures/config-xml/pfsense-ce-sanitized.xml");
    const OPN: &str =
        include_str!("../../../../ci/fixtures/config-xml/opnsense-26.7-sanitized.xml");

    #[test]
    fn icmp_in_a_config_xml_rule_keeps_its_family_and_only_ping_types_are_taken() {
        assert!(is_v6_icmp("icmpv6") && is_v6_icmp("ipv6-icmp") && !is_v6_icmp("icmp"));
        assert_eq!(icmp_name("").unwrap(), None);
        assert_eq!(icmp_name("echoreq").unwrap().as_deref(), Some("ping"));
        assert_eq!(icmp_name("echorep").unwrap().as_deref(), Some("ping-reply"));
        // nothing else is widened to "all ICMP": the rule is reported as not imported
        assert!(icmp_name("unreach").is_err());
        assert!(icmp_name("echoreq,echorep").is_err());
    }

    fn maps(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    fn pf_plan() -> XPlan {
        let root = parse_xml(PF).unwrap();
        assert_eq!(detect(&root), Some(Flavor::Pfsense));
        build_plan(
            &root,
            Flavor::Pfsense,
            &maps(&[("wan", "eth0"), ("lan", "eth1")]),
        )
        .unwrap()
    }

    fn opn_plan() -> XPlan {
        let root = parse_xml(OPN).unwrap();
        assert_eq!(detect(&root), Some(Flavor::Opnsense));
        build_plan(
            &root,
            Flavor::Opnsense,
            &maps(&[("wan", "eth0"), ("lan", "eth1")]),
        )
        .unwrap()
    }

    fn check_common(p: &XPlan) {
        // interfaces: wan dhcp, lan static, opt1 = the VLAN with a static address
        let wan = p.base.ifaces.iter().find(|i| i.uci == "wan").unwrap();
        assert_eq!(
            (wan.device.as_str(), wan.v4, wan.role.as_deref()),
            ("eth0", V4Mode::Dhcp, Some("wan"))
        );
        let lan = p.base.ifaces.iter().find(|i| i.uci == "lan").unwrap();
        assert_eq!(lan.v4, V4Mode::Static);
        assert_eq!(
            lan.addrs,
            vec!["192.168.1.1/24".parse::<IpNetwork>().unwrap()]
        );
        let opt = p.base.ifaces.iter().find(|i| i.uci == "opt1").unwrap();
        assert_eq!(opt.device, "eth1.20");
        assert_eq!(
            opt.addrs,
            vec!["10.20.0.1/24".parse::<IpNetwork>().unwrap()]
        );
        assert_eq!(p.vlans.len(), 1);
        assert_eq!(
            (
                p.vlans[0].name.as_str(),
                p.vlans[0].parent.as_str(),
                p.vlans[0].vlan_id
            ),
            ("eth1.20", "eth1", 20)
        );
        // dhcp
        assert_eq!(p.base.pools.len(), 1);
        assert_eq!(
            (
                p.base.pools[0].start.to_string(),
                p.base.pools[0].end.to_string()
            ),
            ("192.168.1.100".into(), "192.168.1.199".into())
        );
        assert_eq!(p.base.pools[0].router.to_string(), "192.168.1.1");
        assert_eq!(p.base.statics.len(), 2);
        assert!(p
            .base
            .statics
            .iter()
            .any(|s| s.mac == "aa:bb:cc:00:00:01" && s.ip.to_string() == "192.168.1.50"));
        // aliases
        let names: BTreeSet<&str> = p.aliases.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names.len(), 6, "{names:?}");
        let ports = p
            .aliases
            .iter()
            .find(|a| a.name == "pfg_web_ports")
            .unwrap();
        assert!(ports.port && ports.entries == ["80", "443", "8443"]);
        // rules use aliases as $name, port aliases as PortSpec::Alias
        let r = p
            .base
            .fw_rules
            .iter()
            .find(|r| r.name.contains("web ports"))
            .unwrap();
        assert_eq!(r.dport, Some(PortSpec::Alias("pfg_web_ports".into())));
        assert_eq!(r.interface_in.as_deref(), Some("@lan"));
        let b = p
            .base
            .fw_rules
            .iter()
            .find(|r| {
                r.action == FirewallAction::Drop && r.source.as_deref() == Some("$pfg_blocklist")
            })
            .unwrap();
        assert_eq!(b.interface_in.as_deref(), Some("@wan"));
        let g = p
            .base
            .fw_rules
            .iter()
            .find(|r| r.name.contains("GUESTS no mgmt"))
            .unwrap();
        assert_eq!(g.destination.as_deref(), Some("$pfg_mgmt_nets"));
        assert_eq!(g.source.as_deref(), Some("10.20.0.0/24"));
        // a rule to the firewall itself is an input rule
        let ssh = p
            .base
            .fw_rules
            .iter()
            .find(|r| r.dport == Some(PortSpec::Single(22)))
            .unwrap();
        assert_eq!(ssh.chain, ChainType::Input);
        // port forward
        let fwd: Vec<&NatRule> = p
            .base
            .nat_rules
            .iter()
            .filter(|n| matches!(n.nat_type, NatType::Dnat { .. }))
            .collect();
        assert_eq!(fwd.len(), 1);
        match &fwd[0].nat_type {
            NatType::Dnat {
                to_address,
                to_port,
            } => {
                assert_eq!(to_address.to_string(), "10.20.0.10");
                assert_eq!(*to_port, Some(80));
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(fwd[0].interface_in.as_deref(), Some("@wan"));
        // static route via the named gateway, gateways and the group
        assert_eq!(p.base.ext.routes.len(), 1);
        assert_eq!(p.base.ext.routes[0].destination, "172.16.50.0/24");
        assert_eq!(p.base.ext.routes[0].gateway.as_deref(), Some("10.0.2.2"));
        assert_eq!(p.base.ext.gateways.len(), 2);
        assert_eq!(p.base.ext.groups.len(), 1);
        assert_eq!(p.base.ext.groups[0].members.len(), 2);
        // dns host overrides
        assert!(p
            .base
            .ext
            .hosts
            .iter()
            .any(|(h, d, _)| h == "intranet" && d == "lan.example"));
        // users are reported as skipped, with no hash anywhere
        assert!(p
            .skipped
            .iter()
            .any(|(a, i, _)| a == "users and groups" && i.starts_with("user ")));
        let text = render(p, true);
        assert!(
            !text.contains("$2y$") && !text.contains("$2b$") && !text.contains("REDACTED"),
            "{text}"
        );
        assert!(
            text.contains("coverage:")
                && text.contains("skipped (")
                && text.contains("firewall rules")
        );
    }

    /// The OPNsense sample forward has no external port ("any" -> local port 80): imported with the same meaning.
    #[test]
    fn opnsense_forward_without_an_external_port_is_every_port_to_the_local_port() {
        let p = opn_plan();
        let f: Vec<&NatRule> = p
            .base
            .nat_rules
            .iter()
            .filter(|n| matches!(n.nat_type, NatType::Dnat { .. }))
            .collect();
        assert_eq!(f.len(), 1, "{:?}", p.skipped);
        assert!(f[0].enabled);
        assert_eq!(f[0].dport, Some(PortSpec::Range(1, 65535)));
        assert!(matches!(
            f[0].nat_type,
            NatType::Dnat {
                to_port: Some(80),
                ..
            }
        ));
        assert!(p.skipped.iter().all(|s| s.0 != "port forwards"));
    }

    /// Without tcp/udp the local port cannot be applied: kept, switched off, with a note.
    #[test]
    fn forward_without_port_and_without_tcp_udp_is_imported_switched_off_with_a_note() {
        let xml = OPN.replacen("<protocol>tcp</protocol>", "<protocol>any</protocol>", 1);
        assert_ne!(xml, OPN);
        let root = parse_xml(&xml).unwrap();
        let p = build_plan(
            &root,
            Flavor::Opnsense,
            &maps(&[("wan", "eth0"), ("lan", "eth1")]),
        )
        .unwrap();
        let f: Vec<&NatRule> = p
            .base
            .nat_rules
            .iter()
            .filter(|n| matches!(n.nat_type, NatType::Dnat { .. }))
            .collect();
        assert_eq!(f.len(), 1, "{:?}", p.skipped);
        assert!(!f[0].enabled);
        assert!(p.base.notes.iter().any(|n| n.contains("SWITCHED OFF")));
    }

    #[test]
    fn pfsense_sample_maps_every_area() {
        let p = pf_plan();
        check_common(&p);
        assert_eq!(
            p.base.ext.general.as_ref().unwrap().0.as_deref(),
            Some("pfSense")
        );
        assert!(p
            .sections
            .iter()
            .any(|(n, w)| n == "ipsec" && w.contains("never copied")));
    }

    #[test]
    fn opnsense_sample_maps_every_area() {
        let p = opn_plan();
        check_common(&p);
        assert_eq!(
            p.base.ext.general.as_ref().unwrap().0.as_deref(),
            Some("OPNsense")
        );
        assert!(p
            .sections
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("OPNsense/Wireguard")));
    }

    #[test]
    fn unknown_things_are_reported_not_dropped() {
        let xml = "<pfsense><interfaces><wan><enable/><if>em0</if><ipaddr>pppoe</ipaddr></wan>\
                   <bridge0><enable/><if>bridge0</if></bridge0></interfaces>\
                   <aliases><alias><name>u</name><type>urltable</type><address>https://x/y</address></alias>\
                   <alias><name>h</name><type>host</type><address>10.0.0.1 example.com bad!name</address></alias></aliases>\
                   <filter><rule><type>pass</type><interface>wan</interface><source><any/></source><destination><any/></destination><floating>yes</floating></rule>\
                   <rule><type>pass</type><interface>wan</interface><source><not/><any/></source><destination><any/></destination></rule>\
                   <rule><type>pass</type><interface>wan</interface><protocol>esp</protocol><source><any/></source><destination><any/></destination></rule></filter>\
                   <openvpn><x/></openvpn></pfsense>";
        let p = build_plan(&parse_xml(xml).unwrap(), Flavor::Pfsense, &BTreeMap::new()).unwrap();
        let sk = |a: &str| p.skipped.iter().filter(|s| s.0 == a).count();
        assert_eq!(sk("firewall rules"), 3);
        assert_eq!(sk("aliases"), 2, "{:?}", p.skipped); // the url alias and the entry that is no address and no host name
        assert!(sk("interfaces") >= 2);
        assert_eq!(p.aliases.len(), 1);
        assert_eq!(p.aliases[0].entries, ["10.0.0.1", "example.com"]); // a host name is kept (FQDN alias)
        assert!(p.sections.iter().any(|(n, _)| n == "openvpn"));
        // every skip carries a reason
        assert!(p.skipped.iter().all(|(_, _, w)| !w.is_empty()));
    }

    #[test]
    fn secrets_never_reach_the_report_or_the_store_text() {
        let xml = "<opnsense><system><hostname>x</hostname><user><name>root</name><password>$2y$10$SECRETHASHVALUE</password>\
                   <apikeys><item><key>APIKEYSECRET</key></item></apikeys></user></system>\
                   <ipsec><phase1><pre-shared-key>PSKSECRET</pre-shared-key></phase1></ipsec>\
                   <cert><prv>PRIVATEKEYSECRET</prv></cert></opnsense>";
        let p = build_plan(&parse_xml(xml).unwrap(), Flavor::Opnsense, &BTreeMap::new()).unwrap();
        let t = format!("{}{:?}", render(&p, true), p.skipped);
        for w in [
            "SECRETHASH",
            "APIKEYSECRET",
            "PSKSECRET",
            "PRIVATEKEYSECRET",
        ] {
            assert!(!t.contains(w), "{w} leaked");
        }
    }

    #[tokio::test]
    async fn store_round_trip_diff_and_rerun() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let p = pf_plan();
        // the dry-run diff is computed on a scratch copy: the store stays untouched
        let d = preview_diff(&store, &p).await.unwrap();
        assert!(d.contains("pfg_blocklist") && d.contains("eth1.20"), "{d}");
        assert!(patronus_firewall::aliases::load_aliases(&store)
            .await
            .unwrap()
            .is_empty());
        let out = apply(&store, &p).await.unwrap().join("\n");
        assert!(
            out.contains("vlans: 1 written") && out.contains("alias pfg_web_ports: created"),
            "{out}"
        );
        let cfg = NetConfig::load(&store).await.unwrap();
        assert_eq!(cfg.vlans.iter().filter(|v| v.name == "eth1.20").count(), 1);
        assert_eq!(cfg.iface("eth1.20").unwrap().ipv4_mode, V4Mode::Static);
        let al = patronus_firewall::aliases::load_aliases(&store)
            .await
            .unwrap();
        assert_eq!(al.len(), 6);
        let rules = store.load_firewall_rules().await.unwrap();
        assert!(rules
            .iter()
            .any(|r| r.source.as_deref() == Some("$pfg_blocklist")));
        assert_eq!(
            store.load_nat_rules().await.unwrap().len(),
            p.base.nat_rules.len()
        );
        let routes = patronus_network::routes::load(&store).await.unwrap();
        assert!(routes
            .routes
            .iter()
            .any(|r| r.destination.to_string() == "172.16.50.0/24"));
        #[cfg(feature = "dhcp-server")]
        {
            let pools = patronus_network::dhcp::list_pools(&store).await.unwrap();
            assert_eq!(pools.len(), 1);
            assert_eq!(pools[0].static_mappings.len(), 2);
        }
        // a second import adds nothing
        let again = apply(&store, &p).await.unwrap().join("\n");
        assert!(
            again.contains("alias pfg_web_ports: already present"),
            "{again}"
        );
        assert_eq!(
            store.load_firewall_rules().await.unwrap().len(),
            rules.len()
        );
        assert_eq!(
            store.load_nat_rules().await.unwrap().len(),
            p.base.nat_rules.len()
        );
        let d2 = preview_diff(&store, &p).await.unwrap();
        // a second import adds no alias, rule, NAT rule, route or gateway (ids and timestamps of
        // rewritten rows may move)
        assert!(
            !d2.lines()
                .any(|l| l.trim_start().starts_with("+ ") && l.contains("pfg_")),
            "{d2}"
        );
    }

    #[tokio::test]
    async fn opnsense_store_round_trip() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let out = apply(&store, &opn_plan()).await.unwrap().join("\n");
        assert!(out.contains("alias pfg_mgmt_nets: created"), "{out}");
        assert!(store.load_firewall_rules().await.unwrap().len() >= 10);
    }

    #[test]
    fn a_host_alias_with_host_names_is_imported_as_fqdn_entries() {
        let xml = PF.replace(
            "<address>10.20.0.10 10.20.0.11</address>",
            "<address>10.20.0.10 intranet.lan.example not_a_host!</address>",
        );
        assert_ne!(xml, PF, "the fixture changed");
        let root = parse_xml(&xml).unwrap();
        let p = build_plan(
            &root,
            Flavor::Pfsense,
            &maps(&[("wan", "eth0"), ("lan", "eth1")]),
        )
        .unwrap();
        let a = p
            .aliases
            .iter()
            .find(|a| a.name == "pfg_web_servers")
            .unwrap();
        assert_eq!(a.entries, vec!["10.20.0.10", "intranet.lan.example"]);
        // and the store accepts it (the alias validator takes host names now)
        let v = patronus_firewall::aliases::Alias {
            name: a.name.clone(),
            kind: patronus_firewall::aliases::parse_kind("host").unwrap(),
            entries: a.entries.clone(),
            description: None,
            source: None,
            resolved: Vec::new(),
        }
        .validated();
        assert!(v.is_ok(), "{v:?}");
    }
}
