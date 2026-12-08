//! IPv6 during a WAN failover: the LAN prefix that clients use follows the
//! active uplink (docs/IPV6-FAILOVER.md).
//!
//! Every WAN may request its own DHCPv6 prefix delegation (`pd_downstream`,
//! `dhcp6` mode), so a LAN can carry one delegated /64 per WAN. Without help
//! the clients keep sourcing from whichever prefix they configured first,
//! and when that WAN loses its line the address stays "preferred" for hours:
//! the traffic leaves through the other uplink with a source address that
//! uplink's ISP drops (BCP 38). This module keeps the LAN consistent:
//!
//! - the prefix of the WAN that carries the default route stays preferred;
//! - the prefix of every other WAN is *deprecated* (preferred lifetime 0) so
//!   hosts stop choosing it as a source address and keep it only for
//!   connections that already use it;
//! - when a WAN loses its delegation (carrier gone, lease expired) dhcpcd
//!   removes the address from the LAN. A deprecated placeholder address keeps
//!   the prefix in the router advertisements for [`withdraw_secs`] seconds, so
//!   hosts learn that it is deprecated instead of silently keeping it
//!   preferred until its lifetime ends;
//! - a WAN whose upstream delegates no prefix (a CGNAT or consumer router
//!   that only SLAACs a /64) can masquerade the LAN's private (ULA) prefix
//!   behind its own address (NAT66, a documented fallback, `nat_wans`).
//!
//! The router advertisements follow the address lifetimes: dnsmasq reads them
//! from the interface, radvd gets one explicit `prefix` block per address
//! ([`lan_prefixes`], used by `ra::resolve`). A root task in `patronus
//! applyd` runs [`V6FollowApplier::apply`] every `interval` seconds; the
//! decision itself is the pure function [`plan`].

use crate::lan::{self, invalid, LanEnv};
use crate::netconf::{NetConfig, V6Mode};
use crate::supervise::{write_atomic, NetPaths};
use crate::svc::{self, Field, Kind, Settings, Spec, Svc};
use async_trait::async_trait;
use ipnetwork::Ipv6Network;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::sync::Arc;

pub const SLUG: &str = "v6follow";
/// Host part of the deprecated placeholder address (`<prefix>:feed:0:0:1`):
/// distinct from the `::1` dhcpcd assigns, so a placeholder is never mistaken
/// for a delegated address.
pub const PLACEHOLDER_IID: u64 = 0xfeed_0000_0000_0001;
/// nft table of the NAT66 fallback (an own table: survives firewall applies).
pub const NAT_TABLE: &str = "patronus_v6nat";
/// `valid_lft`/`preferred_lft` value `forever` in `ip -j` output.
const FOREVER: u64 = 0xffff_ffff;
/// Longest preferred / valid lifetimes radvd announces for a followed prefix (radvd's own defaults).
const RA_MAX_PREFERRED: u32 = 14_400;
const RA_MAX_VALID: u32 = 86_400;

static FIELDS: [Field; 6] = [
    Field::new("enabled", "Prefix follows the active uplink", Kind::Bool)
        .def("1")
        .help("when several uplinks each delegate a prefix to the LAN, keep only the active uplink's prefix preferred and deprecate the others"),
    Field::new("withdraw_secs", "Announce a lost prefix as deprecated for (seconds)", Kind::Int(60, 86_400))
        .def("7200")
        .help("after an uplink loses its prefix the LAN keeps announcing it with preferred lifetime 0 for this long, so hosts stop using it as a source address (hosts ignore valid-lifetime cuts below 2 hours)"),
    Field::new("interval", "Check every (seconds)", Kind::Int(1, 60))
        .def("2")
        .help("how often the router compares the default route with the LAN prefixes"),
    Field::new("nat_wans", "Masquerade the LAN's private prefix on", Kind::Ifaces)
        .help("uplinks whose provider delegates no prefix (only a SLAAC /64): the LAN's private (ULA) prefix is masqueraded behind the uplink's own address while it carries the default route, outbound only (empty = off)"),
    Field::new("nat_internal", "Private LAN prefix to masquerade", Kind::Cidr6)
        .help("a /64 inside fc00::/7; empty = the ULA /64 found on the LAN interface"),
    Field::new("description", "Note", Kind::Text),
];

static SPEC: Spec = Spec {
    slug: SLUG,
    title: "IPv6 prefix follows the uplink",
    blurb: "Give a backup uplink its own DHCPv6 prefix delegation (Interfaces: IPv6 mode DHCPv6, \
            delegate to the LAN) and the LAN's IPv6 prefix follows the uplink that carries the \
            default route: the inactive uplink's prefix is advertised deprecated and withdrawn \
            when its line is gone, so clients keep working IPv6 through every failover. An uplink \
            whose provider delegates nothing can masquerade the LAN's private prefix instead (NAT66).",
    applier: "v6follow",
    fields: &FIELDS,
    colls: &[],
    actions: &[],
};

pub struct V6FollowSvc;

#[async_trait]
impl Svc for V6FollowSvc {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    async fn put(&self, store: &ConfigStore, body: &Value) -> Result<()> {
        // validate the pair before anything is stored
        if let Some(p) = body.get("nat_internal").and_then(Value::as_str) {
            check_internal(p)?;
        }
        svc::put_settings(store, &SPEC, body).await
    }
}

/// `nat_internal` must be a /64 inside fc00::/7.
pub fn check_internal(p: &str) -> Result<()> {
    let p = p.trim();
    if p.is_empty() {
        return Ok(());
    }
    let n: Ipv6Network = p
        .parse()
        .map_err(|_| invalid(format!("private LAN prefix {p:?} (e.g. fd00:50::/64)")))?;
    if n.prefix() != 64 || (n.network().segments()[0] & 0xfe00) != 0xfc00 {
        return Err(invalid(
            "private LAN prefix: a /64 inside fc00::/7 (the ULA range)",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// model
// ---------------------------------------------------------------------------

/// One address on a LAN interface, with its kernel lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanAddr {
    pub dev: String,
    pub addr: Ipv6Addr,
    pub plen: u8,
    /// Seconds; 0 = deprecated; `u32::MAX` = forever.
    pub preferred: u32,
    pub valid: u32,
    pub noprefixroute: bool,
}

impl LanAddr {
    pub fn net(&self) -> Option<Ipv6Network> {
        Ipv6Network::new(self.addr, self.plen)
            .ok()
            .and_then(|n| Ipv6Network::new(n.network(), self.plen).ok())
    }
    fn is_placeholder(&self) -> bool {
        u128::from(self.addr) as u64 == PLACEHOLDER_IID
    }
}

/// A prefix block a WAN's DHCPv6 server delegated (from dhcpcd's hook).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegated {
    pub net: Ipv6Network,
    pub pl: u32,
    pub vl: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanInfo {
    pub dev: String,
    pub blocks: Vec<Delegated>,
}

/// What the router remembers about a delegated /64 it has seen on a LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remembered {
    pub dev: String,
    /// `2001:db8:10ff::/64`
    pub prefix: String,
    pub plen: u8,
    pub wan: String,
    /// Last time (unix seconds) a real (non-placeholder) address of the prefix existed.
    pub last_real: u64,
    pub pl: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub prefixes: Vec<Remembered>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `preferred_lft 0`, valid lifetime kept
    Deprecate {
        dev: String,
        addr: Ipv6Addr,
        plen: u8,
        valid: u32,
        noprefixroute: bool,
    },
    /// give the preferred lifetime back
    Prefer {
        dev: String,
        addr: Ipv6Addr,
        plen: u8,
        preferred: u32,
        valid: u32,
        noprefixroute: bool,
    },
    /// deprecated address that keeps a lost prefix in the advertisements
    Placeholder {
        dev: String,
        addr: Ipv6Addr,
        plen: u8,
        valid: u32,
    },
    Drop {
        dev: String,
        addr: Ipv6Addr,
        plen: u8,
    },
}

impl Op {
    /// The `ip` arguments (without the leading `ip`).
    pub fn ip_args(&self) -> Vec<String> {
        let life = |v: u32| {
            if v == u32::MAX {
                "forever".to_string()
            } else {
                v.to_string()
            }
        };
        let mut a: Vec<String> = vec!["-6".into(), "addr".into()];
        match self {
            Op::Deprecate {
                dev,
                addr,
                plen,
                valid,
                noprefixroute,
            } => {
                a.extend([
                    "change".into(),
                    format!("{addr}/{plen}"),
                    "dev".into(),
                    dev.clone(),
                ]);
                a.extend([
                    "preferred_lft".into(),
                    "0".into(),
                    "valid_lft".into(),
                    life(*valid),
                ]);
                if *noprefixroute {
                    a.push("noprefixroute".into());
                }
            }
            Op::Prefer {
                dev,
                addr,
                plen,
                preferred,
                valid,
                noprefixroute,
            } => {
                a.extend([
                    "change".into(),
                    format!("{addr}/{plen}"),
                    "dev".into(),
                    dev.clone(),
                ]);
                a.extend([
                    "preferred_lft".into(),
                    life(*preferred),
                    "valid_lft".into(),
                    life(*valid),
                ]);
                if *noprefixroute {
                    a.push("noprefixroute".into());
                }
            }
            Op::Placeholder {
                dev,
                addr,
                plen,
                valid,
            } => {
                a.extend([
                    "add".into(),
                    format!("{addr}/{plen}"),
                    "dev".into(),
                    dev.clone(),
                ]);
                a.extend([
                    "preferred_lft".into(),
                    "0".into(),
                    "valid_lft".into(),
                    life(*valid),
                    "noprefixroute".into(),
                    "nodad".into(),
                ]);
            }
            Op::Drop { dev, addr, plen } => {
                a.extend([
                    "del".into(),
                    format!("{addr}/{plen}"),
                    "dev".into(),
                    dev.clone(),
                ]);
            }
        }
        a
    }

    pub fn describe(&self) -> String {
        match self {
            Op::Deprecate { dev, addr, .. } => {
                format!("{addr} on {dev} deprecated (inactive uplink)")
            }
            Op::Prefer { dev, addr, .. } => {
                format!("{addr} on {dev} preferred again (active uplink)")
            }
            Op::Placeholder {
                dev, addr, valid, ..
            } => {
                format!("{addr} on {dev} kept as deprecated placeholder for {valid} s (prefix withdrawn)")
            }
            Op::Drop { dev, addr, .. } => format!("{addr} on {dev} removed"),
        }
    }
}

/// One LAN prefix as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub dev: String,
    pub prefix: String,
    pub wan: Option<String>,
    /// `preferred`, `deprecated` or `withdrawn`
    pub state: &'static str,
    /// seconds the withdrawn prefix is still announced
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining: Option<u64>,
}

pub struct Input<'a> {
    pub downstreams: &'a [String],
    pub wans: &'a [WanInfo],
    /// Devices carrying the default route (empty = unknown: nothing is changed).
    pub active: &'a BTreeSet<String>,
    pub addrs: &'a [LanAddr],
    pub state: &'a State,
    pub now: u64,
    pub withdraw: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub ops: Vec<Op>,
    pub state: State,
    pub rows: Vec<Row>,
}

fn placeholder_addr(net: &Ipv6Network) -> Ipv6Addr {
    Ipv6Addr::from(
        (u128::from(net.network()) & !u128::from(u64::MAX)) | u128::from(PLACEHOLDER_IID),
    )
}

fn is_global_or_ula(a: &Ipv6Addr) -> bool {
    (a.segments()[0] & 0xffc0) != 0xfe80 && !a.is_loopback() && !a.is_unspecified()
}

/// Decide what to change on the LAN interfaces. Pure: no I/O.
pub fn plan(inp: &Input<'_>) -> Plan {
    let mut out = Plan::default();
    for dev in inp.downstreams {
        // group the interface's addresses by prefix
        let mut real: BTreeMap<String, Vec<&LanAddr>> = BTreeMap::new();
        let mut holders: BTreeMap<String, &LanAddr> = BTreeMap::new();
        for a in inp
            .addrs
            .iter()
            .filter(|a| &a.dev == dev && is_global_or_ula(&a.addr))
        {
            let Some(n) = a.net() else { continue };
            let key = format!("{}/{}", n.network(), n.prefix());
            if a.is_placeholder() {
                holders.insert(key, a);
            } else {
                real.entry(key).or_default().push(a);
            }
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (key, group) in &real {
            seen.insert(key.clone());
            let first = group[0];
            let owner = inp.wans.iter().find_map(|w| {
                w.blocks
                    .iter()
                    .find(|b| b.net.contains(first.addr))
                    .map(|b| (w, b))
            });
            let Some((wan, block)) = owner else {
                // not delegated by a WAN of ours (static ULA, hand-added): never touched
                continue;
            };
            let want_pref = inp.active.is_empty() || inp.active.contains(&wan.dev);
            for a in group {
                if inp.active.is_empty() {
                    break;
                }
                if want_pref && a.preferred == 0 {
                    let pl = if block.pl == 0 {
                        a.valid
                    } else {
                        block.pl.min(a.valid)
                    };
                    out.ops.push(Op::Prefer {
                        dev: dev.clone(),
                        addr: a.addr,
                        plen: a.plen,
                        preferred: pl,
                        valid: a.valid,
                        noprefixroute: a.noprefixroute,
                    });
                } else if !want_pref && a.preferred != 0 {
                    out.ops.push(Op::Deprecate {
                        dev: dev.clone(),
                        addr: a.addr,
                        plen: a.plen,
                        valid: a.valid,
                        noprefixroute: a.noprefixroute,
                    });
                }
            }
            out.rows.push(Row {
                dev: dev.clone(),
                prefix: key.clone(),
                wan: Some(wan.dev.clone()),
                state: if want_pref { "preferred" } else { "deprecated" },
                remaining: None,
            });
            out.state.prefixes.push(Remembered {
                dev: dev.clone(),
                prefix: key.clone(),
                plen: first.plen,
                wan: wan.dev.clone(),
                last_real: inp.now,
                pl: block.pl,
            });
            // a real address is back: the placeholder has done its job
            if let Some(h) = holders.get(key) {
                out.ops.push(Op::Drop {
                    dev: dev.clone(),
                    addr: h.addr,
                    plen: h.plen,
                });
            }
        }
        // prefixes we knew that have no real address any more
        for r in inp.state.prefixes.iter().filter(|r| &r.dev == dev) {
            if seen.contains(&r.prefix) {
                continue;
            }
            let Ok(net) = r.prefix.parse::<Ipv6Network>() else {
                continue;
            };
            let age = inp.now.saturating_sub(r.last_real);
            let holder = holders.get(&r.prefix);
            if age < u64::from(inp.withdraw) {
                let left = (u64::from(inp.withdraw) - age) as u32;
                if holder.is_none() {
                    out.ops.push(Op::Placeholder {
                        dev: dev.clone(),
                        addr: placeholder_addr(&net),
                        plen: r.plen,
                        valid: left,
                    });
                }
                out.rows.push(Row {
                    dev: dev.clone(),
                    prefix: r.prefix.clone(),
                    wan: Some(r.wan.clone()),
                    state: "withdrawn",
                    remaining: Some(u64::from(left)),
                });
                out.state.prefixes.push(r.clone());
                seen.insert(r.prefix.clone());
            } else if let Some(h) = holder {
                out.ops.push(Op::Drop {
                    dev: dev.clone(),
                    addr: h.addr,
                    plen: h.plen,
                });
                seen.insert(r.prefix.clone());
            }
        }
        // placeholders nobody remembers (state lost): remove
        for (key, h) in &holders {
            if !seen.contains(key) {
                out.ops.push(Op::Drop {
                    dev: dev.clone(),
                    addr: h.addr,
                    plen: h.plen,
                });
            }
        }
    }
    out
}

/// Devices that carry the default route: the routes of table 4250 (Patronus'
/// gateway groups) when it has a default, else the main table's; the lowest
/// metric wins, every next hop of a multipath route counts.
pub fn active_devs(table4250: &[RouteJson], main: &[RouteJson]) -> BTreeSet<String> {
    let defaults = |v: &[RouteJson]| -> Vec<(u32, Vec<String>)> {
        v.iter()
            .filter(|r| r.dst == "default" || r.dst == "::/0")
            .map(|r| {
                let mut devs: Vec<String> = r.dev.iter().cloned().collect();
                devs.extend(r.nexthops.iter().filter_map(|n| n.dev.clone()));
                (r.metric.unwrap_or(1024), devs)
            })
            .filter(|(_, d)| !d.is_empty())
            .collect()
    };
    let mut c = defaults(table4250);
    if c.is_empty() {
        c = defaults(main);
    }
    let Some(min) = c.iter().map(|(m, _)| *m).min() else {
        return BTreeSet::new();
    };
    c.into_iter()
        .filter(|(m, _)| *m == min)
        .flat_map(|(_, d)| d)
        .collect()
}

/// Table of the IPv6 default route that follows the active uplink (see [`v6_default_plan`]).
pub const V6_TABLE: u32 = 4251;
/// Rule preferences of that table: outside the routes phase's own range (31000-31999, which it
/// prunes) and before the main table's 32766.
pub const V6_RULE_PREF_MAIN: u32 = 32000;
pub const V6_RULE_PREF_TABLE: u32 = 32010;

/// The uplinks the gateway monitor says carry the traffic now (rank 0 of
/// [`crate::relay::gateway_ranks`]): the gateway groups are usually IPv4 only, and the IPv4
/// monitor is what notices a dead line whose modem keeps the link (and its IPv6 router
/// advertisements) up. Empty when no group decides.
pub fn active_from_ranks(ranks: &std::collections::BTreeMap<String, u32>) -> BTreeSet<String> {
    if !ranks.values().any(|r| *r != 0) {
        // a single uplink or no group: nothing to choose between
        return BTreeSet::new();
    }
    ranks
        .iter()
        .filter(|(_, r)| **r == 0)
        .map(|(d, _)| d.clone())
        .collect()
}

/// IPv6 default routes that must replace the main table's while `active` uplinks carry the
/// traffic: `None` when the main table's best default already leaves through an active uplink
/// (or nothing is known), so a router on its primary line keeps the kernel untouched; `None`
/// as well when no active uplink has an IPv6 router (never route IPv6 into a link that cannot
/// carry it, such as a backup that is gone).
pub fn v6_default_plan(active: &BTreeSet<String>, main: &[RouteJson]) -> Option<Vec<RouteJson>> {
    if active.is_empty() {
        return None;
    }
    let defaults: Vec<&RouteJson> = main
        .iter()
        .filter(|r| {
            (r.dst == "default" || r.dst == "::/0") && r.dev.is_some() && r.gateway.is_some()
        })
        .collect();
    let best = defaults.iter().map(|r| r.metric.unwrap_or(1024)).min()?;
    if defaults
        .iter()
        .filter(|r| r.metric.unwrap_or(1024) == best)
        .any(|r| r.dev.as_ref().is_some_and(|d| active.contains(d)))
    {
        return None;
    }
    let mut via: Vec<RouteJson> = defaults
        .into_iter()
        .filter(|r| r.dev.as_ref().is_some_and(|d| active.contains(d)))
        .cloned()
        .collect();
    if via.is_empty() {
        return None;
    }
    via.sort_by_key(|r| r.metric.unwrap_or(1024));
    via.truncate(1);
    Some(via)
}

// ---------------------------------------------------------------------------
// parsing of `ip -j` output and of dhcpcd's hook state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct RouteJson {
    #[serde(default)]
    pub dst: String,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dev: Option<String>,
    #[serde(default)]
    pub metric: Option<u32>,
    #[serde(default)]
    pub nexthops: Vec<NextHopJson>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct NextHopJson {
    #[serde(default)]
    pub dev: Option<String>,
}

#[derive(Deserialize)]
struct IfJson {
    ifname: String,
    #[serde(default)]
    addr_info: Vec<AddrJson>,
}

#[derive(Deserialize)]
struct AddrJson {
    #[serde(default)]
    family: String,
    #[serde(default)]
    local: String,
    #[serde(default)]
    prefixlen: u8,
    #[serde(default)]
    preferred_life_time: Option<u64>,
    #[serde(default)]
    valid_life_time: Option<u64>,
    #[serde(default)]
    noprefixroute: bool,
    #[serde(default)]
    tentative: bool,
}

fn life(v: Option<u64>) -> u32 {
    match v {
        None => u32::MAX,
        Some(n) if n >= FOREVER => u32::MAX,
        Some(n) => n as u32,
    }
}

/// Parse `ip -j -6 addr show` (all interfaces).
pub fn parse_addrs(json: &str) -> Result<Vec<LanAddr>> {
    let ifs: Vec<IfJson> =
        serde_json::from_str(json).map_err(|e| Error::Network(format!("ip -j addr: {e}")))?;
    let mut v = Vec::new();
    for i in ifs {
        for a in i.addr_info {
            if a.family != "inet6" || a.tentative {
                continue;
            }
            let Ok(addr) = a.local.parse::<Ipv6Addr>() else {
                continue;
            };
            v.push(LanAddr {
                dev: i.ifname.clone(),
                addr,
                plen: a.prefixlen,
                preferred: life(a.preferred_life_time),
                valid: life(a.valid_life_time),
                noprefixroute: a.noprefixroute,
            });
        }
    }
    Ok(v)
}

pub fn parse_routes(json: &str) -> Vec<RouteJson> {
    serde_json::from_str(json).unwrap_or_default()
}

/// dhcpcd hook state: one `prefix/len pltime vltime` line per delegated block.
pub fn parse_blocks(text: &str) -> Vec<Delegated> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let net: Ipv6Network = it.next()?.parse().ok()?;
            let pl = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let vl = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            Some(Delegated {
                net: Ipv6Network::new(net.network(), net.prefix()).ok()?,
                pl,
                vl,
            })
        })
        .collect()
}

/// File the dhcpcd hook of WAN `dev` keeps its delegated blocks in.
pub fn pd_state_file(paths: &NetPaths, dev: &str) -> PathBuf {
    paths.state_dir.join("dhcp").join(format!("pd-{dev}.state"))
}

// ---------------------------------------------------------------------------
// NAT66 fallback
// ---------------------------------------------------------------------------

/// nft script of the NAT66 table: (WAN device, private /64 behind it). Empty
/// `rules` = remove the table. Masquerade, not prefix translation: the
/// upstream's /64 is on-link on the WAN, so a translated address would need
/// neighbour discovery answers (proxy NDP) for every LAN host, whereas the
/// uplink's own address is answered by the router itself.
pub fn render_nat66(rules: &[(String, Ipv6Network)]) -> String {
    let mut s = format!("add table ip6 {NAT_TABLE}\ndelete table ip6 {NAT_TABLE}\n");
    if rules.is_empty() {
        return s;
    }
    s.push_str(&format!(
        "table ip6 {NAT_TABLE} {{\n    chain post {{\n        type nat hook postrouting priority 100; policy accept;\n"
    ));
    for (wan, int) in rules {
        s.push_str(&format!(
            "        oifname \"{wan}\" ip6 saddr {}/{} masquerade\n",
            int.network(),
            int.prefix()
        ));
    }
    s.push_str("    }\n}\n");
    s
}

/// Which uplinks masquerade: those named in `nat_wans`, when a private /64 to
/// masquerade exists (the setting, else the ULA /64 on a LAN interface).
pub fn nat_rules(
    nat_devs: &[String],
    addrs: &[LanAddr],
    lan_devs: &[String],
    internal: Option<Ipv6Network>,
) -> Vec<(String, Ipv6Network)> {
    let int = internal.or_else(|| {
        addrs
            .iter()
            .filter(|a| {
                lan_devs.contains(&a.dev)
                    && a.plen == 64
                    && (a.addr.segments()[0] & 0xfe00) == 0xfc00
            })
            .filter_map(|a| a.net())
            .min()
    });
    let Some(int) = int else {
        return Vec::new();
    };
    nat_devs.iter().map(|w| (w.clone(), int)).collect()
}

// ---------------------------------------------------------------------------
// radvd: explicit prefixes with lifetimes
// ---------------------------------------------------------------------------

/// One `prefix` block of a followed interface's radvd configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaPrefix {
    pub prefix: String,
    pub preferred: u32,
    pub valid: u32,
}

/// The /64 prefixes of `dev` with the lifetimes radvd announces: deprecated
/// ones keep preferred 0, the rest are capped at radvd's usual lifetimes.
pub fn ra_prefixes_from(
    dev: &str,
    addrs: &[LanAddr],
    wans: &[WanInfo],
    withdraw: u32,
) -> Vec<RaPrefix> {
    let mut by: BTreeMap<String, Vec<&LanAddr>> = BTreeMap::new();
    for a in addrs
        .iter()
        .filter(|a| a.dev == dev && a.plen == 64 && is_global_or_ula(&a.addr))
    {
        let Some(n) = a.net() else { continue };
        by.entry(format!("{}/64", n.network())).or_default().push(a);
    }
    by.into_iter()
        .map(|(prefix, group)| {
            let first = group[0];
            let deprecated = group.iter().all(|a| a.preferred == 0);
            let placeholder = group.iter().all(|a| a.is_placeholder());
            let block = wans
                .iter()
                .flat_map(|w| w.blocks.iter())
                .find(|b| b.net.contains(first.addr));
            // nominal lifetimes (the lease's, or radvd's usual caps): constants, so the rendered
            // file only changes when a prefix appears, goes or flips between preferred and deprecated
            let (pref, valid) = if placeholder {
                (0, withdraw)
            } else if let Some(b) = block {
                let v = b.vl.clamp(1, RA_MAX_VALID);
                (if deprecated { 0 } else { b.pl.min(v) }, v)
            } else {
                let v = group
                    .iter()
                    .map(|a| a.valid)
                    .max()
                    .unwrap_or(0)
                    .clamp(1, RA_MAX_VALID);
                let p = group.iter().map(|a| a.preferred).max().unwrap_or(0);
                (
                    if deprecated {
                        0
                    } else {
                        p.min(RA_MAX_PREFERRED).min(v)
                    },
                    v,
                )
            };
            RaPrefix {
                prefix,
                preferred: pref,
                valid,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// system access
// ---------------------------------------------------------------------------

fn run(prog: &str, args: &[String]) -> Result<String> {
    let o = std::process::Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| Error::Network(format!("{prog}: {e}")))?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        Err(Error::Network(format!(
            "`{prog} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        )))
    }
}

fn ip_out(args: &[&str]) -> Option<String> {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    run("ip", &a).ok()
}

/// All IPv6 addresses of the box with their lifetimes.
pub fn live_addrs() -> Result<Vec<LanAddr>> {
    let out = run(
        "ip",
        &["-j".into(), "-6".into(), "addr".into(), "show".into()],
    )?;
    parse_addrs(&out)
}

/// Put the IPv6 default of the active uplink into [`V6_TABLE`] (with the wg-quick style rule
/// pair) or take it all away again. Returns a line for the report when something changed.
fn apply_v6_default(active: &BTreeSet<String>) -> std::result::Result<Option<String>, String> {
    let main = parse_routes(&ip_out(&["-j", "-6", "route", "show", "default"]).unwrap_or_default());
    let have = parse_routes(
        &ip_out(&["-j", "-6", "route", "show", "table", &V6_TABLE.to_string()]).unwrap_or_default(),
    );
    let rules = ip_out(&["-6", "rule", "show"]).unwrap_or_default();
    let has_rule = |pref: u32| rules.lines().any(|l| l.starts_with(&format!("{pref}:")));
    let ip = |args: &[&str]| -> std::result::Result<(), String> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run("ip", &a).map(|_| ()).map_err(|e| e.to_string())
    };
    let table = V6_TABLE.to_string();
    match v6_default_plan(active, &main) {
        Some(want) => {
            let r = &want[0];
            let (gw, dev) = (
                r.gateway.clone().unwrap_or_default(),
                r.dev.clone().unwrap_or_default(),
            );
            let same = have.len() == 1
                && have[0].gateway.as_deref() == Some(gw.as_str())
                && have[0].dev.as_deref() == Some(dev.as_str());
            let mut changed = false;
            if !same {
                ip(&[
                    "-6", "route", "replace", "default", "via", &gw, "dev", &dev, "table", &table,
                    "metric", "1",
                ])?;
                changed = true;
            }
            if !has_rule(V6_RULE_PREF_MAIN) {
                ip(&[
                    "-6",
                    "rule",
                    "add",
                    "pref",
                    &V6_RULE_PREF_MAIN.to_string(),
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                ])?;
                changed = true;
            }
            if !has_rule(V6_RULE_PREF_TABLE) {
                ip(&[
                    "-6",
                    "rule",
                    "add",
                    "pref",
                    &V6_RULE_PREF_TABLE.to_string(),
                    "lookup",
                    &table,
                ])?;
                changed = true;
            }
            Ok(changed.then(|| {
                format!("IPv6 default route follows the active uplink: via {gw} dev {dev}")
            }))
        }
        None => {
            let mut changed = false;
            // rules first: without them the table is never consulted
            for pref in [V6_RULE_PREF_TABLE, V6_RULE_PREF_MAIN] {
                if has_rule(pref) {
                    ip(&["-6", "rule", "del", "pref", &pref.to_string()])?;
                    changed = true;
                }
            }
            if !have.is_empty() {
                ip(&["-6", "route", "flush", "table", &table])?;
                changed = true;
            }
            Ok(changed.then(|| "IPv6 default route back to the main table".to_string()))
        }
    }
}

fn live_active() -> BTreeSet<String> {
    let t = ip_out(&["-j", "-6", "route", "show", "table", "4250"]).unwrap_or_default();
    let m = ip_out(&["-j", "-6", "route", "show", "default"]).unwrap_or_default();
    active_devs(&parse_routes(&t), &parse_routes(&m))
}

/// The main radvd processes: radvd daemonizes into a main process and an unprivileged worker,
/// and only the main one handles SIGHUP (the worker dies of it, taking the advertisements with
/// it), so a reload must signal the radvd whose parent is not a radvd.
pub fn radvd_mains(proc_dir: &std::path::Path) -> Vec<i32> {
    let comm = |pid: &str| {
        std::fs::read_to_string(proc_dir.join(pid).join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(proc_dir) else {
        return v;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if comm(&name) != "radvd" {
            continue;
        }
        let ppid = std::fs::read_to_string(proc_dir.join(&name).join("stat"))
            .ok()
            .and_then(|st| {
                st.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().nth(1).map(str::to_string))
            })
            .unwrap_or_default();
        if comm(&ppid) != "radvd" {
            v.push(pid);
        }
    }
    v.sort_unstable();
    v
}

/// Make a running radvd re-read its configuration (it advertises at once). Returns how many
/// daemons were signalled.
pub fn hup_radvd(proc_dir: &std::path::Path) -> usize {
    radvd_mains(proc_dir)
        .into_iter()
        .filter(|pid| {
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(*pid),
                nix::sys::signal::Signal::SIGHUP,
            )
            .is_ok()
        })
        .count()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Setup {
    wans: Vec<WanInfo>,
    downstreams: Vec<String>,
    nat_devs: Vec<String>,
    lan_devs: Vec<String>,
    internal: Option<Ipv6Network>,
}

async fn setup(store: &ConfigStore, s: &Settings, paths: &NetPaths) -> Result<Setup> {
    let cfg = NetConfig::load(store).await?;
    let mut wans = Vec::new();
    let mut downstreams: BTreeSet<String> = BTreeSet::new();
    for i in cfg
        .interfaces
        .iter()
        .filter(|i| i.enabled && i.ipv6_mode == V6Mode::Dhcp6 && !i.pd_downstream.is_empty())
    {
        let blocks = std::fs::read_to_string(pd_state_file(paths, &i.name))
            .map(|t| parse_blocks(&t))
            .unwrap_or_default();
        downstreams.extend(i.pd_downstream.iter().cloned());
        wans.push(WanInfo {
            dev: i.name.clone(),
            blocks,
        });
    }
    let mut nat_devs = Vec::new();
    for spec in s
        .s("nat_wans")
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
    {
        for d in lan::resolve_iface(store, spec).await? {
            if !nat_devs.contains(&d) {
                nat_devs.push(d);
            }
        }
    }
    let lan_devs = if nat_devs.is_empty() {
        Vec::new()
    } else {
        lan::resolve_iface(store, "@lan").await?
    };
    let internal = s.s("nat_internal");
    let internal = if internal.is_empty() {
        None
    } else {
        internal.parse::<Ipv6Network>().ok()
    };
    Ok(Setup {
        wans,
        downstreams: downstreams.into_iter().collect(),
        nat_devs,
        lan_devs,
        internal,
    })
}

/// Whether the IPv6 prefix of LAN `dev` can move to another uplink: following is on, an uplink
/// delegates to it, and there is a second uplink to move to (another delegation or the NAT66
/// fallback). Such a LAN must not lease addresses by DHCPv6 (see `crate::dhcp`).
pub async fn lan_switches_uplinks(store: &ConfigStore, dev: &str) -> bool {
    let Ok(s) = Settings::load(store, &SPEC).await else {
        return false;
    };
    if !s.b("enabled") {
        return false;
    }
    let Ok(su) = setup(store, &s, &NetPaths::default()).await else {
        return false;
    };
    switches_uplinks(&su.downstreams, su.wans.len(), &su.nat_devs, dev)
}

/// Pure part of [`lan_switches_uplinks`].
pub fn switches_uplinks(
    downstreams: &[String],
    n_delegating: usize,
    nat_devs: &[String],
    dev: &str,
) -> bool {
    downstreams.iter().any(|d| d == dev) && (n_delegating > 1 || !nat_devs.is_empty())
}

/// For `ra::resolve`: the prefixes (with lifetimes) radvd announces on `dev`
/// when `dev` is a followed LAN (a delegation target while following is on).
pub async fn lan_prefixes(store: &ConfigStore, dev: &str) -> Option<Vec<RaPrefix>> {
    let s = Settings::load(store, &SPEC).await.ok()?;
    if !s.b("enabled") {
        return None;
    }
    let su = setup(store, &s, &NetPaths::default()).await.ok()?;
    if !su.downstreams.iter().any(|d| d == dev) {
        return None;
    }
    let addrs = live_addrs().ok()?;
    let withdraw = s.n("withdraw_secs").clamp(60, 86_400) as u32;
    let v = ra_prefixes_from(dev, &addrs, &su.wans, withdraw);
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

// ---------------------------------------------------------------------------
// applier
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct V6FollowApplier {
    env: LanEnv,
    paths: NetPaths,
    /// The prefix/state list the router advertisements were last rendered for.
    ra_sig: Arc<std::sync::Mutex<Option<String>>>,
}

impl Default for V6FollowApplier {
    fn default() -> Self {
        Self::new(LanEnv::system())
    }
}

impl V6FollowApplier {
    pub fn new(env: LanEnv) -> Self {
        Self {
            env,
            paths: NetPaths::default(),
            ra_sig: Arc::default(),
        }
    }

    pub fn with_paths(mut self, paths: NetPaths) -> Self {
        self.paths = paths;
        self
    }

    fn state_file(&self) -> PathBuf {
        self.paths.state_dir.join("v6follow.json")
    }

    fn nat_file(&self) -> PathBuf {
        self.paths.state_dir.join("v6follow-nat.nft")
    }

    fn load_state(&self) -> State {
        std::fs::read_to_string(self.state_file())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn save_state(&self, st: &State) {
        if st.prefixes.is_empty() {
            let _ = std::fs::remove_file(self.state_file());
            return;
        }
        if let Ok(t) = serde_json::to_string_pretty(st) {
            let _ = write_atomic(&self.state_file(), &t, 0o600);
        }
    }

    /// Remove placeholders and the NAT66 table (following switched off).
    fn clear(&self, rep: &mut ApplyReport) {
        let st = self.load_state();
        if !st.prefixes.is_empty() {
            if let Ok(addrs) = live_addrs() {
                for a in addrs.iter().filter(|a| a.is_placeholder()) {
                    let op = Op::Drop {
                        dev: a.dev.clone(),
                        addr: a.addr,
                        plen: a.plen,
                    };
                    let _ = run("ip", &op.ip_args());
                }
            }
            let _ = std::fs::remove_file(self.state_file());
            rep.applied("IPv6 prefix following is off: placeholders removed");
        }
        self.apply_nat(&[], rep);
        if let Ok(Some(l)) = apply_v6_default(&BTreeSet::new()) {
            rep.applied(l);
        }
    }

    fn apply_nat(&self, rules: &[(String, Ipv6Network)], rep: &mut ApplyReport) {
        let want = render_nat66(rules);
        let have = std::fs::read_to_string(self.nat_file()).ok();
        if rules.is_empty() && have.is_none() {
            return;
        }
        if have.as_deref() == Some(want.as_str()) {
            return;
        }
        let script_path = self.paths.state_dir.join("v6follow-nat.new");
        if let Err(e) = write_atomic(&script_path, &want, 0o600) {
            rep.warn(format!("IPv6 NAT66 fallback: {e}"));
            return;
        }
        match run(
            "nft",
            &["-f".into(), script_path.to_string_lossy().into_owned()],
        ) {
            Ok(_) => {
                if rules.is_empty() {
                    let _ = std::fs::remove_file(self.nat_file());
                    let _ = std::fs::remove_file(&script_path);
                    rep.applied("IPv6 NAT66 fallback removed");
                } else {
                    let _ = std::fs::rename(&script_path, self.nat_file());
                    rep.applied(format!(
                        "IPv6 NAT66 fallback: {}",
                        rules
                            .iter()
                            .map(|(w, i)| format!("{i} masqueraded out of {w}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            Err(e) => rep.warn(format!("IPv6 NAT66 fallback: {e}")),
        }
    }

    /// Re-render radvd's configuration (explicit prefixes with lifetimes) and
    /// make the running radvd re-read it and advertise at once.
    #[cfg(feature = "dhcp")]
    async fn refresh_ra(&self, store: &ConfigStore, rep: &mut ApplyReport) {
        match crate::dhcp::DhcpApplier::new(self.env.clone())
            .refresh_radvd(store)
            .await
        {
            Ok(true) => {
                let n = hup_radvd(std::path::Path::new("/proc"));
                rep.applied(format!(
                    "radvd re-read the LAN prefixes ({n} daemon(s) signalled)"
                ));
            }
            Ok(false) => {}
            Err(e) => rep.warn(format!("radvd: {e}")),
        }
    }

    #[cfg(not(feature = "dhcp"))]
    async fn refresh_ra(&self, _store: &ConfigStore, _rep: &mut ApplyReport) {
        let _ = &self.env;
    }

    /// One pass; returns the report and the table the UI shows.
    async fn tick(&self, store: &ConfigStore) -> Result<(ApplyReport, Vec<Row>, BTreeSet<String>)> {
        let mut rep = ApplyReport::default();
        let s = Settings::load(store, &SPEC).await?;
        if !s.b("enabled") {
            self.clear(&mut rep);
            return Ok((rep, Vec::new(), BTreeSet::new()));
        }
        let su = setup(store, &s, &self.paths).await?;
        if su.downstreams.is_empty() && su.nat_devs.is_empty() {
            // nothing to follow: drop what an earlier configuration left
            if self.state_file().exists() || self.nat_file().exists() {
                self.clear(&mut rep);
            }
            return Ok((rep, Vec::new(), BTreeSet::new()));
        }
        let addrs = live_addrs()?;
        let mut active = active_from_ranks(&crate::relay::gateway_ranks(store).await);
        if active.is_empty() {
            active = live_active();
        }
        match apply_v6_default(&active) {
            Ok(Some(l)) => rep.applied(l),
            Ok(None) => {}
            Err(e) => rep.warn(format!("IPv6 default route: {e}")),
        }
        let state = self.load_state();
        let withdraw = s.n("withdraw_secs").clamp(60, 86_400) as u32;
        let p = plan(&Input {
            downstreams: &su.downstreams,
            wans: &su.wans,
            active: &active,
            addrs: &addrs,
            state: &state,
            now: now_secs(),
            withdraw,
        });
        let mut changed = false;
        for op in &p.ops {
            match run("ip", &op.ip_args()) {
                Ok(_) => {
                    rep.applied(op.describe());
                    changed = true;
                }
                Err(e) => rep.warn(format!("{e}")),
            }
        }
        // the NAT66 table follows the settings and the private prefix found on the LAN
        let rules = nat_rules(&su.nat_devs, &addrs, &su.lan_devs, su.internal);
        self.apply_nat(&rules, &mut rep);
        if p.state != state {
            self.save_state(&p.state);
        }
        // the advertisements list every prefix with its state: re-render when that set changes (a
        // delegation arrived or went, a prefix turned preferred or deprecated), not on every pass
        let sig = p
            .rows
            .iter()
            .map(|r| format!("{}|{}|{}", r.dev, r.prefix, r.state))
            .collect::<Vec<_>>()
            .join(";");
        let sig_changed = {
            let mut last = self.ra_sig.lock().unwrap_or_else(|e| e.into_inner());
            let c = last.as_deref() != Some(sig.as_str());
            *last = Some(sig);
            c
        };
        if changed || sig_changed {
            self.refresh_ra(store, &mut rep).await;
        }
        Ok((rep, p.rows, active))
    }
}

#[async_trait]
impl Applier for V6FollowApplier {
    fn name(&self) -> &'static str {
        "v6follow"
    }

    fn phase(&self) -> Phase {
        Phase::Services
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        Ok(self.tick(store).await?.0)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        let s = Settings::load(store, &SPEC).await?;
        if !s.b("enabled") {
            return Ok("# IPv6 prefix following is off\n".into());
        }
        let su = setup(store, &s, &self.paths).await?;
        let addrs = live_addrs().unwrap_or_default();
        let active = live_active();
        let state = self.load_state();
        let p = plan(&Input {
            downstreams: &su.downstreams,
            wans: &su.wans,
            active: &active,
            addrs: &addrs,
            state: &state,
            now: now_secs(),
            withdraw: s.n("withdraw_secs").clamp(60, 86_400) as u32,
        });
        let mut t = format!("# active uplink(s): {active:?}\n");
        for r in &p.rows {
            t.push_str(&format!("# {} {} {}\n", r.dev, r.prefix, r.state));
        }
        for o in &p.ops {
            t.push_str(&format!("ip {}\n", o.ip_args().join(" ")));
        }
        t.push_str(&render_nat66(&nat_rules(
            &su.nat_devs,
            &addrs,
            &su.lan_devs,
            su.internal,
        )));
        Ok(t)
    }

    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        let s = Settings::load(store, &SPEC).await?;
        if !s.b("enabled") {
            return Ok(json!({"enabled": false}));
        }
        let su = setup(store, &s, &self.paths).await?;
        let addrs = live_addrs().unwrap_or_default();
        let active = live_active();
        let state = self.load_state();
        let p = plan(&Input {
            downstreams: &su.downstreams,
            wans: &su.wans,
            active: &active,
            addrs: &addrs,
            state: &state,
            now: now_secs(),
            withdraw: s.n("withdraw_secs").clamp(60, 86_400) as u32,
        });
        let nat: Vec<Value> = nat_rules(&su.nat_devs, &addrs, &su.lan_devs, su.internal)
            .into_iter()
            .map(|(w, i)| json!({"wan": w, "internal": format!("{}/{}", i.network(), i.prefix())}))
            .collect();
        Ok(json!({
            "enabled": true,
            "active_uplinks": active,
            "delegating_uplinks": su.wans.iter().map(|w| json!({
                "wan": w.dev,
                "blocks": w.blocks.iter().map(|b| format!("{}/{}", b.net.network(), b.net.prefix())).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "prefixes": p.rows,
            "nat66": nat,
        }))
    }

    async fn teardown(&self) -> Result<()> {
        let mut rep = ApplyReport::default();
        self.clear(&mut rep);
        Ok(())
    }
}

/// The root task of `patronus applyd`: run the applier every `interval`
/// seconds (the setting is read again each round).
pub fn spawn(applier: Arc<dyn Applier>, store: Arc<ConfigStore>) {
    tokio::spawn(async move {
        loop {
            let secs = match Settings::load(&store, &SPEC).await {
                Ok(s) => s.n("interval").clamp(1, 60) as u64,
                Err(_) => 2,
            };
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            match applier.apply(&store).await {
                Ok(r) => {
                    for l in r.applied {
                        tracing::info!("v6follow: {l}");
                    }
                }
                Err(e) => tracing::warn!("v6follow: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv6Network {
        s.parse().unwrap()
    }
    fn addr(dev: &str, a: &str, pl: u32, vl: u32) -> LanAddr {
        LanAddr {
            dev: dev.into(),
            addr: a.parse().unwrap(),
            plen: 64,
            preferred: pl,
            valid: vl,
            noprefixroute: true,
        }
    }
    fn wan(dev: &str, block: &str) -> WanInfo {
        WanInfo {
            dev: dev.into(),
            blocks: vec![Delegated {
                net: net(block),
                pl: 375,
                vl: 600,
            }],
        }
    }
    fn act(devs: &[&str]) -> BTreeSet<String> {
        devs.iter().map(|s| s.to_string()).collect()
    }
    fn run_plan(addrs: &[LanAddr], active: &[&str], state: &State, now: u64) -> Plan {
        let wans = [
            wan("w1", "2001:db8:1000::/56"),
            wan("w2", "2001:db8:2000::/56"),
        ];
        let a = act(active);
        plan(&Input {
            downstreams: &["lan".to_string()],
            wans: &wans,
            active: &a,
            addrs,
            state,
            now,
            withdraw: 7200,
        })
    }

    #[test]
    fn inactive_uplinks_prefix_is_deprecated_and_the_active_one_stays() {
        let addrs = [
            addr("lan", "2001:db8:1000::1", 375, 600),
            addr("lan", "2001:db8:2000::1", 375, 600),
            addr("lan", "fda7:1::1", u32::MAX, u32::MAX),
        ];
        let p = run_plan(&addrs, &["w1"], &State::default(), 100);
        assert_eq!(p.ops.len(), 1, "{:?}", p.ops);
        assert!(
            matches!(&p.ops[0], Op::Deprecate { addr, valid: 600, .. } if addr.to_string() == "2001:db8:2000::1")
        );
        let st: Vec<_> = p
            .rows
            .iter()
            .map(|r| (r.prefix.as_str(), r.state))
            .collect();
        assert!(st.contains(&("2001:db8:1000::/64", "preferred")));
        assert!(st.contains(&("2001:db8:2000::/64", "deprecated")));
        // the static ULA is not ours: untouched and not listed
        assert!(!st.iter().any(|(p, _)| p.starts_with("fda7")));
        assert_eq!(
            p.ops[0].ip_args().join(" "),
            "-6 addr change 2001:db8:2000::1/64 dev lan preferred_lft 0 valid_lft 600 noprefixroute"
        );
    }

    #[test]
    fn failover_moves_the_preferred_prefix_and_failback_restores_it() {
        // w2 active now: w1's address is the one that is deprecated
        let addrs = [
            addr("lan", "2001:db8:1000::1", 375, 600),
            addr("lan", "2001:db8:2000::1", 0, 600),
        ];
        let p = run_plan(&addrs, &["w2"], &State::default(), 100);
        assert_eq!(p.ops.len(), 2);
        assert!(p.ops.iter().any(
            |o| matches!(o, Op::Deprecate { addr, .. } if addr.to_string() == "2001:db8:1000::1")
        ));
        assert!(p.ops.iter().any(|o| matches!(o, Op::Prefer { addr, preferred: 375, .. } if addr.to_string() == "2001:db8:2000::1")));
        // both already right: nothing to do (idempotent)
        let addrs = [
            addr("lan", "2001:db8:1000::1", 0, 600),
            addr("lan", "2001:db8:2000::1", 375, 600),
        ];
        assert!(run_plan(&addrs, &["w2"], &State::default(), 100)
            .ops
            .is_empty());
    }

    #[test]
    fn unknown_active_uplink_changes_nothing() {
        let addrs = [
            addr("lan", "2001:db8:1000::1", 375, 600),
            addr("lan", "2001:db8:2000::1", 0, 600),
        ];
        let p = run_plan(&addrs, &[], &State::default(), 100);
        assert!(
            p.ops.is_empty(),
            "no default route known: leave the LAN alone"
        );
    }

    #[test]
    fn a_lost_prefix_stays_announced_as_deprecated_then_goes() {
        // w1's address vanished (carrier lost); we remember it from 100 s ago
        let st = State {
            prefixes: vec![Remembered {
                dev: "lan".into(),
                prefix: "2001:db8:1000::/64".into(),
                plen: 64,
                wan: "w1".into(),
                last_real: 1000,
                pl: 375,
            }],
        };
        let addrs = [addr("lan", "2001:db8:2000::1", 375, 600)];
        let p = run_plan(&addrs, &["w2"], &st, 1100);
        assert_eq!(p.ops.len(), 1, "{:?}", p.ops);
        match &p.ops[0] {
            Op::Placeholder { addr, valid, .. } => {
                assert_eq!(addr.to_string(), "2001:db8:1000:0:feed::1");
                assert_eq!(*valid, 7100);
            }
            o => panic!("{o:?}"),
        }
        assert!(p
            .rows
            .iter()
            .any(|r| r.state == "withdrawn" && r.remaining == Some(7100)));
        assert_eq!(
            p.state.prefixes.len(),
            2,
            "withdrawn prefix stays remembered"
        );
        // the placeholder is there on the next pass: nothing more to do
        let mut with_ph = addrs.to_vec();
        with_ph.push(LanAddr {
            dev: "lan".into(),
            addr: "2001:db8:1000:0:feed::1".parse().unwrap(),
            plen: 64,
            preferred: 0,
            valid: 7000,
            noprefixroute: true,
        });
        let p2 = run_plan(&with_ph, &["w2"], &p.state, 1200);
        assert!(p2.ops.is_empty(), "{:?}", p2.ops);
        // after the window the placeholder is removed and the prefix forgotten
        let p3 = run_plan(&with_ph, &["w2"], &p.state, 1000 + 7200);
        assert_eq!(p3.ops.len(), 1);
        assert!(
            matches!(&p3.ops[0], Op::Drop { addr, .. } if addr.to_string() == "2001:db8:1000:0:feed::1")
        );
        assert_eq!(p3.state.prefixes.len(), 1);
    }

    #[test]
    fn a_returning_delegation_replaces_the_placeholder() {
        let st = State {
            prefixes: vec![Remembered {
                dev: "lan".into(),
                prefix: "2001:db8:1000::/64".into(),
                plen: 64,
                wan: "w1".into(),
                last_real: 1000,
                pl: 375,
            }],
        };
        let addrs = [
            addr("lan", "2001:db8:1000::1", 375, 600),
            LanAddr {
                dev: "lan".into(),
                addr: "2001:db8:1000:0:feed::1".parse().unwrap(),
                plen: 64,
                preferred: 0,
                valid: 3000,
                noprefixroute: true,
            },
        ];
        let p = run_plan(&addrs, &["w1"], &st, 1500);
        assert_eq!(p.ops.len(), 1, "{:?}", p.ops);
        assert!(
            matches!(&p.ops[0], Op::Drop { addr, .. } if addr.to_string() == "2001:db8:1000:0:feed::1")
        );
        assert!(p
            .rows
            .iter()
            .any(|r| r.prefix == "2001:db8:1000::/64" && r.state == "preferred"));
    }

    #[test]
    fn placeholders_nobody_remembers_are_removed() {
        let addrs = [LanAddr {
            dev: "lan".into(),
            addr: "2001:db8:1000:0:feed::1".parse().unwrap(),
            plen: 64,
            preferred: 0,
            valid: 3000,
            noprefixroute: true,
        }];
        let p = run_plan(&addrs, &["w2"], &State::default(), 1500);
        assert!(matches!(p.ops.as_slice(), [Op::Drop { .. }]));
    }

    fn rt(dev: &str, gw: &str, metric: u32) -> RouteJson {
        RouteJson {
            dst: "default".into(),
            gateway: Some(gw.into()),
            dev: Some(dev.into()),
            metric: Some(metric),
            nexthops: Vec::new(),
        }
    }

    #[test]
    fn only_a_lan_that_can_change_uplinks_stops_leasing_addresses() {
        let d = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // kingscross: one delegating uplink + the Starlink NAT66 fallback
        assert!(switches_uplinks(&d(&["ens18"]), 1, &d(&["wlan0"]), "ens18"));
        // two delegating uplinks
        assert!(switches_uplinks(&d(&["ens18"]), 2, &[], "ens18"));
        // a single uplink: DHCPv6 leases stay
        assert!(!switches_uplinks(&d(&["ens18"]), 1, &[], "ens18"));
        // another LAN that no uplink delegates to
        assert!(!switches_uplinks(
            &d(&["ens18"]),
            2,
            &d(&["wlan0"]),
            "ens20"
        ));
    }

    #[test]
    fn the_ipv4_monitor_decides_the_active_uplink() {
        let m = |v: &[(&str, u32)]| v.iter().map(|(d, r)| (d.to_string(), *r)).collect();
        // kingscross: cable marked down by the monitor, Starlink active
        assert_eq!(
            active_from_ranks(&m(&[("ens19", crate::relay::RANK_DOWN), ("wlan0", 0)])),
            BTreeSet::from(["wlan0".to_string()])
        );
        // primary up: the backup (tier 2) is not active
        assert_eq!(
            active_from_ranks(&m(&[("ens19", 0), ("wlan0", 3)])),
            BTreeSet::from(["ens19".to_string()])
        );
        // one uplink or no group: the monitor does not choose
        assert!(active_from_ranks(&m(&[("ens19", 0)])).is_empty());
        assert!(active_from_ranks(&m(&[])).is_empty());
    }

    #[test]
    fn the_ipv6_default_follows_the_active_uplink_only_when_needed() {
        // the modem keeps the cable link and its advertisements up while the line is dead
        let main = vec![
            rt("ens19", "fe80::21c:73ff:fe00:99", 10),
            rt("wlan0", "fe80::7624:9fff:fe9a:23bb", 1024),
        ];
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        // on the primary: the kernel is left alone
        assert_eq!(v6_default_plan(&set(&["ens19"]), &main), None);
        // failover: Starlink's router becomes the IPv6 default
        let p = v6_default_plan(&set(&["wlan0"]), &main).expect("override");
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].dev.as_deref(), Some("wlan0"));
        assert_eq!(p[0].gateway.as_deref(), Some("fe80::7624:9fff:fe9a:23bb"));
        // the backup is gone (dish packed away): never route IPv6 into it
        assert_eq!(v6_default_plan(&set(&["wlan0"]), &main[..1]), None);
        // nothing known: nothing changes
        assert_eq!(v6_default_plan(&BTreeSet::new(), &main), None);
        // an on-link default without a router is not a next hop to copy
        let onlink = vec![
            RouteJson {
                gateway: None,
                ..rt("wlan0", "", 1)
            },
            main[0].clone(),
        ];
        assert_eq!(v6_default_plan(&set(&["wlan0"]), &onlink), None);
    }

    #[test]
    fn default_route_decides_the_active_uplink() {
        let r = |j: &str| parse_routes(j);
        let main = r(
            r#"[{"dst":"default","gateway":"fe80::1","dev":"ens19","protocol":"ra","metric":10},
                         {"dst":"default","gateway":"fe80::2","dev":"wlan0","protocol":"ra","metric":1024}]"#,
        );
        assert_eq!(active_devs(&[], &main), act(&["ens19"]));
        // the carrier of ens19 is gone: only wlan0 is left
        let main = r(r#"[{"dst":"default","gateway":"fe80::2","dev":"wlan0","metric":1024}]"#);
        assert_eq!(active_devs(&[], &main), act(&["wlan0"]));
        // Patronus' gateway-group table wins over the main table
        let grp =
            r(r#"[{"dst":"default","gateway":"fe80::2","dev":"w2","protocol":"253","metric":1}]"#);
        let main = r(r#"[{"dst":"default","dev":"w1","metric":10}]"#);
        assert_eq!(active_devs(&grp, &main), act(&["w2"]));
        // a multipath default: every next hop is active (load balancing keeps all prefixes preferred)
        let mp = r(
            r#"[{"dst":"default","metric":1,"nexthops":[{"dev":"w1","gateway":"fe80::1"},{"dev":"w2","gateway":"fe80::2"}]}]"#,
        );
        assert_eq!(active_devs(&mp, &[]), act(&["w1", "w2"]));
        assert!(active_devs(&[], &r("[]")).is_empty());
        assert!(active_devs(&[], &r("not json")).is_empty());
    }

    #[test]
    fn ip_json_and_hook_state_are_parsed() {
        let j = r#"[{"ifname":"ens18","addr_info":[
          {"family":"inet6","local":"2601:602:57e:9bb0::1","prefixlen":64,"scope":"global","noprefixroute":true,"dynamic":true,"valid_life_time":50444,"preferred_life_time":50444},
          {"family":"inet6","local":"fda7:54c1:2161::1","prefixlen":64,"scope":"global","valid_life_time":4294967295,"preferred_life_time":4294967295},
          {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link","valid_life_time":4294967295,"preferred_life_time":4294967295},
          {"family":"inet6","local":"2001:db8::5","prefixlen":64,"scope":"global","tentative":true},
          {"family":"inet","local":"10.0.0.1","prefixlen":24,"scope":"global"}]}]"#;
        let v = parse_addrs(j).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].preferred, 50444);
        assert!(v[0].noprefixroute);
        assert_eq!(v[1].valid, u32::MAX);
        let b = parse_blocks("2001:db8:10ff::/56 375 600\nbogus\n2001:db8:2000::/56 0 0\n");
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].pl, 375);
    }

    #[test]
    fn nat66_masquerades_the_lan_ula_behind_the_uplink() {
        let addrs = [
            addr("ens18", "fda7:54c1:2161::1", u32::MAX, u32::MAX),
            addr("wlan0", "fd6c:24e9:65cd:10::1", u32::MAX, u32::MAX),
        ];
        let r = nat_rules(&["wlan0".into()], &addrs, &["ens18".into()], None);
        assert_eq!(r, vec![("wlan0".to_string(), net("fda7:54c1:2161::/64"))]);
        let s = render_nat66(&r);
        assert!(
            s.contains("oifname \"wlan0\" ip6 saddr fda7:54c1:2161::/64 masquerade"),
            "{s}"
        );
        assert!(s.contains("type nat hook postrouting"), "{s}");
        // the uplink's own ULA is not the LAN's: only the LAN device is searched
        assert_eq!(r.len(), 1);
        // no private prefix on the LAN and none configured: nothing to masquerade
        assert!(nat_rules(&["wlan0".into()], &addrs[1..], &["ens18".into()], None).is_empty());
        // an explicit private prefix wins over the one found on the LAN
        let r = nat_rules(
            &["wlan0".into()],
            &addrs,
            &["ens18".into()],
            Some(net("fd00:9::/64")),
        );
        assert_eq!(r[0].1, net("fd00:9::/64"));
        // nothing configured / emptied: the script only removes the table
        assert!(!render_nat66(&[]).contains("chain"));
        assert!(render_nat66(&[]).contains("delete table ip6 patronus_v6nat"));
    }

    #[test]
    fn radvd_prefixes_carry_nominal_lifetimes() {
        let addrs = [
            addr("lan", "2001:db8:1000::1", 50000, 50444),
            addr("lan", "2001:db8:2000::1", 0, 100),
            addr("lan", "2001:db8:3000::1", 300, 400),
            addr("lan", "2001:db8:5000:0:feed::1", 0, 100),
            addr("lan", "fda7:1::1", u32::MAX, u32::MAX),
            addr("other", "2001:db8:4000::1", 5, 6),
        ];
        let mut w1 = wan("w1", "2001:db8:1000::/56");
        w1.blocks[0].pl = 20000;
        w1.blocks[0].vl = 30000;
        let w2 = wan("w2", "2001:db8:2000::/56"); // pl 375, vl 600
        let p = ra_prefixes_from("lan", &addrs, &[w1, w2], 7200);
        assert_eq!(p.len(), 5);
        let g = |s: &str| p.iter().find(|x| x.prefix == s).unwrap().clone();
        // the lease's own timers, not the seconds left: the rendered file is stable between ticks
        let a1 = g("2001:db8:1000::/64");
        assert_eq!((a1.preferred, a1.valid), (20000, 30000));
        // an inactive uplink: preferred 0, the lease's valid time
        let a2 = g("2001:db8:2000::/64");
        assert_eq!((a2.preferred, a2.valid), (0, 600));
        // a prefix outside every block keeps the address lifetimes (capped)
        let a3 = g("2001:db8:3000::/64");
        assert_eq!((a3.preferred, a3.valid), (300, 400));
        let u = g("fda7:1::/64");
        assert_eq!((u.preferred, u.valid), (RA_MAX_PREFERRED, RA_MAX_VALID));
        // a placeholder alone: deprecated, announced for the withdraw window
        let ph = g("2001:db8:5000::/64");
        assert_eq!((ph.preferred, ph.valid), (0, 7200));
    }

    #[test]
    fn only_the_main_radvd_is_signalled() {
        let d = tempfile::tempdir().unwrap();
        let mk = |pid: &str, comm: &str, ppid: &str| {
            let p = d.path().join(pid);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(p.join("stat"), format!("{pid} ({comm}) S {ppid} 0 0 0")).unwrap();
        };
        mk("4000001", "radvd", "1"); // main
        mk("4000002", "radvd", "4000001"); // worker: SIGHUP would kill it
        mk("4000003", "dnsmasq", "1");
        mk("1", "init", "0");
        mk("5000001", "radvd", "1"); // a second, separate radvd (e.g. a lab's)
        assert_eq!(radvd_mains(d.path()), vec![4000001, 5000001]);
    }

    #[test]
    fn settings_are_checked() {
        assert!(check_internal("").is_ok());
        assert!(check_internal("fd00:50::/64").is_ok());
        assert!(
            check_internal("2001:db8::/64").is_err(),
            "a global prefix is not private"
        );
        assert!(check_internal("fd00:50::/56").is_err(), "must be a /64");
        assert!(check_internal("nonsense").is_err());
        assert_eq!(
            SPEC.fields
                .iter()
                .find(|f| f.key == "enabled")
                .unwrap()
                .default,
            "1"
        );
    }
}
