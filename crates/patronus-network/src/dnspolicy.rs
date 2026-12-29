//! Per-group DNS filtering (docs/DNS-FILTERING.md "Per-group filtering").
//!
//! A DNS policy (`seg_dns`) chooses which catalog lists apply to the devices it is attached to:
//! `global` (the Filter lists selection), `none` (no filtering at all) or `custom` (named lists).
//! Unbound loads every list once, as one RPZ zone. The zone carries `tags:` naming the policies that
//! use it and every client carries the tag of its policy (`access-control-tag`), so a list shared by
//! three policies costs the memory of one.
//!
//! The client -> policy mapping follows the device: its reserved IPv4, the DHCP lease it holds now and
//! the IPv6 addresses the neighbour table shows for its MAC. [`refresh_map`] keeps the
//! `dnsf_clientmap` table current; the web task calls it every few seconds and, when it changed,
//! re-renders unbound.conf and lets unbound re-read it with `unbound-control reload_keep_cache`
//! (the cache survives, no restart). Clients nobody mapped get the default policy.
//!
//! The plan ([`plan`]) is pure so the tests need no resolver; the lab proof is
//! `ci/netlab/lane-s-dns-groups.sh`.

use crate::dnsfilter::{self, Prepared, Tagging, Zone};
use crate::lan::{self, LanEnv};
use crate::seg_dns::{self, Client, Policy};
use patronus_config::applier::ApplyReport;
use patronus_config::db::PoolWriteExt as _;
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

/// Most addresses the mapper hands to unbound (a /32 or /128 line each).
pub const MAX_MAP: usize = 4096;

/// The unbound tag of a policy.
pub fn tag_of(policy_id: i64) -> String {
    format!("p{policy_id}")
}

/// Loopback address the web UI queries the resolver from to see what a policy does ("test this
/// device"): 127.77.hi.lo of the policy id. Unbound allows all of 127/8.
pub fn probe_ip(policy_id: i64) -> Ipv4Addr {
    let n = (policy_id.clamp(0, 0xFFFF)) as u32;
    Ipv4Addr::new(127, 77, (n >> 8) as u8, (n & 0xFF) as u8)
}

// ---------------------------------------------------------------------------
// the client mapping
// ---------------------------------------------------------------------------

/// An enrolled device as the mapper sees it.
#[derive(Debug, Clone)]
pub struct DeviceRow {
    pub id: i64,
    pub name: String,
    pub mac: Option<String>,
    pub ip4: Option<String>,
    /// its own policy, else its group's (None = the default policy)
    pub policy_id: Option<i64>,
}

/// An address seen on the network with the MAC that holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub mac: String,
    pub ip: IpAddr,
    /// lease | neighbour
    pub source: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MapEntry {
    pub ip: IpAddr,
    pub device_id: i64,
    pub name: String,
    pub mac: String,
    pub policy_id: i64,
    pub source: String,
}

fn useful(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || a.is_link_local())
        }
        IpAddr::V6(a) => {
            let seg = a.segments()[0];
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (seg & 0xffc0) == 0xfe80)
        }
    }
}

/// Which addresses answer with which policy: pure. Only devices with an explicit policy are mapped
/// (the others get the default). A reserved address wins over a lease, a lease over a neighbour
/// entry, when two devices claim one address.
pub fn build_map(devs: &[DeviceRow], seen: &[Seen]) -> Vec<MapEntry> {
    let mut by_ip: BTreeMap<IpAddr, (u8, MapEntry)> = BTreeMap::new();
    let mut put = |rank: u8, e: MapEntry| {
        match by_ip.get(&e.ip) {
            Some((r, _)) if *r <= rank => {}
            _ => {
                by_ip.insert(e.ip, (rank, e));
            }
        };
    };
    for d in devs {
        let Some(pid) = d.policy_id else { continue };
        let mac = d.mac.clone().unwrap_or_default().to_ascii_lowercase();
        if let Some(ip) = d
            .ip4
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            put(
                0,
                MapEntry {
                    ip,
                    device_id: d.id,
                    name: d.name.clone(),
                    mac: mac.clone(),
                    policy_id: pid,
                    source: "reserved".into(),
                },
            );
        }
        if mac.is_empty() {
            continue;
        }
        for s in seen.iter().filter(|s| s.mac.eq_ignore_ascii_case(&mac)) {
            if !useful(&s.ip) {
                continue;
            }
            put(
                if s.source == "lease" { 1 } else { 2 },
                MapEntry {
                    ip: s.ip,
                    device_id: d.id,
                    name: d.name.clone(),
                    mac: mac.clone(),
                    policy_id: pid,
                    source: s.source.into(),
                },
            );
        }
    }
    by_ip.into_values().map(|(_, e)| e).take(MAX_MAP).collect()
}

/// `ip -4|-6 neigh show` -> (address, mac) of entries that resolved.
pub fn parse_neigh(text: &str) -> Vec<(IpAddr, String)> {
    let mut out = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let Some(ip) = f.first().and_then(|a| a.parse::<IpAddr>().ok()) else {
            continue;
        };
        if matches!(f.last().copied(), Some("FAILED" | "INCOMPLETE")) {
            continue;
        }
        if let Some(i) = f.iter().position(|t| *t == "lladdr") {
            if let Some(m) = f.get(i + 1) {
                out.push((ip, m.to_ascii_lowercase()));
            }
        }
    }
    out
}

/// What the network shows right now: active DHCP leases and the neighbour tables.
pub async fn observe(store: &ConfigStore, env: &LanEnv) -> Vec<Seen> {
    let mut out = Vec::new();
    #[cfg(feature = "dhcp")]
    if let Ok(ls) = crate::dhcp::leases(store, env).await {
        for l in ls {
            if l.family == "ipv4" && l.state == "active" {
                if let Ok(ip) = l.ip.parse::<IpAddr>() {
                    out.push(Seen {
                        mac: l.mac.to_ascii_lowercase(),
                        ip,
                        source: "lease",
                    });
                }
            }
        }
    }
    #[cfg(not(feature = "dhcp"))]
    let _ = store;
    if env.check_configs {
        for fam in ["-4", "-6"] {
            if let Ok(o) = std::process::Command::new("ip")
                .args([fam, "neigh", "show"])
                .output()
            {
                for (ip, mac) in parse_neigh(&String::from_utf8_lossy(&o.stdout)) {
                    out.push(Seen {
                        mac,
                        ip,
                        source: "neighbour",
                    });
                }
            }
        }
    }
    out
}

async fn device_rows(store: &ConfigStore) -> Result<Vec<DeviceRow>> {
    let rows = sqlx::query(
        "SELECT d.id, d.name, d.mac, d.ip4, COALESCE(d.dns_policy_id, g.dns_policy_id)
         FROM seg_devices d JOIN seg_groups g ON g.id = d.group_id
         WHERE d.state = 'active' ORDER BY d.id",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(lan::db_err("list devices for the DNS map"))?;
    Ok(rows
        .iter()
        .map(|r| DeviceRow {
            id: r.get(0),
            name: r.get(1),
            mac: r.get(2),
            ip4: r.get(3),
            policy_id: r.get(4),
        })
        .collect())
}

/// Re-learn which address belongs to which device and store it (`dnsf_clientmap`). True when the
/// answer to "which address gets which policy" changed (a different address or policy; `seen_at`
/// alone does not count).
pub async fn refresh_map(store: &ConfigStore, env: &LanEnv) -> Result<bool> {
    let devs = device_rows(store).await?;
    let seen = observe(store, env).await;
    let policies: HashMap<i64, String> = seg_dns::list_policies(store)
        .await?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    let map: Vec<MapEntry> = build_map(&devs, &seen)
        .into_iter()
        .filter(|e| policies.contains_key(&e.policy_id))
        .collect();
    let pool = store.pool()?;
    let old: BTreeSet<(String, i64, i64)> =
        sqlx::query("SELECT ip, policy_id, device_id FROM dnsf_clientmap")
            .fetch_all(pool)
            .await
            .map_err(lan::db_err("read the DNS client map"))?
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
    let new: BTreeSet<(String, i64, i64)> = map
        .iter()
        .map(|e| (e.ip.to_string(), e.policy_id, e.device_id))
        .collect();
    if old == new {
        return Ok(false);
    }
    // count what was answered so far for the policies that answered it
    if !old.is_empty() {
        crate::dnsfilter::flush_counts(store, env).await;
    }
    let t = lan::now();
    let mut tx = pool
        .begin_write()
        .await
        .map_err(lan::db_err("begin DNS map"))?;
    sqlx::query("DELETE FROM dnsf_clientmap")
        .execute(&mut *tx)
        .await
        .map_err(lan::db_err("clear the DNS client map"))?;
    for e in &map {
        sqlx::query(
            "INSERT INTO dnsf_clientmap (ip, device_id, name, mac, policy_id, policy, source, seen_at)
             VALUES (?,?,?,?,?,?,?,?)",
        )
        .bind(e.ip.to_string())
        .bind(e.device_id)
        .bind(&e.name)
        .bind(&e.mac)
        .bind(e.policy_id)
        .bind(policies.get(&e.policy_id).cloned().unwrap_or_default())
        .bind(&e.source)
        .bind(t)
        .execute(&mut *tx)
        .await
        .map_err(lan::db_err("store the DNS client map"))?;
    }
    tx.commit().await.map_err(lan::db_err("commit DNS map"))?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// the plan: which zone carries which tags
// ---------------------------------------------------------------------------

/// A subscribed list as the plan needs it.
#[derive(Debug, Clone)]
pub struct ListInfo {
    pub name: String,
    pub enabled: bool,
}

/// Does `p` filter with list `l`?
pub fn includes(p: &Policy, l: &ListInfo) -> bool {
    match p.lists_mode.as_str() {
        "global" => l.enabled,
        "custom" => p.lists.contains(&l.name),
        _ => false,
    }
}

/// The lists a policy filters with, in catalog order.
pub fn effective_lists(p: &Policy, lists: &[ListInfo]) -> Vec<String> {
    lists
        .iter()
        .filter(|l| includes(p, l))
        .map(|l| l.name.clone())
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    /// false: every in-use policy filters the same way, zones need no tags
    pub active: bool,
    pub tag: BTreeMap<i64, String>,
    /// list name -> tags (a zone without tags is not loaded)
    pub zone_tags: BTreeMap<String, Vec<String>>,
    /// tags of the global allow zone
    pub allow_tags: Vec<String>,
    /// policy id -> domains of its allow rules (a zone of its own, only for that policy)
    pub policy_allow: BTreeMap<i64, Vec<String>>,
    pub nets: Vec<(String, String)>,
    pub clients: Vec<(IpAddr, String)>,
}

/// Pure planning. `in_use` = the default policy plus the policies of mapped clients.
pub fn plan(
    policies: &[Policy],
    allow_rules: &BTreeMap<i64, Vec<String>>,
    default_id: i64,
    lists: &[ListInfo],
    clients: &[Client],
    nets: &[String],
) -> Plan {
    let mut in_use: BTreeSet<i64> = clients.iter().map(|c| c.policy_id).collect();
    in_use.insert(default_id);
    let used: Vec<&Policy> = policies.iter().filter(|p| in_use.contains(&p.id)).collect();
    let plain = used.iter().all(|p| {
        p.lists_mode == "global"
            && p.use_allow
            && allow_rules.get(&p.id).is_none_or(|v| v.is_empty())
    });
    if plain {
        return Plan::default();
    }
    let mut pl = Plan {
        active: true,
        ..Plan::default()
    };
    for p in &used {
        pl.tag.insert(p.id, tag_of(p.id));
        if let Some(d) = allow_rules.get(&p.id).filter(|d| !d.is_empty()) {
            pl.policy_allow.insert(p.id, d.clone());
        }
        if p.use_allow {
            pl.allow_tags.push(tag_of(p.id));
        }
    }
    for l in lists {
        let tags: Vec<String> = used
            .iter()
            .filter(|p| includes(p, l))
            .map(|p| tag_of(p.id))
            .collect();
        if !tags.is_empty() {
            pl.zone_tags.insert(l.name.clone(), tags);
        }
    }
    if let Some(t) = pl.tag.get(&default_id) {
        for n in nets {
            pl.nets.push((n.clone(), t.clone()));
        }
    }
    for c in clients {
        if let Some(t) = pl.tag.get(&c.policy_id) {
            pl.clients.push((c.ip, t.clone()));
        }
    }
    for id in pl.tag.clone().keys() {
        pl.clients.push((IpAddr::V4(probe_ip(*id)), tag_of(*id)));
    }
    pl.clients.sort();
    pl.clients.dedup();
    pl
}

/// Networks unbound serves (`access-control: NET allow`) read back from a rendered conf, plus the
/// loopback ones the router's own lookups come from.
pub fn served_nets(conf: &str) -> Vec<String> {
    conf.lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("access-control:")?.trim();
            let (net, action) = rest.split_once(' ')?;
            (action.trim() == "allow").then(|| net.to_string())
        })
        .collect()
}

async fn list_infos(store: &ConfigStore) -> Result<Vec<ListInfo>> {
    Ok(dnsfilter::list_lists(store)
        .await?
        .into_iter()
        .map(|l| ListInfo {
            name: l.name,
            enabled: l.enabled,
        })
        .collect())
}

async fn allow_rules(
    store: &ConfigStore,
    policies: &[Policy],
) -> Result<BTreeMap<i64, Vec<String>>> {
    let mut m = BTreeMap::new();
    for p in policies {
        let d: Vec<String> = seg_dns::list_rules(store, p.id)
            .await?
            .into_iter()
            .filter(|r| r.action == "allow")
            .map(|r| r.domain)
            .collect();
        if !d.is_empty() {
            m.insert(p.id, d);
        }
    }
    Ok(m)
}

/// Lists the resolver must load for the policies in use that are not enabled globally.
pub async fn extra_lists(store: &ConfigStore) -> BTreeSet<String> {
    let (Ok(policies), Ok(clients), Ok(default)) = (
        seg_dns::list_policies(store).await,
        seg_dns::clients(store).await,
        seg_dns::default_policy(store).await,
    ) else {
        return BTreeSet::new();
    };
    let mut in_use: BTreeSet<i64> = clients.iter().map(|c| c.policy_id).collect();
    in_use.insert(default.id);
    let names: BTreeSet<String> = policies
        .iter()
        .filter(|p| in_use.contains(&p.id) && p.lists_mode == "custom")
        .flat_map(|p| p.lists.iter().cloned())
        .collect();
    // catalog lists a policy names exist as (disabled) rows
    for n in &names {
        let _ = dnsfilter::ensure_list(store, n).await;
    }
    names
}

fn zone_name(policy_id: i64) -> String {
    format!("p{policy_id}-allow.patronus.rpz.")
}

/// Scope the prepared RPZ zones to the policies and tag the clients (no-op when every policy in
/// use filters alike). `conf` is the rendered unbound.conf: its `access-control` lines name the
/// networks that get the default policy.
pub async fn apply_plan(
    store: &ConfigStore,
    env: &LanEnv,
    conf: &str,
    prep: &mut Prepared,
    write: bool,
    rep: &mut ApplyReport,
) -> Result<Plan> {
    let policies = seg_dns::list_policies(store).await?;
    let default = seg_dns::default_policy(store).await?;
    let clients = seg_dns::clients(store).await?;
    let lists = list_infos(store).await?;
    let rules = allow_rules(store, &policies).await?;
    let pl = plan(
        &policies,
        &rules,
        default.id,
        &lists,
        &clients,
        &served_nets(conf),
    );
    if !pl.active {
        return Ok(pl);
    }
    let mut zones: Vec<Zone> = Vec::new();
    for mut z in std::mem::take(&mut prep.zones) {
        let tags = if z.log_name == "allow" {
            pl.allow_tags.clone()
        } else {
            pl.zone_tags.get(&z.log_name).cloned().unwrap_or_default()
        };
        if tags.is_empty() {
            continue; // no policy in use needs it: do not load it
        }
        z.tags = tags;
        zones.push(z);
    }
    // a policy's own allow rules: passthru, only for its clients, ahead of every list
    let mut first: Vec<Zone> = Vec::new();
    for (id, domains) in &pl.policy_allow {
        let name = zone_name(*id);
        let mut z = format!(
            "$ORIGIN {name}\n$TTL 300\n@ IN SOA localhost. root.localhost. 1 3600 600 86400 300\n@ IN NS localhost.\n"
        );
        for d in domains {
            z.push_str(&format!(
                "{d} CNAME rpz-passthru.\n*.{d} CNAME rpz-passthru.\n"
            ));
        }
        let file = env
            .path(dnsfilter::LISTS_DIR)
            .join(format!("policy-{id}-allow.zone"));
        if write {
            match dnsfilter::write_if_changed(&file, &z) {
                Ok(c) => prep.zones_changed |= c,
                Err(e) => rep.warn(format!("DNS policy {id}: cannot write its allow zone: {e}")),
            }
        }
        first.push(Zone {
            name,
            file: file.to_string_lossy().into_owned(),
            log_name: "allow".into(),
            action: String::new(),
            tags: vec![tag_of(*id)],
        });
    }
    first.extend(zones);
    prep.zones = first;
    prep.tagging = Some(Tagging {
        define: pl.tag.values().cloned().collect(),
        nets: pl.nets.clone(),
        clients: pl.clients.clone(),
    });
    Ok(pl)
}

// ---------------------------------------------------------------------------
// why: the decision for one name and one policy
// ---------------------------------------------------------------------------

/// Is `qname` equal to `d` or below it?
fn under(qname: &str, d: &str) -> bool {
    qname == d || qname.ends_with(&format!(".{d}"))
}

/// What a policy does with `qname`, decided from the same data the resolver loads. Returns
/// (verdict, by) where verdict is `allowed` | `blocked` | `override` | `safe-search` | `unfiltered`.
pub async fn decide(
    store: &ConfigStore,
    env: &LanEnv,
    p: &Policy,
    qname: &str,
) -> Result<(&'static str, String)> {
    let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    let rules = seg_dns::list_rules(store, p.id).await?;
    if let Some(r) = rules
        .iter()
        .find(|r| r.action == "allow" && under(&q, &r.domain))
    {
        return Ok((
            "allowed",
            format!("policy {}: allow rule {}", p.name, r.domain),
        ));
    }
    if let Some(r) = rules
        .iter()
        .find(|r| r.action == "override" && under(&q, &r.domain))
    {
        return Ok((
            "override",
            format!("policy {}: override rule {}", p.name, r.domain),
        ));
    }
    if let Some(r) = rules
        .iter()
        .find(|r| r.action == "block" && under(&q, &r.domain))
    {
        return Ok((
            "blocked",
            format!("policy {}: block rule {}", p.name, r.domain),
        ));
    }
    if p.family {
        if let Some((n, t)) = seg_dns::SAFE_SEARCH.iter().find(|(n, _)| under(&q, n)) {
            return Ok((
                "safe-search",
                format!("policy {}: safe search {n} -> {t}", p.name),
            ));
        }
        if seg_dns::DOH_CANARIES.iter().any(|n| under(&q, n)) {
            return Ok(("blocked", format!("policy {}: DoH canary name", p.name)));
        }
    }
    if p.use_allow {
        let allow = dnsfilter::Allow::compile(&dnsfilter::list_allow(store).await?);
        if allow.matches(&q) {
            return Ok(("allowed", "global allow list".into()));
        }
    }
    let infos = list_infos(store).await?;
    let mut extra = p.lists.clone();
    extra.sort();
    for l in dnsfilter::list_lists(store).await? {
        let info = ListInfo {
            name: l.name.clone(),
            enabled: l.enabled,
        };
        if !includes(p, &info) {
            continue;
        }
        let Some(ld) = dnsfilter::load_cached_pub(env, &l) else {
            continue;
        };
        let hit = if l.subdomains || ld.rpz_wild {
            let mut cur = q.as_str();
            loop {
                if ld.names.contains(cur) {
                    break Some(cur.to_string());
                }
                match cur.split_once('.') {
                    Some((_, rest)) if rest.contains('.') => cur = rest,
                    _ => break None,
                }
            }
        } else {
            ld.names.contains(&q).then(|| q.clone())
        };
        if let Some(h) = hit {
            return Ok(("blocked", format!("list {} ({h})", l.name)));
        }
    }
    let _ = infos;
    if p.inherit_global {
        let s = crate::dns::settings(store).await?;
        let g =
            crate::dns::blocked_domains(store, env, &s, false, &mut ApplyReport::default()).await?;
        if let Some(b) = g.iter().find(|b| under(&q, b)) {
            return Ok(("blocked", format!("global block list ({b})")));
        }
    }
    if p.lists_mode == "none" && !p.family && p.blocklist_urls.is_empty() {
        return Ok(("unfiltered", format!("policy {} filters nothing", p.name)));
    }
    Ok(("allowed", "no list of this policy matches".into()))
}

// --- a minimal DNS client for the "test this device" lookup ---

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut b = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for label in name.trim_end_matches('.').split('.') {
        b.push(label.len().min(63) as u8);
        b.extend(label.bytes().take(63));
    }
    b.push(0);
    b.extend([(qtype >> 8) as u8, qtype as u8, 0, 1]);
    b
}

fn read_name(buf: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut out = Vec::new();
    let mut end = None;
    let mut hops = 0;
    loop {
        let len = *buf.get(at)? as usize;
        if len == 0 {
            at += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let p = ((len & 0x3F) << 8) | *buf.get(at + 1)? as usize;
            if end.is_none() {
                end = Some(at + 2);
            }
            at = p;
            hops += 1;
            if hops > 16 {
                return None;
            }
            continue;
        }
        out.push(String::from_utf8_lossy(buf.get(at + 1..at + 1 + len)?).to_string());
        at += 1 + len;
    }
    Some((out.join("."), end.unwrap_or(at)))
}

/// (rcode, answers as "TYPE value") of a DNS response.
pub fn parse_response(buf: &[u8]) -> Option<(u8, Vec<String>)> {
    if buf.len() < 12 {
        return None;
    }
    let rcode = buf[3] & 0x0F;
    let (qd, an) = (
        u16::from_be_bytes([buf[4], buf[5]]) as usize,
        u16::from_be_bytes([buf[6], buf[7]]) as usize,
    );
    let mut at = 12;
    for _ in 0..qd {
        at = read_name(buf, at)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(buf, at)?;
        let t = u16::from_be_bytes([*buf.get(next)?, *buf.get(next + 1)?]);
        let len = u16::from_be_bytes([*buf.get(next + 8)?, *buf.get(next + 9)?]) as usize;
        let d = next + 10;
        let rd = buf.get(d..d + len)?;
        let v = match (t, len) {
            (1, 4) => format!("A {}", Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            (28, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rd);
                format!("AAAA {}", std::net::Ipv6Addr::from(o))
            }
            (5, _) => format!("CNAME {}", read_name(buf, d)?.0),
            _ => format!("TYPE{t}"),
        };
        out.push(v);
        at = d + len;
    }
    Some((rcode, out))
}

/// Ask the local resolver as `policy` would be asked: from the policy's loopback probe address.
pub fn live_lookup(
    policy_id: i64,
    qname: &str,
    qtype: u16,
) -> std::result::Result<(u8, Vec<String>), String> {
    use std::net::UdpSocket;
    let sock =
        UdpSocket::bind((probe_ip(policy_id), 0)).map_err(|e| format!("probe socket: {e}"))?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let id = (lan::now() & 0xFFFF) as u16;
    sock.send_to(&build_query(id, qname, qtype), ("127.0.0.1", 53))
        .map_err(|e| format!("send: {e}"))?;
    let mut buf = [0u8; 1500];
    let n = sock
        .recv(&mut buf)
        .map_err(|e| format!("no answer from the resolver: {e}"))?;
    parse_response(&buf[..n]).ok_or_else(|| "unreadable answer".into())
}

pub fn rcode_name(c: u8) -> &'static str {
    match c {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

/// Target of a "test this device" lookup.
#[derive(Debug, Clone, Default)]
pub struct Target {
    pub device: Option<i64>,
    pub ip: Option<IpAddr>,
    pub policy: Option<i64>,
}

/// The device (or address, or policy), the policy that answers it, how it got it, the decision for
/// `qname` and, when the resolver runs here, the real answer from the policy's probe address.
pub async fn explain(
    store: &ConfigStore,
    env: &LanEnv,
    t: &Target,
    qname: &str,
    qtype: &str,
) -> Result<Value> {
    let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if q.is_empty() || q.len() > 253 || q.contains(char::is_whitespace) || q.contains('/') {
        return Err(lan::invalid("name to look up"));
    }
    let default = seg_dns::default_policy(store).await?;
    let policies = seg_dns::list_policies(store).await?;
    let find = |id: i64| policies.iter().find(|p| p.id == id).cloned();
    let (mut who, mut how, mut addrs): (Value, String, Vec<String>) =
        (Value::Null, String::new(), Vec::new());
    let pol: Policy = if let Some(pid) = t.policy {
        find(pid).ok_or_else(|| Error::Config(format!("DNS policy {pid} not found")))?
    } else if let Some(did) = t.device {
        let r = sqlx::query(
            "SELECT d.name, d.dns_policy_id, g.dns_policy_id, g.name FROM seg_devices d
             JOIN seg_groups g ON g.id = d.group_id WHERE d.id = ?",
        )
        .bind(did)
        .fetch_optional(store.pool()?)
        .await
        .map_err(lan::db_err("read device"))?
        .ok_or_else(|| Error::Config(format!("device {did} not found")))?;
        let (own, grp): (Option<i64>, Option<i64>) = (r.get(1), r.get(2));
        who = json!({"kind": "device", "id": did, "name": r.get::<String, _>(0), "group": r.get::<String, _>(3)});
        how = match (own, grp) {
            (Some(_), _) => "the device's own policy".into(),
            (None, Some(_)) => format!("the policy of group {}", r.get::<String, _>(3)),
            _ => "the default policy (nothing assigned)".into(),
        };
        addrs = seg_dns::clients(store)
            .await?
            .into_iter()
            .filter(|c| c.device_id == did)
            .map(|c| format!("{} ({})", c.ip, c.source))
            .collect();
        find(own.or(grp).unwrap_or(default.id)).unwrap_or(default.clone())
    } else if let Some(ip) = t.ip {
        let c = seg_dns::clients(store)
            .await?
            .into_iter()
            .find(|c| c.ip == ip);
        match c {
            Some(c) => {
                who = json!({"kind": "client", "ip": ip.to_string(), "name": c.name});
                how = format!("mapped to device {} ({})", c.name, c.source);
                find(c.policy_id).unwrap_or(default.clone())
            }
            None => {
                who = json!({"kind": "client", "ip": ip.to_string()});
                how = "unknown client: the default policy".into();
                default.clone()
            }
        }
    } else {
        return Err(lan::invalid("give a device, an address or a policy"));
    };
    let (verdict, by) = decide(store, env, &pol, &q).await?;
    let qt: u16 = match qtype.to_ascii_uppercase().as_str() {
        "AAAA" => 28,
        _ => 1,
    };
    let live = if env.check_configs && env.services.is_running("unbound") {
        match live_lookup(pol.id, &q, qt) {
            Ok((rc, ans)) => json!({"rcode": rcode_name(rc), "answers": ans}),
            Err(e) => json!({"error": e}),
        }
    } else {
        Value::Null
    };
    Ok(json!({
        "name": q,
        "who": who,
        "addresses": addrs,
        "policy": {"id": pol.id, "name": pol.name, "lists_mode": pol.lists_mode},
        "how": how,
        "verdict": verdict,
        "why": by,
        "live": live,
    }))
}

// ---------------------------------------------------------------------------
// overview for the UI / API
// ---------------------------------------------------------------------------

pub async fn overview(store: &ConfigStore, env: &LanEnv, mode: &str) -> Result<Value> {
    let policies = seg_dns::list_policies(store).await?;
    let default = seg_dns::default_policy(store).await?;
    let lists = list_infos(store).await?;
    let day = lan::now() / 86400;
    let hit_rows = sqlx::query(
        "SELECT policy, SUM(CASE WHEN day = ? THEN blocked ELSE 0 END),
                SUM(CASE WHEN day >= ? THEN blocked ELSE 0 END), SUM(blocked)
         FROM dnsf_policy_hits GROUP BY policy",
    )
    .bind(day)
    .bind(day - 6)
    .fetch_all(store.pool()?)
    .await
    .map_err(lan::db_err("read policy counters"))?;
    let hits: HashMap<String, (i64, i64, i64)> = hit_rows
        .iter()
        .map(|r| (r.get::<String, _>(0), (r.get(1), r.get(2), r.get(3))))
        .collect();
    let clients = seg_dns::clients(store).await?;
    let mut ps = Vec::new();
    for p in &policies {
        let h = hits.get(&p.name).copied().unwrap_or((0, 0, 0));
        let groups: Vec<String> =
            sqlx::query_scalar("SELECT name FROM seg_groups WHERE dns_policy_id = ? ORDER BY name")
                .bind(p.id)
                .fetch_all(store.pool()?)
                .await
                .unwrap_or_default();
        let devices: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM seg_devices WHERE dns_policy_id = ? ORDER BY name",
        )
        .bind(p.id)
        .fetch_all(store.pool()?)
        .await
        .unwrap_or_default();
        let mut v = serde_json::to_value(p)?;
        v["effective_lists"] = json!(effective_lists(p, &lists));
        v["groups"] = json!(groups);
        v["devices"] = json!(devices);
        v["is_default"] = json!(p.id == default.id);
        v["clients"] = json!(clients.iter().filter(|c| c.policy_id == p.id).count());
        v["blocked_today"] = json!(h.0);
        v["blocked_7d"] = json!(h.1);
        v["blocked_total"] = json!(h.2);
        ps.push(v);
    }
    let dev_rows = sqlx::query(
        "SELECT d.id, d.name, d.dns_policy_id, g.id, g.name, g.dns_policy_id, d.kind, d.state
         FROM seg_devices d JOIN seg_groups g ON g.id = d.group_id
         WHERE d.state != 'revoked' ORDER BY g.name, d.name",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(lan::db_err("list devices"))?;
    let name_of = |id: Option<i64>| -> Option<String> {
        id.and_then(|i| policies.iter().find(|p| p.id == i).map(|p| p.name.clone()))
    };
    let devices: Vec<Value> = dev_rows
        .iter()
        .map(|r| {
            let (id, own, grp): (i64, Option<i64>, Option<i64>) = (r.get(0), r.get(2), r.get(5));
            let eff = own.or(grp).unwrap_or(default.id);
            json!({
                "id": id, "name": r.get::<String, _>(1), "group_id": r.get::<i64, _>(3),
                "group": r.get::<String, _>(4), "kind": r.get::<String, _>(6), "state": r.get::<String, _>(7),
                "own_policy": own, "group_policy": grp,
                "effective_policy": eff, "effective_name": name_of(Some(eff)),
                "from": if own.is_some() { "device" } else if grp.is_some() { "group" } else { "default" },
                "addresses": clients.iter().filter(|c| c.device_id == id)
                    .map(|c| json!({"ip": c.ip.to_string(), "source": c.source})).collect::<Vec<_>>(),
            })
        })
        .collect();
    let groups: Vec<Value> = sqlx::query("SELECT id, name, dns_policy_id FROM seg_groups ORDER BY name")
        .fetch_all(store.pool()?)
        .await
        .map_err(lan::db_err("list groups"))?
        .iter()
        .map(|r| json!({"id": r.get::<i64, _>(0), "name": r.get::<String, _>(1), "policy": r.get::<Option<i64>, _>(2)}))
        .collect();
    let resolver = mode == "resolver";
    Ok(json!({
        "mode": mode,
        "per_group": resolver && env.has_binary(crate::dns::UNBOUND_BIN),
        "scope_note": if resolver {
            "Per-group filtering is active: every list is loaded once and applies to the policies that use it."
        } else {
            "This router runs the dnsmasq forwarder (router tier): it has one set of block lists and filters for EVERY device. Per-group policies need DNS mode \"resolver\" (Unbound)."
        },
        "default_policy": default.id,
        "policies": ps,
        "devices": devices,
        "groups": groups,
        "lists": lists.iter().map(|l| json!({"name": l.name, "enabled": l.enabled})).collect::<Vec<_>>(),
    }))
}

/// Is any group or device assigned a DNS policy? (On the dnsmasq router tier that cannot be
/// honoured: the applier and the UI say so.)
pub async fn policies_differ(store: &ConfigStore) -> bool {
    let Ok(pool) = store.pool() else {
        return false;
    };
    sqlx::query_scalar::<_, i64>(
        "SELECT (SELECT COUNT(*) FROM seg_groups WHERE dns_policy_id IS NOT NULL)
              + (SELECT COUNT(*) FROM seg_devices WHERE dns_policy_id IS NOT NULL)",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0)
        > 0
}

// ---------------------------------------------------------------------------
// GitOps: kind DnsPolicy
// ---------------------------------------------------------------------------

fn spec_strings(v: &Value, key: &str) -> Result<Option<Vec<String>>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| lan::invalid(format!("DnsPolicy {key}: names are strings")))
            })
            .collect::<Result<Vec<_>>>()
            .map(Some),
        Some(_) => Err(lan::invalid(format!("DnsPolicy {key} must be a list"))),
    }
}

/// `kind: DnsPolicy`: `spec` = `{description, lists_mode, lists: [names], use_allow, family,
/// block_mode, blocklist_urls: [urls], log_queries, rules: [{action, domain, address}], default,
/// groups: [names], devices: [names]}`. `rules`, `groups` and `devices` are authoritative when
/// present: what is not listed is removed from the policy.
pub async fn gitops_upsert(store: &ConfigStore, name: &str, spec: &Value) -> Result<()> {
    let known = [
        "description",
        "lists_mode",
        "lists",
        "use_allow",
        "family",
        "block_mode",
        "blocklist_urls",
        "log_queries",
        "rules",
        "default",
        "groups",
        "devices",
    ];
    if let Some(o) = spec.as_object() {
        if let Some(k) = o.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(lan::invalid(format!(
                "DnsPolicy {name}: unknown field {k:?}"
            )));
        }
    }
    let mut i = seg_dns::PolicyInput {
        name: Some(name.to_string()),
        description: spec
            .get("description")
            .and_then(Value::as_str)
            .map(String::from),
        block_mode: spec
            .get("block_mode")
            .and_then(Value::as_str)
            .map(String::from),
        family: spec.get("family").and_then(Value::as_bool),
        log_queries: spec.get("log_queries").and_then(Value::as_bool),
        use_allow: spec.get("use_allow").and_then(Value::as_bool),
        lists_mode: spec
            .get("lists_mode")
            .and_then(Value::as_str)
            .map(String::from),
        lists: spec_strings(spec, "lists")?,
        ..Default::default()
    };
    if let Some(u) = spec_strings(spec, "blocklist_urls")? {
        i.blocklist_urls = Some(u.join("\n"));
    }
    let existing = seg_dns::list_policies(store)
        .await?
        .into_iter()
        .find(|p| p.name == name);
    let id = match existing {
        Some(p) => {
            seg_dns::update_policy(store, p.id, &i).await?;
            p.id
        }
        None => seg_dns::create_policy(store, &i).await?,
    };
    if let Some(rules) = spec.get("rules").and_then(Value::as_array) {
        for r in seg_dns::list_rules(store, id).await? {
            seg_dns::delete_rule(store, id, r.id).await?;
        }
        for r in rules {
            let ri = seg_dns::RuleInput {
                action: r.get("action").and_then(Value::as_str).unwrap_or("").into(),
                domain: r.get("domain").and_then(Value::as_str).unwrap_or("").into(),
                address: r.get("address").and_then(Value::as_str).map(String::from),
            };
            seg_dns::add_rule(store, id, &ri).await?;
        }
    }
    let pool = store.pool()?;
    for (key, table, kind) in [
        ("groups", "seg_groups", "group"),
        ("devices", "seg_devices", "device"),
    ] {
        let Some(names) = spec_strings(spec, key)? else {
            continue;
        };
        // not listed any more: back to "none assigned"
        let cur: Vec<(i64, String)> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, name FROM {table} WHERE dns_policy_id = ?"
        )))
        .bind(id)
        .fetch_all(pool)
        .await
        .map_err(lan::db_err("read assignments"))?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
        for (uid, n) in &cur {
            if !names.contains(n) {
                seg_dns::assign(store, kind, *uid, None).await?;
            }
        }
        for n in &names {
            let uid: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT id FROM {table} WHERE name = ?"
            )))
            .bind(n)
            .fetch_optional(pool)
            .await
            .map_err(lan::db_err("find the group or device"))?;
            let uid = uid.ok_or_else(|| {
                lan::invalid(format!(
                    "DnsPolicy {name}: no {kind} named {n:?} (declare or enrol it first)"
                ))
            })?;
            seg_dns::assign(store, kind, uid, Some(id)).await?;
        }
    }
    if spec.get("default").and_then(Value::as_bool) == Some(true) {
        seg_dns::set_default_policy(store, id).await?;
    }
    Ok(())
}

/// Removing the file deletes a policy of your own; a built-in one goes back to what it ships as.
pub async fn gitops_delete(store: &ConfigStore, name: &str) -> Result<()> {
    let Some(p) = seg_dns::list_policies(store)
        .await?
        .into_iter()
        .find(|p| p.name == name)
    else {
        return Ok(());
    };
    if p.builtin {
        let shipped = match name {
            "none" => ("none", false, false, Vec::new()),
            "standard" => ("global", true, false, Vec::new()),
            _ => (
                "custom",
                true,
                true,
                vec![
                    "hagezi-pro-plus".to_string(),
                    "hagezi-tif-mini".into(),
                    "phishing-army".into(),
                ],
            ),
        };
        let i = seg_dns::PolicyInput {
            lists_mode: Some(shipped.0.into()),
            use_allow: Some(shipped.1),
            family: Some(shipped.2),
            lists: Some(shipped.3),
            blocklist_urls: Some(String::new()),
            ..Default::default()
        };
        return seg_dns::update_policy(store, p.id, &i).await;
    }
    // detach (a default policy is replaced by standard first)
    if seg_dns::default_policy(store)
        .await
        .is_ok_and(|d| d.id == p.id)
    {
        if let Some(s) = seg_dns::list_policies(store)
            .await?
            .into_iter()
            .find(|x| x.name == "standard")
        {
            seg_dns::set_default_policy(store, s.id).await?;
        }
    }
    seg_dns::delete_policy(store, p.id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(id: i64, name: &str, mode: &str, lists: &[&str], use_allow: bool) -> Policy {
        Policy {
            id,
            name: name.into(),
            description: None,
            block_mode: "nxdomain".into(),
            blocklist_urls: vec![],
            family: false,
            log_queries: false,
            log_retention_days: 7,
            inherit_global: mode == "global",
            lists_mode: mode.into(),
            use_allow,
            builtin: false,
            lists: lists.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn li(name: &str, enabled: bool) -> ListInfo {
        ListInfo {
            name: name.into(),
            enabled,
        }
    }

    fn client(ip: &str, policy_id: i64) -> Client {
        Client {
            device_id: 1,
            name: "d".into(),
            ip: ip.parse().unwrap(),
            policy_id,
            source: "lease".into(),
        }
    }

    #[test]
    fn nothing_is_tagged_while_every_policy_in_use_filters_alike() {
        let ps = [
            pol(1, "none", "none", &[], false),
            pol(2, "standard", "global", &[], true),
        ];
        let p = plan(
            &ps,
            &BTreeMap::new(),
            2,
            &[li("oisd", true)],
            &[client("10.0.0.5", 2)],
            &[],
        );
        assert!(!p.active && p.tag.is_empty() && p.zone_tags.is_empty());
        // a policy nobody uses (not default, no client) does not turn tagging on
        let p = plan(&ps, &BTreeMap::new(), 2, &[li("oisd", true)], &[], &[]);
        assert!(!p.active);
    }

    #[test]
    fn a_shared_list_is_one_zone_with_every_tag_and_none_gets_nothing() {
        let ps = [
            pol(1, "none", "none", &[], false),
            pol(2, "standard", "global", &[], true),
            pol(3, "strict", "custom", &["oisd", "tif"], true),
        ];
        let lists = [li("oisd", true), li("steven", true), li("tif", false)];
        let cl = [
            client("10.0.0.5", 1),
            client("10.0.0.6", 3),
            client("fd00::6", 3),
        ];
        let nets = vec!["10.0.0.0/24".to_string(), "127.0.0.0/8".to_string()];
        let p = plan(&ps, &BTreeMap::new(), 2, &lists, &cl, &nets);
        assert!(p.active);
        // oisd is global AND picked by strict: one zone, two tags (loaded once)
        assert_eq!(p.zone_tags["oisd"], vec!["p2", "p3"]);
        assert_eq!(p.zone_tags["steven"], vec!["p2"]);
        // tif is not enabled globally: only strict carries it
        assert_eq!(p.zone_tags["tif"], vec!["p3"]);
        // nobody gets p1 on any zone: the none policy is never filtered by a list
        assert!(p.zone_tags.values().all(|t| !t.contains(&"p1".to_string())));
        assert_eq!(p.allow_tags, vec!["p2", "p3"]);
        // the served networks answer with the default policy, devices with theirs
        assert!(p.nets.iter().all(|(_, t)| t == "p2") && p.nets.len() == 2);
        assert!(p
            .clients
            .contains(&("10.0.0.5".parse().unwrap(), "p1".into())));
        assert!(p
            .clients
            .contains(&("fd00::6".parse().unwrap(), "p3".into())));
        // every policy in use has a probe address for the "test this device" lookup
        assert!(p.clients.contains(&(IpAddr::V4(probe_ip(1)), "p1".into())));
    }

    #[test]
    fn a_policy_allow_rule_turns_tagging_on_even_for_global_policies() {
        let ps = [pol(2, "standard", "global", &[], true)];
        let mut r = BTreeMap::new();
        r.insert(2, vec!["ok.example".to_string()]);
        let p = plan(&ps, &r, 2, &[li("oisd", true)], &[], &[]);
        assert!(p.active);
        assert_eq!(p.policy_allow[&2], vec!["ok.example"]);
    }

    #[test]
    fn the_map_follows_leases_and_ipv6_neighbours_of_enrolled_devices_only() {
        let devs = vec![
            DeviceRow {
                id: 1,
                name: "kid".into(),
                mac: Some("AA:BB:CC:00:00:01".into()),
                ip4: None,
                policy_id: Some(3),
            },
            DeviceRow {
                id: 2,
                name: "tv".into(),
                mac: Some("aa:bb:cc:00:00:02".into()),
                ip4: Some("10.0.0.20".into()),
                policy_id: Some(1),
            },
            DeviceRow {
                id: 3,
                name: "plain".into(),
                mac: Some("aa:bb:cc:00:00:03".into()),
                ip4: None,
                policy_id: None,
            },
        ];
        let seen = vec![
            Seen {
                mac: "aa:bb:cc:00:00:01".into(),
                ip: "10.0.0.31".parse().unwrap(),
                source: "lease",
            },
            Seen {
                mac: "aa:bb:cc:00:00:01".into(),
                ip: "2001:db8::31".parse().unwrap(),
                source: "neighbour",
            },
            Seen {
                mac: "aa:bb:cc:00:00:01".into(),
                ip: "fe80::1".parse().unwrap(),
                source: "neighbour",
            },
            Seen {
                mac: "aa:bb:cc:00:00:03".into(),
                ip: "10.0.0.33".parse().unwrap(),
                source: "lease",
            },
            Seen {
                mac: "aa:bb:cc:00:00:99".into(),
                ip: "10.0.0.99".parse().unwrap(),
                source: "lease",
            },
        ];
        let m = build_map(&devs, &seen);
        let ips: Vec<String> = m.iter().map(|e| e.ip.to_string()).collect();
        assert_eq!(ips, vec!["10.0.0.20", "10.0.0.31", "2001:db8::31"]);
        assert_eq!(
            m.iter()
                .find(|e| e.ip.to_string() == "10.0.0.31")
                .unwrap()
                .policy_id,
            3
        );
        // the same address moves to the next device when the lease changes hands
        let devs2 = vec![DeviceRow {
            id: 4,
            name: "other".into(),
            mac: Some("aa:bb:cc:00:00:04".into()),
            ip4: None,
            policy_id: Some(1),
        }];
        let seen2 = vec![Seen {
            mac: "aa:bb:cc:00:00:04".into(),
            ip: "10.0.0.31".parse().unwrap(),
            source: "lease",
        }];
        let m2 = build_map(&devs2, &seen2);
        assert_eq!((m2[0].device_id, m2[0].policy_id), (4, 1));
    }

    #[test]
    fn neighbour_lines_parse_and_failed_entries_are_dropped() {
        let t = "fe80::1 dev eth1 lladdr aa:bb:cc:00:00:01 router STALE\n2001:db8::31 dev eth1 lladdr AA:BB:CC:00:00:01 REACHABLE\n2001:db8::40 dev eth1  FAILED\n10.0.0.5 dev eth1 lladdr aa:bb:cc:00:00:05 DELAY\n";
        let v = parse_neigh(t);
        assert_eq!(v.len(), 3);
        assert_eq!(
            v[1],
            ("2001:db8::31".parse().unwrap(), "aa:bb:cc:00:00:01".into())
        );
    }

    #[test]
    fn the_probe_address_is_loopback_and_unique_per_policy() {
        assert_eq!(probe_ip(1).to_string(), "127.77.0.1");
        assert_eq!(probe_ip(258).to_string(), "127.77.1.2");
        assert!(probe_ip(7).is_loopback());
    }

    #[test]
    fn served_networks_are_read_from_the_access_control_lines() {
        let c = "    access-control: 0.0.0.0/0 refuse\n    access-control: 127.0.0.0/8 allow\n    access-control: 10.0.0.0/24 allow\n";
        assert_eq!(served_nets(c), vec!["127.0.0.0/8", "10.0.0.0/24"]);
    }

    #[test]
    fn dns_wire_round_trip_parses_answers_and_rcode() {
        let q = build_query(0x1234, "ads.example.com", 1);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        // a response: question copied, one A answer using a compression pointer
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        let (rc, ans) = parse_response(&r).unwrap();
        assert_eq!((rc, ans), (0, vec!["A 192.0.2.7".to_string()]));
        r[3] = 0x83;
        r[7] = 0;
        assert_eq!(parse_response(&r[..q.len()]).unwrap().0, 3);
    }

    async fn device(s: &ConfigStore, name: &str, mac: &str, ip4: Option<&str>, group: &str) -> i64 {
        sqlx::query(
            "INSERT INTO seg_devices (name, mac, group_id, kind, segment, ip4, state, created_at)
             VALUES (?, ?, (SELECT id FROM seg_groups WHERE name = ?), 'wired', '@lan', ?, 'active', 0)",
        )
        .bind(name)
        .bind(mac)
        .bind(group)
        .bind(ip4)
        .execute(s.pool().unwrap())
        .await
        .unwrap()
        .last_insert_rowid()
    }

    #[tokio::test]
    async fn built_in_policies_ship_and_custom_ones_pick_lists_by_name() {
        let s = crate::lan::testutil::store().await;
        let ps = seg_dns::list_policies(&s).await.unwrap();
        let by = |n: &str| ps.iter().find(|p| p.name == n).unwrap().clone();
        assert!(["none", "standard", "strict"].iter().all(|n| by(n).builtin));
        assert_eq!(
            (by("none").lists_mode.as_str(), by("none").use_allow),
            ("none", false)
        );
        assert_eq!(by("standard").lists_mode, "global");
        assert_eq!(by("strict").lists_mode, "custom");
        assert_eq!(
            by("strict").lists,
            vec!["hagezi-pro-plus", "hagezi-tif-mini", "phishing-army"]
        );
        assert!(by("strict").family);
        assert_eq!(seg_dns::default_policy(&s).await.unwrap().name, "standard");

        // a custom policy names catalog lists: they exist afterwards, switched off globally
        let kids = seg_dns::create_policy(
            &s,
            &seg_dns::PolicyInput {
                name: Some("kids".into()),
                lists_mode: Some("custom".into()),
                lists: Some(vec!["oisd-small".into(), "stevenblack".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let k = seg_dns::get_policy(&s, kids).await.unwrap().unwrap();
        assert_eq!(k.lists, vec!["oisd-small", "stevenblack"]);
        assert!(
            !k.inherit_global,
            "a custom policy does not inherit the global block lists"
        );
        let rows = dnsfilter::list_lists(&s).await.unwrap();
        assert!(rows
            .iter()
            .filter(|l| l.name == "oisd-small" || l.name == "stevenblack")
            .all(|l| !l.enabled));
        assert!(seg_dns::create_policy(
            &s,
            &seg_dns::PolicyInput {
                name: Some("bad".into()),
                lists_mode: Some("custom".into()),
                lists: Some(vec!["no-such-list".into()]),
                ..Default::default()
            }
        )
        .await
        .is_err());
        assert!(seg_dns::create_policy(
            &s,
            &seg_dns::PolicyInput {
                name: Some("bad2".into()),
                lists_mode: Some("some".into()),
                ..Default::default()
            }
        )
        .await
        .is_err());
        // built-ins stay; the default cannot be deleted
        assert!(seg_dns::delete_policy(&s, by("none").id).await.is_err());
        assert!(seg_dns::update_policy(
            &s,
            by("none").id,
            &seg_dns::PolicyInput {
                name: Some("zero".into()),
                ..Default::default()
            }
        )
        .await
        .is_err());
        seg_dns::set_default_policy(&s, kids).await.unwrap();
        assert!(seg_dns::delete_policy(&s, kids).await.is_err());
        seg_dns::set_default_policy(&s, by("standard").id)
            .await
            .unwrap();
        seg_dns::delete_policy(&s, kids).await.unwrap();
        // policies the in-use custom lists need: only for policies in use
        assert!(extra_lists(&s).await.is_empty());
    }

    #[tokio::test]
    async fn the_mapper_stores_changes_once_and_the_unbound_view_follows_the_device() {
        let t = crate::lan::testutil::env(&[]);
        let s = crate::lan::testutil::store().await;
        let ps = seg_dns::list_policies(&s).await.unwrap();
        let id = |n: &str| ps.iter().find(|p| p.name == n).unwrap().id;
        let g = sqlx::query_scalar::<_, i64>("SELECT id FROM seg_groups WHERE name = 'home'")
            .fetch_one(s.pool().unwrap())
            .await
            .unwrap();
        let d = device(&s, "tv", "aa:bb:cc:00:00:07", Some("192.168.50.7"), "home").await;
        let dyn_dev = device(&s, "phone", "aa:bb:cc:00:00:08", None, "home").await;
        // nothing assigned: nothing mapped
        assert!(!refresh_map(&s, &t.env).await.unwrap());
        seg_dns::assign(&s, "group", g, Some(id("none")))
            .await
            .unwrap();
        assert!(refresh_map(&s, &t.env).await.unwrap());
        assert!(
            !refresh_map(&s, &t.env).await.unwrap(),
            "unchanged: nothing to re-read"
        );
        let c = seg_dns::clients(&s).await.unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(
            (c[0].device_id, c[0].policy_id, c[0].source.as_str()),
            (d, id("none"), "reserved")
        );
        // the dynamic device has a learned address (a lease) stored by the mapper
        sqlx::query("INSERT INTO dnsf_clientmap (ip, device_id, name, mac, policy_id, policy, source, seen_at) VALUES ('192.168.50.99', ?, 'phone', 'aa:bb:cc:00:00:08', ?, 'none', 'lease', 0)")
            .bind(dyn_dev).bind(id("none")).execute(s.pool().unwrap()).await.unwrap();
        let ips: Vec<String> = seg_dns::clients(&s)
            .await
            .unwrap()
            .iter()
            .map(|c| c.ip.to_string())
            .collect();
        assert!(ips.contains(&"192.168.50.99".to_string()), "{ips:?}");
        // a device-level policy beats the group's
        seg_dns::assign(&s, "device", d, Some(id("strict")))
            .await
            .unwrap();
        let c = seg_dns::clients(&s).await.unwrap();
        assert_eq!(
            c.iter().find(|c| c.device_id == d).unwrap().policy_id,
            id("strict")
        );
        // the rendering: the none policy's clients get a view without the global block lists
        let mut rep = ApplyReport::default();
        let rs = seg_dns::resolve(&s, &t.env, false, &mut rep).await.unwrap();
        let none = rs.iter().find(|r| r.name == "none").unwrap();
        assert!(none.needs_view() && !none.inherit_global);
        assert!(none.clients.contains(&"192.168.50.99".parse().unwrap()));
        assert!(none.clients.contains(&IpAddr::V4(probe_ip(id("none")))));
        let std = rs.iter().find(|r| r.name == "standard").unwrap();
        assert!(
            std.default && !std.needs_view(),
            "the default policy that only follows the global selection needs no view"
        );
    }

    #[tokio::test]
    async fn a_dnspolicy_resource_creates_assigns_and_removing_it_deletes() {
        let s = crate::lan::testutil::store().await;
        let spec = serde_json::json!({
            "description": "kids", "lists_mode": "custom", "lists": ["oisd-small"], "family": true,
            "rules": [{"action": "block", "domain": "games.example"}, {"action": "allow", "domain": "ok.example"}],
            "groups": ["home"]
        });
        gitops_upsert(&s, "kids", &spec).await.unwrap();
        gitops_upsert(&s, "kids", &spec).await.unwrap(); // idempotent
        let p = seg_dns::list_policies(&s)
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.name == "kids")
            .unwrap();
        assert_eq!(
            (p.lists_mode.as_str(), p.family, p.lists.clone()),
            ("custom", true, vec!["oisd-small".to_string()])
        );
        assert_eq!(seg_dns::list_rules(&s, p.id).await.unwrap().len(), 2);
        let g = seg_dns::assignment(
            &s,
            "group",
            sqlx::query_scalar("SELECT id FROM seg_groups WHERE name='home'")
                .fetch_one(s.pool().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(g, Some(p.id));
        // the lists of the file are authoritative; so are the rules
        gitops_upsert(
            &s,
            "kids",
            &serde_json::json!({"lists_mode": "none", "rules": [], "groups": []}),
        )
        .await
        .unwrap();
        assert_eq!(seg_dns::list_rules(&s, p.id).await.unwrap().len(), 0);
        assert_eq!(
            seg_dns::get_policy(&s, p.id)
                .await
                .unwrap()
                .unwrap()
                .lists_mode,
            "none"
        );
        assert!(
            gitops_upsert(&s, "x", &serde_json::json!({"colour": "blue"}))
                .await
                .is_err()
        );
        assert!(
            gitops_upsert(&s, "y", &serde_json::json!({"groups": ["no-such-group"]}))
                .await
                .is_err()
        );
        gitops_delete(&s, "kids").await.unwrap();
        assert!(seg_dns::list_policies(&s)
            .await
            .unwrap()
            .iter()
            .all(|p| p.name != "kids"));
        // a built-in policy goes back to what it ships as
        gitops_upsert(
            &s,
            "none",
            &serde_json::json!({"lists_mode": "global", "use_allow": true}),
        )
        .await
        .unwrap();
        gitops_delete(&s, "none").await.unwrap();
        let n = seg_dns::list_policies(&s)
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.name == "none")
            .unwrap();
        assert_eq!((n.lists_mode.as_str(), n.use_allow), ("none", false));
    }
}
