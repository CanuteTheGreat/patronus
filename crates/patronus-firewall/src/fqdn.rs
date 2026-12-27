//! FQDN host-alias entries: a host alias may list host names next to
//! addresses, CIDRs and ranges (pfSense "host alias with hostname", OPNsense
//! "host(s) with FQDN").
//!
//! * Names are validated strictly (LDH labels, at least two labels, no
//!   wildcard, no underscore, no non-ASCII) and bounded: at most
//!   [`MAX_NAMES_PER_ALIAS`] per alias, [`MAX_NAMES_TOTAL`] overall and
//!   [`MAX_ADDRS_PER_NAME`] addresses kept per name.
//! * Resolution is a small DNS stub client (UDP, TCP on truncation) that asks
//!   the router's own resolver first: unbound on 127.0.0.1:53, which is what
//!   LAN clients use too, so the alias follows what the clients see
//!   (including local-data and host overrides), shares unbound's cache and
//!   needs no privilege and no external tool (`dig`/`drill`/`getent` give no
//!   TTL or are not installed). `/etc/resolv.conf` servers are the fallback.
//! * A name is looked up again after its smallest answer TTL, clamped to
//!   `[min_secs, max_secs]` (settings, default 60 s .. 1 h); a failed lookup
//!   keeps the last good answer, is retried after `min_secs` and is shown in
//!   the status.
//! * The nft set is replaced with [`crate::aliases::update_sets_script`] (one
//!   transaction, no ruleset reload) by the caller of [`refresh_fqdn`].
//!
//! Table: `firewall_alias_resolved` (lane B migration 0177, NON_CONFIG).

use crate::aliases::{self, Alias};
use patronus_config::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const MAX_NAMES_PER_ALIAS: usize = 64;
pub const MAX_NAMES_TOTAL: usize = 256;
pub const MAX_ADDRS_PER_NAME: usize = 32;

pub const CFG_MIN: &str = "firewall.fqdn.min_secs";
pub const CFG_MAX: &str = "firewall.fqdn.max_secs";
pub const CFG_RESOLVERS: &str = "firewall.fqdn.resolvers";

fn invalid(m: impl Into<String>) -> Error {
    Error::Config(format!("Invalid request: {}", m.into()))
}

/// The last answer for one name of an alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedName {
    pub host: String,
    pub addrs: Vec<String>,
    #[serde(default)]
    pub ttl: Option<u32>,
    #[serde(default)]
    pub last_attempt: Option<i64>,
    /// When `addrs` was last confirmed by a successful lookup.
    #[serde(default)]
    pub last_ok: Option<i64>,
    #[serde(default)]
    pub status: Option<String>,
}

// ---------------------------------------------------------------------
// names
// ---------------------------------------------------------------------

/// Does this alias entry look like a host name (rather than an address,
/// CIDR or range)? Used to route an entry to the name validation and its
/// error message.
pub fn is_hostname(e: &str) -> bool {
    if e.contains('/') || e.contains(':') || aliases::host_entry(e).is_ok() {
        return false;
    }
    e.bytes()
        .any(|b| b.is_ascii_alphabetic() || b == b'*' || b == b'_' || b >= 0x80)
}

/// Validate and normalise (lower case, no trailing dot) a host name.
pub fn check_hostname(e: &str) -> Result<String> {
    let bad = |why: &str| {
        Error::Config(format!(
            "Invalid alias entry {e:?} (host name: {why}; or an address, CIDR or a-b range)"
        ))
    };
    let h = e.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.contains('*') {
        return Err(bad("wildcards are not allowed"));
    }
    if h.is_empty() || h.len() > 253 {
        return Err(bad("1 to 253 characters"));
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return Err(bad("use a full name such as host.example.com"));
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return Err(bad("labels are 1 to 63 characters"));
        }
        if !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(bad("only letters, digits and hyphens"));
        }
        if l.starts_with('-') || l.ends_with('-') {
            return Err(bad("a label cannot start or end with a hyphen"));
        }
    }
    if labels
        .last()
        .is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(bad("the last label cannot be all digits"));
    }
    Ok(h)
}

/// Normalise the host names among `entries` (others untouched), drop
/// duplicate names and enforce the per-alias bound.
pub fn normalize_entries(entries: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut names = 0;
    for e in entries {
        if is_hostname(e) {
            let h = check_hostname(e)?;
            if out.contains(&h) {
                continue;
            }
            names += 1;
            if names > MAX_NAMES_PER_ALIAS {
                return Err(invalid(format!(
                    "at most {MAX_NAMES_PER_ALIAS} host names per alias"
                )));
            }
            out.push(h);
        } else {
            out.push(e.clone());
        }
    }
    Ok(out)
}

/// The host names among `entries`.
pub fn names_of(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| is_hostname(e))
        .filter_map(|e| check_hostname(e).ok())
        .collect()
}

/// Reject a save that would exceed [`MAX_NAMES_TOTAL`] over all aliases.
pub async fn check_total(store: &ConfigStore, alias: &Alias) -> Result<()> {
    let mine = names_of(&alias.entries).len();
    if mine == 0 {
        return Ok(());
    }
    let others: usize = aliases::load_aliases(store)
        .await?
        .iter()
        .filter(|a| a.name != alias.name)
        .map(|a| names_of(&a.entries).len())
        .sum();
    if others + mine > MAX_NAMES_TOTAL {
        return Err(invalid(format!(
            "at most {MAX_NAMES_TOTAL} host names in all aliases together"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------
// settings
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FqdnSettings {
    /// Never look a name up more often than this (TTL floor, also the retry
    /// time after a failure).
    pub min_secs: u64,
    /// Look every name up at least this often (TTL ceiling).
    pub max_secs: u64,
    /// Resolvers to ask, `ip` or `ip:port`; empty = the router's unbound
    /// (127.0.0.1) and then the servers of /etc/resolv.conf.
    #[serde(default)]
    pub resolvers: Vec<String>,
}

impl Default for FqdnSettings {
    fn default() -> Self {
        FqdnSettings {
            min_secs: 60,
            max_secs: 3600,
            resolvers: Vec::new(),
        }
    }
}

fn parse_server(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    s.parse::<SocketAddr>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
}

impl FqdnSettings {
    pub fn validated(mut self) -> Result<Self> {
        if !(10..=3600).contains(&self.min_secs) {
            return Err(invalid("min_secs: 10 to 3600 seconds"));
        }
        if self.max_secs < self.min_secs || self.max_secs > 86_400 {
            return Err(invalid("max_secs: min_secs to 86400 seconds"));
        }
        self.resolvers.retain(|r| !r.trim().is_empty());
        if self.resolvers.len() > 4 {
            return Err(invalid("at most 4 resolvers"));
        }
        for r in &self.resolvers {
            if parse_server(r).is_none() {
                return Err(invalid(format!("resolver {r:?}: use ip or ip:port")));
            }
        }
        Ok(self)
    }

    /// Seconds until the next lookup of a name whose last good answer had `ttl`.
    pub fn next_after(&self, ttl: Option<u32>) -> u64 {
        ttl.map(|t| t as u64)
            .unwrap_or(self.max_secs)
            .clamp(self.min_secs, self.max_secs)
    }
}

pub async fn load_settings(store: &ConfigStore) -> Result<FqdnSettings> {
    let d = FqdnSettings::default();
    let num = |v: Option<String>, def: u64| v.and_then(|v| v.trim().parse().ok()).unwrap_or(def);
    let s = FqdnSettings {
        min_secs: num(store.load_system_config(CFG_MIN).await?, d.min_secs),
        max_secs: num(store.load_system_config(CFG_MAX).await?, d.max_secs),
        resolvers: store
            .load_system_config(CFG_RESOLVERS)
            .await?
            .map(|v| {
                v.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
    };
    // a hand-edited bad value must not stop the resolver: fall back
    Ok(s.clone().validated().unwrap_or(d))
}

pub async fn save_settings(store: &ConfigStore, s: FqdnSettings) -> Result<FqdnSettings> {
    let s = s.validated()?;
    store
        .save_system_config(CFG_MIN, &s.min_secs.to_string())
        .await?;
    store
        .save_system_config(CFG_MAX, &s.max_secs.to_string())
        .await?;
    store
        .save_system_config(CFG_RESOLVERS, &s.resolvers.join(","))
        .await?;
    Ok(s)
}

// ---------------------------------------------------------------------
// DNS wire format
// ---------------------------------------------------------------------

const T_A: u16 = 1;
const T_AAAA: u16 = 28;

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]); // IN
    q
}

#[derive(Debug, PartialEq)]
struct Answer {
    rcode: u8,
    truncated: bool,
    addrs: Vec<IpAddr>,
    ttl: Option<u32>,
}

fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let l = *b.get(p)?;
        if l == 0 {
            return Some(p + 1);
        }
        if l & 0xC0 == 0xC0 {
            b.get(p + 1)?;
            return Some(p + 2);
        }
        if l & 0xC0 != 0 {
            return None;
        }
        p += 1 + l as usize;
    }
}

fn parse_answer(b: &[u8], id: u16, qtype: u16) -> Option<Answer> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id || b[2] & 0x80 == 0 {
        return None;
    }
    let truncated = b[2] & 0x02 != 0;
    let rcode = b[3] & 0x0F;
    let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
    let an = u16::from_be_bytes([b[6], b[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_name(b, p)? + 4;
    }
    let (mut addrs, mut ttl) = (Vec::new(), None::<u32>);
    for _ in 0..an {
        p = skip_name(b, p)?;
        let h = b.get(p..p + 10)?;
        let t = u16::from_be_bytes([h[0], h[1]]);
        let tt = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let rl = u16::from_be_bytes([h[8], h[9]]) as usize;
        let d = b.get(p + 10..p + 10 + rl)?;
        p += 10 + rl;
        if t != qtype {
            continue;
        }
        let ip = match (t, d.len()) {
            (T_A, 4) => IpAddr::from([d[0], d[1], d[2], d[3]]),
            (T_AAAA, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(d);
                IpAddr::from(o)
            }
            _ => continue,
        };
        addrs.push(ip);
        ttl = Some(ttl.map_or(tt, |x| x.min(tt)));
    }
    Some(Answer {
        rcode,
        truncated,
        addrs,
        ttl,
    })
}

fn next_id() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let x = t ^ n.wrapping_mul(0x9E37_79B1) ^ std::process::id().wrapping_mul(0x85EB_CA6B);
    (x ^ (x >> 16)) as u16
}

const TIMEOUT: Duration = Duration::from_secs(2);

async fn ask_udp(
    server: SocketAddr,
    q: &[u8],
    id: u16,
    qtype: u16,
) -> std::result::Result<Answer, String> {
    use tokio::net::UdpSocket;
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let s = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    s.connect(server).await.map_err(|e| e.to_string())?;
    s.send(q).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        let n = tokio::time::timeout_at(deadline, s.recv(&mut buf))
            .await
            .map_err(|_| "timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if let Some(a) = parse_answer(&buf[..n], id, qtype) {
            return Ok(a);
        }
    }
}

async fn ask_tcp(
    server: SocketAddr,
    q: &[u8],
    id: u16,
    qtype: u16,
) -> std::result::Result<Answer, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let r = async {
        let mut s = tokio::net::TcpStream::connect(server).await?;
        let mut m = (q.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(q);
        s.write_all(&m).await?;
        let mut l = [0u8; 2];
        s.read_exact(&mut l).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(l) as usize];
        s.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(TIMEOUT * 2, r)
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    parse_answer(&buf, id, qtype).ok_or_else(|| "unparsable answer".to_string())
}

// ---------------------------------------------------------------------
// resolver
// ---------------------------------------------------------------------

/// One family's result: the addresses (empty = no such records) or why the
/// lookup failed.
pub type FamilyResult = std::result::Result<Vec<IpAddr>, String>;

#[derive(Debug, Clone)]
pub struct Lookup {
    pub v4: FamilyResult,
    pub v6: FamilyResult,
    pub ttl: Option<u32>,
}

/// Where answers come from (the stub client in production, a map in tests).
#[async_trait::async_trait]
pub trait Resolver: Send + Sync {
    async fn lookup(&self, host: &str) -> Lookup;
}

/// UDP/TCP stub resolver over the router's own resolver (see module docs).
pub struct StubResolver {
    pub servers: Vec<SocketAddr>,
}

impl StubResolver {
    /// The configured resolvers, else 127.0.0.1 (unbound) then resolv.conf.
    pub fn from_settings(s: &FqdnSettings) -> Self {
        let mut servers: Vec<SocketAddr> =
            s.resolvers.iter().filter_map(|r| parse_server(r)).collect();
        if servers.is_empty() {
            servers.push(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 53));
            if let Ok(t) = std::fs::read_to_string("/etc/resolv.conf") {
                for l in t.lines() {
                    if let Some(a) = l.trim().strip_prefix("nameserver") {
                        if let Some(sa) = parse_server(a.split('%').next().unwrap_or("")) {
                            if !servers.contains(&sa) {
                                servers.push(sa);
                            }
                        }
                    }
                }
            }
        }
        servers.truncate(4);
        StubResolver { servers }
    }

    async fn family(&self, host: &str, qtype: u16) -> (FamilyResult, Option<u32>) {
        let mut last = "no resolver answered".to_string();
        for &srv in &self.servers {
            let id = next_id();
            let q = build_query(id, host, qtype);
            let mut a = ask_udp(srv, &q, id, qtype).await;
            if matches!(&a, Ok(x) if x.truncated) {
                a = ask_tcp(srv, &q, id, qtype).await;
            }
            match a {
                Ok(a) => match a.rcode {
                    0 | 3 => return (Ok(a.addrs), a.ttl),
                    rc => last = format!("{srv}: resolver answered rcode {rc}"),
                },
                Err(e) => last = format!("{srv}: {e}"),
            }
        }
        (Err(last), None)
    }
}

#[async_trait::async_trait]
impl Resolver for StubResolver {
    async fn lookup(&self, host: &str) -> Lookup {
        let ((v4, t4), (v6, t6)) = tokio::join!(self.family(host, T_A), self.family(host, T_AAAA));
        Lookup {
            v4,
            v6,
            ttl: match (t4, t6) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        }
    }
}

// ---------------------------------------------------------------------
// store
// ---------------------------------------------------------------------

fn db(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Config(patronus_config::db::describe(what, &e))
}

/// Every resolved name, by alias.
pub async fn load_resolved(store: &ConfigStore) -> Result<HashMap<String, Vec<ResolvedName>>> {
    let rows = sqlx::query(
        "SELECT alias, host, addrs, ttl, last_attempt, last_ok, status
         FROM firewall_alias_resolved ORDER BY alias, host",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(db("load resolved names"))?;
    let mut m: HashMap<String, Vec<ResolvedName>> = HashMap::new();
    for r in rows {
        m.entry(r.get::<String, _>(0))
            .or_default()
            .push(ResolvedName {
                host: r.get(1),
                addrs: serde_json::from_str(&r.get::<String, _>(2)).unwrap_or_default(),
                ttl: r.get::<Option<i64>, _>(3).map(|t| t.max(0) as u32),
                last_attempt: r.get(4),
                last_ok: r.get(5),
                status: r.get(6),
            });
    }
    Ok(m)
}

/// Forget the resolved names of `alias` that are no longer among `entries`.
pub async fn prune_resolved(store: &ConfigStore, alias: &str, entries: &[String]) -> Result<()> {
    let keep: BTreeSet<String> = names_of(entries).into_iter().collect();
    let rows = sqlx::query("SELECT host FROM firewall_alias_resolved WHERE alias = ?")
        .bind(alias)
        .fetch_all(store.pool()?)
        .await
        .map_err(db("prune resolved names"))?;
    for r in rows {
        let h: String = r.get(0);
        if !keep.contains(&h) {
            sqlx::query("DELETE FROM firewall_alias_resolved WHERE alias = ? AND host = ?")
                .bind(alias)
                .bind(&h)
                .execute(store.pool()?)
                .await
                .map_err(db("prune resolved names"))?;
        }
    }
    Ok(())
}

async fn save_resolved(store: &ConfigStore, alias: &str, r: &ResolvedName) -> Result<()> {
    sqlx::query(
        "INSERT INTO firewall_alias_resolved (alias, host, addrs, ttl, last_attempt, last_ok, status)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(alias, host) DO UPDATE SET addrs = excluded.addrs, ttl = excluded.ttl,
             last_attempt = excluded.last_attempt, last_ok = excluded.last_ok,
             status = excluded.status",
    )
    .bind(alias)
    .bind(&r.host)
    .bind(serde_json::to_string(&r.addrs).expect("strings serialize"))
    .bind(r.ttl.map(|t| t as i64))
    .bind(r.last_attempt)
    .bind(r.last_ok)
    .bind(&r.status)
    .execute(store.pool()?)
    .await
    .map_err(db("save resolved name"))?;
    Ok(())
}

// ---------------------------------------------------------------------
// refresh
// ---------------------------------------------------------------------

/// What one pass did for one alias.
#[derive(Debug, Clone)]
pub struct FqdnOutcome {
    pub alias: String,
    /// One `host: status` line per name looked up.
    pub lines: Vec<String>,
    pub ok: bool,
    /// The alias (with its new resolved addresses) when the set contents
    /// changed: the caller swaps the live nft set for it.
    pub changed: Option<Alias>,
}

/// Is `r` due for a new lookup at `now`?
pub fn is_due(r: Option<&ResolvedName>, s: &FqdnSettings, now: i64) -> bool {
    let Some(r) = r else { return true };
    let Some(att) = r.last_attempt else {
        return true;
    };
    let failed = r.last_ok.map(|o| o < att).unwrap_or(true);
    let wait = if failed {
        s.min_secs
    } else {
        s.next_after(r.ttl)
    };
    now >= att + wait as i64
}

fn usable(ip: &IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
}

/// Merge one family: a failed lookup keeps the previous addresses of that
/// family, a good one replaces them.
fn merge(old: &[String], want_v4: bool, new: &FamilyResult) -> Vec<String> {
    match new {
        Ok(v) => v
            .iter()
            .filter(|ip| ip.is_ipv4() == want_v4 && usable(ip))
            .map(|ip| ip.to_string())
            .collect(),
        Err(_) => old
            .iter()
            .filter(|a| {
                a.parse::<IpAddr>()
                    .map(|ip| ip.is_ipv4() == want_v4)
                    .unwrap_or(false)
            })
            .cloned()
            .collect(),
    }
}

/// Look up the due names of every alias that has host names (`only` =
/// exactly those aliases, `force` = all their names regardless of TTL),
/// store the answers and report which aliases' set contents changed.
pub async fn refresh_fqdn(
    store: &ConfigStore,
    resolver: &dyn Resolver,
    only: Option<&[String]>,
    now: i64,
    force: bool,
) -> Result<Vec<FqdnOutcome>> {
    let settings = load_settings(store).await?;
    let all = aliases::load_aliases(store).await?;
    let mut cache: HashMap<String, Lookup> = HashMap::new();
    let mut out = Vec::new();
    for a in all.iter().filter(|a| a.source.is_none()) {
        if only.is_some_and(|o| !o.contains(&a.name)) {
            continue;
        }
        let names = names_of(&a.entries);
        if names.is_empty() {
            continue;
        }
        let mut lines = Vec::new();
        let mut ok = true;
        let mut touched = false;
        let mut set_changed = false;
        for h in names {
            let old = a.resolved.iter().find(|r| r.host == h);
            if !force && !is_due(old, &settings, now) {
                continue;
            }
            touched = true;
            if !cache.contains_key(&h) {
                cache.insert(h.clone(), resolver.lookup(&h).await);
            }
            let l = &cache[&h];
            let (old_addrs, old_ok, old_ttl) = old
                .map(|r| (r.addrs.clone(), r.last_ok, r.ttl))
                .unwrap_or_default();
            let both_failed = l.v4.is_err() && l.v6.is_err();
            let mut addrs = merge(&old_addrs, true, &l.v4);
            addrs.extend(merge(&old_addrs, false, &l.v6));
            addrs.sort();
            addrs.dedup();
            let truncated = addrs.len() > MAX_ADDRS_PER_NAME;
            addrs.truncate(MAX_ADDRS_PER_NAME);
            // a lookup counts as an answer only if some family returned an address
            let learned =
                |r: &FamilyResult| r.as_ref().map(|v| v.iter().any(usable)).unwrap_or(false);
            let empty_answer = !both_failed && !learned(&l.v4) && !learned(&l.v6);
            let (good, status) = if both_failed {
                let why = l.v4.as_ref().err().cloned().unwrap_or_default();
                (
                    false,
                    format!(
                        "error: {why} (kept the last good answer, {} addresses)",
                        old_addrs.len()
                    ),
                )
            } else if empty_answer {
                addrs = old_addrs.clone();
                (
                    false,
                    format!(
                        "error: no usable A/AAAA records (kept the last good answer, {} addresses)",
                        old_addrs.len()
                    ),
                )
            } else {
                let part = match (&l.v4, &l.v6) {
                    (Err(e), _) | (_, Err(e)) => {
                        format!("; one family failed ({e}), kept its old addresses")
                    }
                    _ => String::new(),
                };
                (
                    true,
                    format!(
                        "ok: {} addresses{}{part}",
                        addrs.len(),
                        if truncated { " (truncated)" } else { "" }
                    ),
                )
            };
            ok &= good;
            if addrs != old_addrs {
                set_changed = true;
            }
            lines.push(format!("{h}: {status}"));
            let rec = ResolvedName {
                host: h.clone(),
                addrs,
                ttl: if good { l.ttl } else { old_ttl },
                last_attempt: Some(now),
                last_ok: if good { Some(now) } else { old_ok },
                status: Some(status),
            };
            save_resolved(store, &a.name, &rec).await?;
        }
        if !touched {
            continue;
        }
        let changed = if set_changed {
            aliases::get_alias(store, &a.name).await?
        } else {
            None
        };
        out.push(FqdnOutcome {
            alias: a.name.clone(),
            lines,
            ok,
            changed,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_are_strict() {
        for good in [
            "example.com",
            "Example.COM.",
            "a-b.c1.example.org",
            "xn--nxasmq6b.example",
        ] {
            assert!(is_hostname(good), "{good}");
            check_hostname(good).unwrap();
        }
        assert_eq!(check_hostname("Example.COM.").unwrap(), "example.com");
        for bad in [
            "*.example.com",
            "localhost",
            "-a.example.com",
            "a-.example.com",
            "a_b.example.com",
            "a..example.com",
            "exa mple.com",
            "bücher.example",
            "example.123",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}.com", "a.".repeat(130)),
        ] {
            assert!(is_hostname(bad), "{bad}");
            assert!(check_hostname(bad).is_err(), "{bad}");
        }
        // addresses, CIDRs, ranges and typos stay on the old path
        for e in [
            "10.0.0.1",
            "10.0.0.0/8",
            "10.0.0.1-10.0.0.9",
            "2001:db8::1",
            "10.0.0.256",
        ] {
            assert!(!is_hostname(e), "{e}");
        }
    }

    #[test]
    fn name_bound_and_dedupe() {
        let v: Vec<String> = (0..MAX_NAMES_PER_ALIAS + 1)
            .map(|i| format!("h{i}.example.com"))
            .collect();
        assert!(normalize_entries(&v).is_err());
        let n = normalize_entries(&[
            "A.example.com".into(),
            "a.example.com".into(),
            "1.2.3.4".into(),
        ])
        .unwrap();
        assert_eq!(n, vec!["a.example.com", "1.2.3.4"]);
    }

    #[test]
    fn settings_bounds_and_ttl_clamp() {
        let s = FqdnSettings::default();
        assert_eq!(s.next_after(Some(5)), 60);
        assert_eq!(s.next_after(Some(300)), 300);
        assert_eq!(s.next_after(Some(999_999)), 3600);
        assert_eq!(s.next_after(None), 3600);
        assert!(FqdnSettings {
            min_secs: 5,
            ..s.clone()
        }
        .validated()
        .is_err());
        assert!(FqdnSettings {
            max_secs: 30,
            ..s.clone()
        }
        .validated()
        .is_err());
        assert!(FqdnSettings {
            resolvers: vec!["nope".into()],
            ..s.clone()
        }
        .validated()
        .is_err());
        assert!(FqdnSettings {
            resolvers: vec!["127.0.0.1:5353".into(), "::1".into()],
            ..s
        }
        .validated()
        .is_ok());
    }

    #[test]
    fn wire_roundtrip() {
        let q = build_query(0x1234, "a.example.com", T_A);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        // a response: question copied, two A answers with a compressed name
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2;
        for (ip, ttl) in [([192u8, 0, 2, 1], 300u32), ([192, 0, 2, 2], 120)] {
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&[0, 4]);
            r.extend_from_slice(&ip);
        }
        let a = parse_answer(&r, 0x1234, T_A).unwrap();
        assert_eq!(a.rcode, 0);
        assert_eq!(a.ttl, Some(120));
        assert_eq!(a.addrs.len(), 2);
        assert!(parse_answer(&r, 0x9999, T_A).is_none(), "wrong id");
        assert!(
            parse_answer(&r[..20], 0x1234, T_A).is_none(),
            "truncated packet"
        );
    }

    struct Fake(std::sync::Mutex<HashMap<String, Lookup>>);
    #[async_trait::async_trait]
    impl Resolver for Fake {
        async fn lookup(&self, host: &str) -> Lookup {
            self.0.lock().unwrap().get(host).cloned().unwrap_or(Lookup {
                v4: Err("timeout".into()),
                v6: Err("timeout".into()),
                ttl: None,
            })
        }
    }
    fn ok(v4: &[&str], ttl: u32) -> Lookup {
        Lookup {
            v4: Ok(v4.iter().map(|a| a.parse().unwrap()).collect()),
            v6: Ok(vec![]),
            ttl: Some(ttl),
        }
    }

    async fn store() -> ConfigStore {
        ConfigStore::open_in_memory().await.expect("store")
    }

    #[tokio::test]
    async fn resolves_keeps_last_good_and_follows_changes() {
        let s = store().await;
        let a = crate::feeds::build_alias(
            "cam",
            "host",
            vec!["Cam.Example.com".into(), "10.9.0.0/24".into()],
            None,
            None,
        )
        .unwrap();
        aliases::save_alias(&s, &a).await.unwrap();
        let f = Fake(Default::default());
        f.0.lock()
            .unwrap()
            .insert("cam.example.com".into(), ok(&["192.0.2.7"], 300));
        let o = refresh_fqdn(&s, &f, None, 1000, false).await.unwrap();
        assert_eq!(o.len(), 1);
        let ch = o[0].changed.clone().expect("set changed");
        let up = aliases::update_sets_script(&ch).unwrap();
        assert!(
            up.contains("192.0.2.7") && up.contains("10.9.0.0/24"),
            "{up}"
        );
        // not due yet (ttl 300): nothing happens
        assert!(refresh_fqdn(&s, &f, None, 1100, false)
            .await
            .unwrap()
            .is_empty());
        // due, answer changed -> set follows
        f.0.lock()
            .unwrap()
            .insert("cam.example.com".into(), ok(&["192.0.2.8"], 300));
        let o = refresh_fqdn(&s, &f, None, 1400, false).await.unwrap();
        let up = aliases::update_sets_script(o[0].changed.as_ref().unwrap()).unwrap();
        assert!(
            up.contains("192.0.2.8") && !up.contains("192.0.2.7"),
            "{up}"
        );
        // lookup fails: last good answer stays, status says so, retry after min_secs
        f.0.lock().unwrap().clear();
        let o = refresh_fqdn(&s, &f, None, 2000, false).await.unwrap();
        assert!(!o[0].ok && o[0].changed.is_none());
        let a = aliases::get_alias(&s, "cam").await.unwrap().unwrap();
        assert_eq!(a.resolved[0].addrs, vec!["192.0.2.8"]);
        assert_eq!(a.resolved[0].last_ok, Some(1400));
        assert!(a.resolved[0]
            .status
            .as_deref()
            .unwrap()
            .contains("kept the last good"));
        assert!(aliases::update_sets_script(&a)
            .unwrap()
            .contains("192.0.2.8"));
        assert!(refresh_fqdn(&s, &f, None, 2030, false)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            refresh_fqdn(&s, &f, None, 2061, false).await.unwrap().len(),
            1
        );
        // an empty (NXDOMAIN-like) answer also keeps the old set
        f.0.lock()
            .unwrap()
            .insert("cam.example.com".into(), ok(&[], 60));
        let o = refresh_fqdn(&s, &f, None, 3000, false).await.unwrap();
        assert!(!o[0].ok && o[0].changed.is_none());
        // removing the name from the alias drops its resolved row
        let b = crate::feeds::build_alias("cam", "host", vec!["10.9.0.0/24".into()], None, None)
            .unwrap();
        aliases::save_alias(&s, &b).await.unwrap();
        assert!(aliases::get_alias(&s, "cam")
            .await
            .unwrap()
            .unwrap()
            .resolved
            .is_empty());
    }

    #[tokio::test]
    async fn one_family_failing_keeps_that_family_and_addresses_are_bounded() {
        let s = store().await;
        let a =
            crate::feeds::build_alias("two", "host", vec!["dual.example.com".into()], None, None)
                .unwrap();
        aliases::save_alias(&s, &a).await.unwrap();
        let f = Fake(Default::default());
        f.0.lock().unwrap().insert(
            "dual.example.com".into(),
            Lookup {
                v4: Ok(vec!["192.0.2.1".parse().unwrap()]),
                v6: Ok(vec!["2001:db8::1".parse().unwrap(), "::".parse().unwrap()]),
                ttl: Some(60),
            },
        );
        refresh_fqdn(&s, &f, None, 100, false).await.unwrap();
        // AAAA now times out: its old address stays, A follows
        f.0.lock().unwrap().insert(
            "dual.example.com".into(),
            Lookup {
                v4: Ok(vec!["192.0.2.2".parse().unwrap()]),
                v6: Err("timeout".into()),
                ttl: Some(60),
            },
        );
        refresh_fqdn(&s, &f, None, 200, false).await.unwrap();
        let a = aliases::get_alias(&s, "two").await.unwrap().unwrap();
        assert_eq!(a.resolved[0].addrs, vec!["192.0.2.2", "2001:db8::1"]);
        // too many answers are cut
        let many: Vec<IpAddr> = (1..=100u8)
            .map(|i| IpAddr::from([198, 51, 100, i]))
            .collect();
        f.0.lock().unwrap().insert(
            "dual.example.com".into(),
            Lookup {
                v4: Ok(many),
                v6: Ok(vec![]),
                ttl: Some(60),
            },
        );
        refresh_fqdn(&s, &f, None, 400, false).await.unwrap();
        let a = aliases::get_alias(&s, "two").await.unwrap().unwrap();
        assert_eq!(a.resolved[0].addrs.len(), MAX_ADDRS_PER_NAME);
    }

    #[tokio::test]
    async fn total_name_bound() {
        let s = store().await;
        for i in 0..4 {
            let v: Vec<String> = (0..MAX_NAMES_PER_ALIAS)
                .map(|j| format!("h{j}.a{i}.example.com"))
                .collect();
            let a = crate::feeds::build_alias(&format!("g{i}"), "host", v, None, None).unwrap();
            aliases::save_alias(&s, &a).await.unwrap();
        }
        let v: Vec<String> = vec!["one.example.com".into()];
        let a = crate::feeds::build_alias("g9", "host", v, None, None).unwrap();
        assert!(aliases::save_alias(&s, &a).await.is_err());
    }
}

#[cfg(test)]
mod stub_tests {
    use super::*;

    /// A one-shot UDP DNS server: answers A with two records (TTL 90, 30)
    /// and AAAA with NXDOMAIN.
    #[tokio::test]
    async fn stub_resolver_talks_to_a_real_socket() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let q = buf[..n].to_vec();
                let qtype = u16::from_be_bytes([q[n - 4], q[n - 3]]);
                let mut r = q.clone();
                r[2] = 0x81;
                if qtype == T_A {
                    r[3] = 0x80;
                    r[7] = 2;
                    for (ip, ttl) in [([203u8, 0, 113, 5], 90u32), ([203, 0, 113, 6], 30)] {
                        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
                        r.extend_from_slice(&ttl.to_be_bytes());
                        r.extend_from_slice(&[0, 4]);
                        r.extend_from_slice(&ip);
                    }
                } else {
                    r[3] = 0x83; // NXDOMAIN
                }
                let _ = sock.send_to(&r, from).await;
            }
        });
        let r = StubResolver {
            servers: vec![addr],
        };
        let l = r.lookup("x.example.com").await;
        assert_eq!(l.v4.unwrap().len(), 2);
        assert_eq!(l.v6.unwrap().len(), 0);
        assert_eq!(l.ttl, Some(30));
        // nothing listens: both families fail with the reason, no panic
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = StubResolver {
            servers: vec![dead.local_addr().unwrap()],
        };
        let l = r.lookup("x.example.com").await;
        assert!(l.v4.is_err() && l.v6.is_err());
    }
}
