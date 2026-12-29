//! What the automatic updater measures before and after an update (the `Health` of
//! `patronus_config::update_policy`): WAN default route and a ping of its gateway, a DNS lookup
//! through the local resolver, the DHCP server process, the Patronus nft table and its rule count,
//! each configured VPN, and the web page.
//!
//! Rules that keep a measurement honest:
//! * a thing that cannot be measured (tool missing, not configured, nothing listening before the
//!   update) is `None`, never a failure;
//! * a service that listened BEFORE and is gone AFTER is `Some(false)` (that is the regression);
//! * nothing here contacts a host other than the gateway (ping) and the local resolver (which
//!   asks upstream by itself, as it does for every client).
//!
//! Everything goes through the [`Runner`] (fake `ip`/`nft`/`ping` on PATH in the harness) and a
//! root prefix for `/proc` (the unit tests write a fake one).

use crate::autoupdate::{Paths, Runner};
use patronus_config::update_policy::Health;
use patronus_config::ConfigStore;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// The name looked up through the local resolver.
pub const DNS_PROBE_NAME: &str = "www.gentoo.org";
/// The nft table the firewall applier owns.
pub const NFT_TABLE: (&str, &str) = ("inet", "patronus");

/// What the store says should exist (so "not there" can be told from "not configured").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HealthCfg {
    /// An enabled interface has the role `wan`.
    pub wan_expected: bool,
    pub wireguard: Vec<String>,
    pub ipsec: Vec<String>,
    pub https_port: u16,
    pub http_port: u16,
}

impl HealthCfg {
    pub fn plain() -> Self {
        HealthCfg {
            https_port: 443,
            http_port: 80,
            ..Default::default()
        }
    }
}

async fn count(store: &ConfigStore, sql: &'static str) -> i64 {
    let Ok(pool) = store.pool() else { return 0 };
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(pool)
        .await
        .unwrap_or(0)
}

async fn names(store: &ConfigStore, sql: &'static str) -> Vec<String> {
    let Ok(pool) = store.pool() else {
        return vec![];
    };
    sqlx::query_scalar::<_, String>(sql)
        .fetch_all(pool)
        .await
        .unwrap_or_default()
}

/// Read what is configured from the store (every query is best effort: a missing table = nothing).
pub async fn cfg_from_store(store: &ConfigStore) -> HealthCfg {
    let mut c = HealthCfg::plain();
    c.wan_expected = count(
        store,
        "SELECT count(*) FROM interfaces WHERE role='wan' AND enabled=1",
    )
    .await
        > 0;
    c.wireguard = names(
        store,
        "SELECT name FROM wg_interfaces WHERE enabled=1 ORDER BY name",
    )
    .await;
    c.ipsec = names(
        store,
        "SELECT name FROM ipsec_tunnels WHERE enabled=1 ORDER BY name",
    )
    .await;
    let w = patronus_config::webui::resolve(Some(store)).await;
    c.https_port = w.https_port;
    c.http_port = w.http_redirect_port;
    c
}

/// rc 0 = true, 127 (not installed) = cannot be measured, anything else = false.
fn by_rc(rc: i32) -> Option<bool> {
    match rc {
        0 => Some(true),
        127 => None,
        _ => Some(false),
    }
}

/// Gateway of the main-table default route from `ip route show default` text:
/// `Some(Some(ip))` via a gateway, `Some(None)` a route without one (point to point), `None` no route.
pub fn parse_default_route(text: &str) -> Option<Option<String>> {
    for ln in text.lines() {
        let f: Vec<&str> = ln.split_whitespace().collect();
        if f.first() == Some(&"default") {
            let gw = f
                .iter()
                .position(|w| *w == "via")
                .and_then(|i| f.get(i + 1))
                .map(|s| s.to_string());
            return Some(gw);
        }
    }
    None
}

/// Listening sockets from the contents of /proc/net/{tcp,udp}{,6}: (port, local address text).
/// UDP "listening" = a socket bound with no remote (state 07).
pub fn listening_ports(tcp_udp_text: &str) -> Vec<(u16, String)> {
    let mut out = Vec::new();
    for ln in tcp_udp_text.lines().skip(1) {
        let f: Vec<&str> = ln.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let (local, remote, st) = (f[1], f[2], f[3]);
        let is_listen = st == "0A" || (st == "07" && remote.chars().all(|c| c == '0' || c == ':'));
        if !is_listen {
            continue;
        }
        let Some((addr, port)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port, 16) else {
            continue;
        };
        let a = if addr.len() == 8 {
            // /proc prints the IPv4 address as a native-endian u32 (little endian on the machines we run on)
            u32::from_str_radix(addr, 16)
                .map(|n| {
                    let b = n.to_le_bytes();
                    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
                })
                .unwrap_or_default()
        } else if addr.chars().all(|c| c == '0') {
            "::".to_string()
        } else {
            "::1".to_string() // an IPv6 specific address: ask over loopback, good enough to see a listener
        };
        out.push((port, a));
    }
    out
}

fn net_text(paths: &Paths) -> String {
    let mut t = String::new();
    for f in ["tcp", "tcp6", "udp", "udp6"] {
        if let Ok(s) = std::fs::read_to_string(paths.proc.join("net").join(f)) {
            t.push_str(&s);
            t.push('\n');
        }
    }
    t
}

/// The address to ask a resolver that listens on `addr` (wildcard = loopback).
fn ask_addr(addr: &str) -> String {
    match addr {
        "0.0.0.0" => "127.0.0.1".into(),
        "::" => "127.0.0.1".into(),
        a => a.to_string(),
    }
}

/// Did a lookup tool's output carry an answer? Three tools are understood: dig (+short),
/// drill and nslookup. Anything else is not trusted.
pub fn lookup_answered(tool: &str, out: &str) -> bool {
    match tool {
        "dig" => out
            .lines()
            .any(|l| !l.trim().is_empty() && !l.starts_with(';')),
        "drill" => out.contains("rcode: NOERROR") && out.contains("ANSWER SECTION"),
        "nslookup" => {
            out.matches("Address:").count() >= 2
                && !out.contains("NXDOMAIN")
                && !out.contains("SERVFAIL")
        }
        _ => false,
    }
}

fn dns(r: &dyn Runner, paths: &Paths, before: Option<&Health>) -> Option<bool> {
    let listeners = listening_ports(&net_text(paths));
    let Some((_, addr)) = listeners.iter().find(|(p, _)| *p == 53) else {
        // nothing listens: gone since before = a regression; never was there = not configured
        return (before.and_then(|b| b.dns) == Some(true)).then_some(false);
    };
    let at = ask_addr(addr);
    for tool in ["dig", "drill", "nslookup"] {
        let argv: Vec<String> = match tool {
            "dig" => vec![
                "dig".into(),
                "+short".into(),
                "+time=2".into(),
                "+tries=1".into(),
                format!("@{at}"),
                DNS_PROBE_NAME.into(),
            ],
            "drill" => vec!["drill".into(), DNS_PROBE_NAME.into(), format!("@{at}")],
            _ => vec!["nslookup".into(), DNS_PROBE_NAME.into(), at.clone()],
        };
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = r.run(&refs, &Default::default());
        if o.rc == 127 {
            continue;
        }
        return Some(o.rc == 0 && lookup_answered(tool, &o.text));
    }
    // a listener, but no tool to ask it: the listener is all we can say
    Some(true)
}

/// Process names (from /proc/*/comm) that are a DHCP server.
const DHCP_SERVERS: [&str; 4] = ["kea-dhcp4", "dnsmasq", "dhcpd", "udhcpd"];

fn dhcp(paths: &Paths, before: Option<&Health>) -> Option<bool> {
    let mut found = false;
    if let Ok(rd) = std::fs::read_dir(&paths.proc) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if !n.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(c) = std::fs::read_to_string(e.path().join("comm")) {
                if DHCP_SERVERS.contains(&c.trim()) {
                    found = true;
                    break;
                }
            }
        }
    }
    if found {
        Some(true)
    } else {
        (before.and_then(|b| b.dhcp) == Some(true)).then_some(false)
    }
}

/// The number of rules in `nft list table inet patronus` text (plain text: Gentoo's nft is often built
/// without JSON): every line inside a `chain` block except the `type ... hook ...` header.
pub fn count_nft_rules(text: &str) -> u64 {
    let mut n = 0;
    let mut depth = 0i32;
    let mut in_chain = false;
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty() {
            continue;
        }
        let net = t.matches('{').count() as i32 - t.matches('}').count() as i32;
        if depth == 1 && t.ends_with('{') {
            in_chain = t.starts_with("chain ");
        } else if depth == 2
            && in_chain
            && net == 0
            && !t.starts_with("type ")
            && !t.starts_with("policy ")
            && !t.starts_with('#')
        {
            n += 1;
        }
        depth += net;
        if depth < 2 {
            in_chain = false;
        }
    }
    n
}

fn firewall(r: &dyn Runner) -> (Option<bool>, Option<u64>) {
    let o = r.run(&["nft", "list", "tables"], &Default::default());
    if o.rc == 127 {
        return (None, None);
    }
    if o.rc != 0 {
        return (Some(false), None);
    }
    let want = format!("table {} {}", NFT_TABLE.0, NFT_TABLE.1);
    if !o.text.lines().any(|l| l.trim() == want) {
        return (Some(false), Some(0));
    }
    let t = r.run(
        &["nft", "list", "table", NFT_TABLE.0, NFT_TABLE.1],
        &Default::default(),
    );
    let rules = (t.rc == 0).then(|| count_nft_rules(&t.text));
    (Some(true), rules)
}

fn vpn(r: &dyn Runner, cfg: &HealthCfg) -> BTreeMap<String, bool> {
    let mut m = BTreeMap::new();
    for name in &cfg.wireguard {
        let o = r.run(&["ip", "-o", "link", "show", name], &Default::default());
        if o.rc == 127 {
            continue;
        }
        let up = o.rc == 0
            && o.text
                .split('<')
                .nth(1)
                .and_then(|s| s.split('>').next())
                .is_some_and(|flags| flags.split(',').any(|f| f == "UP"));
        m.insert(name.clone(), up);
    }
    if !cfg.ipsec.is_empty() {
        let o = r.run(&["swanctl", "--list-sas"], &Default::default());
        if o.rc != 127 {
            for name in &cfg.ipsec {
                let up = o.rc == 0
                    && o.text
                        .lines()
                        .any(|l| l.starts_with(&format!("{name}:")) && l.contains("ESTABLISHED"));
                m.insert(name.clone(), up);
            }
        }
    }
    m
}

/// A GET of `/` on 127.0.0.1: any 2xx/3xx status line. The plain-HTTP port first (it only
/// redirects), else a TCP connect to the HTTPS port.
fn web(cfg: &HealthCfg, before: Option<&Health>) -> Option<bool> {
    let try_http = |port: u16| -> Option<bool> {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
        s.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .ok()?;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).ok()?;
        let line = String::from_utf8_lossy(&buf[..n]).into_owned();
        let code: u16 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some((200..400).contains(&code))
    };
    let tcp = |port: u16| -> bool {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok()
    };
    if cfg.http_port != 0 {
        if let Some(ok) = try_http(cfg.http_port) {
            return Some(ok);
        }
    }
    if tcp(cfg.https_port) {
        return Some(true);
    }
    (before.and_then(|b| b.web) == Some(true)).then_some(false)
}

/// One look at the machine. `before`: the earlier measurement, so a listener that vanished is a
/// failure and one that never existed is just not there.
pub fn measure(r: &dyn Runner, paths: &Paths, cfg: &HealthCfg, before: Option<&Health>) -> Health {
    // WAN: route + gateway ping
    let route = r.run(
        &["ip", "-4", "route", "show", "default"],
        &Default::default(),
    );
    let wan = if route.rc == 127 {
        None
    } else {
        match parse_default_route(&route.text) {
            None => cfg.wan_expected.then_some(false),
            Some(None) => Some(true),
            Some(Some(gw)) => by_rc(
                r.run(&["ping", "-c", "1", "-W", "2", &gw], &Default::default())
                    .rc,
            ),
        }
    };
    let (fw_loaded, fw_rules) = firewall(r);
    Health {
        wan,
        dns: dns(r, paths, before),
        dhcp: dhcp(paths, before),
        firewall_loaded: fw_loaded,
        firewall_rules: fw_rules,
        vpn: vpn(r, cfg),
        web: web(cfg, before),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_parsing() {
        assert_eq!(
            parse_default_route(
                "default via 192.0.2.1 dev eth0 proto dhcp metric 100\n10.0.0.0/24 dev eth1"
            ),
            Some(Some("192.0.2.1".into()))
        );
        assert_eq!(
            parse_default_route("default dev ppp0 scope link"),
            Some(None)
        );
        assert_eq!(parse_default_route("10.0.0.0/24 dev eth1"), None);
    }

    #[test]
    fn listeners_are_read_from_proc_net() {
        let t = "  sl  local_address rem_address   st\n\
                 0: 0100007F:0035 00000000:0000 0A 00000000:00000000\n\
                 1: 00000000:0050 00000000:0000 0A 0:0\n\
                 2: 0100A8C0:0035 00000000:0000 07 0:0\n\
                 3: 0100A8C0:1234 0101A8C0:0035 01 0:0\n";
        let l = listening_ports(t);
        assert!(l.contains(&(53, "127.0.0.1".into())));
        assert!(l.contains(&(80, "0.0.0.0".into())));
        assert!(l.contains(&(53, "192.168.0.1".into())));
        assert!(!l.iter().any(|(p, _)| *p == 0x1234)); // an established connection is not a listener
    }

    #[test]
    fn lookup_outputs() {
        assert!(lookup_answered("dig", "140.211.166.134\n"));
        assert!(!lookup_answered("dig", ";; connection timed out\n"));
        assert!(!lookup_answered("dig", ""));
        assert!(lookup_answered(
            "drill",
            ";; ->>HEADER<<- opcode: QUERY, rcode: NOERROR, id: 1\n;; ANSWER SECTION:\nwww.gentoo.org. 300 IN A 1.2.3.4\n"
        ));
        assert!(!lookup_answered(
            "drill",
            ";; ->>HEADER<<- opcode: QUERY, rcode: SERVFAIL\n"
        ));
        assert!(lookup_answered(
            "nslookup",
            "Server: 127.0.0.1\nAddress: 127.0.0.1#53\n\nName: x\nAddress: 1.2.3.4\n"
        ));
        assert!(!lookup_answered(
            "nslookup",
            "** server can't find x: NXDOMAIN\nAddress: 127.0.0.1#53\nAddress: 1.1.1.1\n"
        ));
    }

    #[test]
    fn nft_rule_count() {
        let t = "table inet patronus {\n\tset alias_x_v4 {\n\t\ttype ipv4_addr\n\t\telements = { 1.2.3.4 }\n\t}\n\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related accept\n\t\ttcp dport 22 accept\n\t}\n\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tiifname \"eth1\" accept\n\t}\n\n\tchain empty {\n\t}\n}\n";
        assert_eq!(count_nft_rules(t), 3);
        assert_eq!(count_nft_rules(""), 0);
    }

    #[test]
    fn rc_mapping_never_turns_a_missing_tool_into_a_failure() {
        assert_eq!(by_rc(0), Some(true));
        assert_eq!(by_rc(1), Some(false));
        assert_eq!(by_rc(127), None);
    }

    #[test]
    fn web_probe_reads_a_status_line() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 128];
                let _ = s.read(&mut b);
                let _ =
                    s.write_all(b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://x/\r\n\r\n");
            }
        });
        let cfg = HealthCfg {
            http_port: port,
            https_port: 1,
            ..HealthCfg::plain()
        };
        assert_eq!(web(&cfg, None), Some(true));
        h.join().unwrap();
        // nothing listens any more: never seen working = not measurable, seen working = failure
        assert_eq!(web(&cfg, None), None);
        let was = Health {
            web: Some(true),
            ..Default::default()
        };
        assert_eq!(web(&cfg, Some(&was)), Some(false));
    }
}
