//! Setup self-check: is the box really on the network the way its roles say?
//!
//! One implementation for the boot pass (`patronus apply` verifies and repairs once), `patronus doctor`, the web dashboard and the
//! console (which reads [`STATUS_FILE`]). Every check is a pure function over a snapshot ([`Live`] + [`Inputs`]), so the same logic is
//! unit-tested without a router. All texts are plain words and every suggested command is free of quote characters: they have to be
//! typed on a bare console (see docs/SUPPORT-BUNDLE.md for the shared file formats).
//!
//! Findings (ids are stable, the console and the support bundle match on them):
//! `roles` (cables or roles look swapped), `lan-address` (LAN port has no usable address), `dhcpcd` (dhcpcd.conf layout),
//! `dhcp-server` (a DHCP server listens), `dhcp-firewall` (udp 67/68 may enter), `dns`, `firewall`, `web`.

use crate::linkstate::{Cmd, SystemCmd};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Machine-readable result of the last verify (tmpfs: gone after a reboot, rewritten by every boot pass and `patronus doctor`).
pub const STATUS_FILE: &str = "/run/patronus/setup-status.json";
/// Event kind of the notification pipeline (`system_events`) for setup problems.
pub const EVENT_KIND: &str = "setup_check";

/// One IPv4 address of a port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addr {
    pub cidr: String,
    pub ip: Ipv4Addr,
    /// Leased (finite lifetime / flag `dynamic`): an address a DHCP client holds, not one somebody configured.
    pub dynamic: bool,
}

impl Addr {
    pub fn link_local(&self) -> bool {
        self.ip.is_link_local()
    }
}

/// Everything the console shows per port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub name: String,
    /// wan / lan / other role name, empty = none.
    pub role: String,
    /// `None` = unknown (virtual port, no carrier file).
    pub link: Option<bool>,
    pub speed_mbps: Option<u32>,
    pub duplex: String,
    pub mac: String,
    pub addrs: Vec<Addr>,
}

impl Port {
    /// A leased, non link-local IPv4 address: the port is talking to an upstream DHCP server.
    pub fn upstream_lease(&self) -> Option<&Addr> {
        self.addrs.iter().find(|a| a.dynamic && !a.link_local())
    }
    /// Addresses that count (not link-local, not loopback).
    pub fn usable_addrs(&self) -> impl Iterator<Item = &Addr> {
        self.addrs
            .iter()
            .filter(|a| !a.link_local() && !a.ip.is_loopback() && !a.ip.is_unspecified())
    }
    pub fn has_usable_addr(&self) -> bool {
        self.usable_addrs().next().is_some()
    }
    pub fn has_link_local(&self) -> bool {
        self.addrs.iter().any(Addr::link_local)
    }
    /// Text for the console: `up 1000 Mb/s full` / `down`.
    pub fn link_text(&self) -> String {
        match (self.link, self.speed_mbps) {
            (Some(true), Some(s)) => format!("up {s} Mb/s {}", self.duplex).trim().to_string(),
            (Some(true), None) => "up".into(),
            (Some(false), _) => "down".into(),
            (None, _) => "unknown".into(),
        }
    }
    /// Text for the console: the address, or the plain words for none / link-local.
    pub fn addr_text(&self) -> String {
        if let Some(a) = self.usable_addrs().next() {
            return a.cidr.clone();
        }
        if self.has_link_local() {
            return "no address (only a self-assigned one)".into();
        }
        "no address".into()
    }
}

/// What the store says (roles, how each port is addressed, where DHCP pools are).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inputs {
    pub lans: Vec<String>,
    pub wans: Vec<String>,
    /// Ports whose address comes from a DHCP client on purpose (store mode dhcp).
    pub dhcp_client_ports: Vec<String>,
    /// LAN ports Patronus addresses itself (static).
    pub static_ports: Vec<String>,
    /// Interfaces with an enabled DHCP pool.
    pub pool_ifaces: Vec<String>,
    /// Content of the system dhcpcd.conf (empty when there is none).
    pub dhcpcd_conf: String,
    /// The system dhcpcd manager is running (a port it does not deny gets its DHCP client).
    pub dhcpcd_present: bool,
    /// DNS service is enabled.
    pub dns_on: bool,
}

/// What the machine says right now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Live {
    pub ports: Vec<Port>,
    /// Local IPv4 bindings from ss, including an optional %device.
    pub dhcp_bindings: Vec<String>,
    /// Some process has port 53 open (udp or tcp).
    pub port53: bool,
    /// Listening tcp ports.
    pub tcp_listen: Vec<u16>,
    /// `nft list ruleset` text (empty when nft failed).
    pub nft: String,
    pub forwarding: bool,
    /// (port, server) pairs: a DHCP server other than ours answered a DISCOVER on that port.
    pub foreign_dhcp: Vec<(String, Ipv4Addr)>,
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub ok: bool,
    pub title: String,
    /// What is wrong (empty when ok).
    pub detail: String,
    /// The exact fix, no quote characters (empty when ok).
    pub fix: String,
    /// `patronus doctor --repair` / the next boot pass can fix this by itself.
    pub repairable: bool,
}

impl Finding {
    fn pass(id: &str, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ok: true,
            title: title.into(),
            detail: String::new(),
            fix: String::new(),
            repairable: false,
        }
    }
    fn fail(
        id: &str,
        title: impl Into<String>,
        detail: impl Into<String>,
        fix: impl Into<String>,
        repairable: bool,
    ) -> Self {
        Self {
            id: id.into(),
            ok: false,
            title: title.into(),
            detail: detail.into(),
            fix: fix.into(),
            repairable,
        }
    }
}

/// The whole result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub ts: i64,
    pub ports: Vec<Port>,
    pub findings: Vec<Finding>,
    /// Ports where a foreign DHCP server answered (probe of the last verify; the web UI cannot probe, it reads this).
    #[serde(default)]
    pub upstream_seen: Vec<(String, Ipv4Addr)>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.findings.iter().all(|f| f.ok)
    }
    pub fn failed(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| !f.ok)
    }
    pub fn get(&self, id: &str) -> Option<&Finding> {
        self.findings.iter().find(|f| f.id == id)
    }
    /// The roles finding is failing: cables or roles look swapped.
    pub fn swapped(&self) -> bool {
        self.get("roles").is_some_and(|f| !f.ok)
    }
    /// Findings the boot pass can try to repair.
    pub fn repairable(&self) -> bool {
        self.failed().any(|f| f.repairable)
    }
    /// Plain console text, one block per failed item; nothing when all is well.
    pub fn console_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for f in self.failed() {
            out.push(format!("{}: {}", f.title, f.detail));
            if !f.fix.is_empty() {
                out.push(format!("  Fix: {}", f.fix));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// parsing
// ---------------------------------------------------------------------------

/// `ip -4 -o addr show` lines -> (device, address).
pub fn parse_addrs(text: &str) -> Vec<(String, Addr)> {
    let mut out = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let Some(p) = f.iter().position(|w| *w == "inet") else {
            continue;
        };
        let (Some(dev), Some(cidr)) = (f.get(1), f.get(p + 1)) else {
            continue;
        };
        let dev = dev.trim_end_matches(':').to_string();
        let Some(ip) = cidr
            .split('/')
            .next()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        // a configured address lives forever; a lease has a finite valid_lft (or the dynamic flag)
        let forever = l.contains("valid_lft forever");
        let dynamic = f.contains(&"dynamic") || (l.contains("valid_lft") && !forever);
        out.push((
            dev,
            Addr {
                cidr: (*cidr).to_string(),
                ip,
                dynamic,
            },
        ));
    }
    out
}

/// Listening sockets in `/proc/net/udp` or `/proc/net/tcp` style text: local ports.
pub fn proc_ports(text: &str, tcp: bool) -> Vec<u16> {
    let mut out = Vec::new();
    for l in text.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        if tcp && f[3] != "0A" {
            continue; // only LISTEN
        }
        if let Some(p) = f[1]
            .rsplit(':')
            .next()
            .and_then(|h| u16::from_str_radix(h, 16).ok())
        {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

/// Ports that are worth showing: every NIC with a device behind it (physical or virtual-hardware), plus every port that has a role.
pub async fn read_ports(roles: &[(String, String)], cmd: &dyn Cmd) -> Vec<Port> {
    let addr_text = cmd
        .run("ip", &crate::linkstate::argv(&["-4", "-o", "addr", "show"]))
        .await
        .unwrap_or_default();
    let addrs = parse_addrs(&addr_text);
    let mut names: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            let dev = std::path::Path::new("/sys/class/net")
                .join(&n)
                .join("device");
            if n != "lo" && (dev.exists() || roles.iter().any(|(r, _)| *r == n)) {
                names.push(n);
            }
        }
    }
    for (n, _) in roles {
        if !names.contains(n) && std::path::Path::new("/sys/class/net").join(n).exists() {
            names.push(n.clone());
        }
    }
    names.sort();
    names
        .into_iter()
        .map(|n| {
            let base = format!("/sys/class/net/{n}");
            let carrier = read_trim(&format!("{base}/carrier")).map(|c| c == "1");
            let speed = read_trim(&format!("{base}/speed"))
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|s| *s > 0)
                .map(|s| s as u32);
            Port {
                role: roles
                    .iter()
                    .find(|(r, _)| *r == n)
                    .map(|(_, role)| role.clone())
                    .unwrap_or_default(),
                link: carrier,
                speed_mbps: if carrier == Some(true) { speed } else { None },
                duplex: read_trim(&format!("{base}/duplex")).unwrap_or_default(),
                mac: read_trim(&format!("{base}/address")).unwrap_or_default(),
                addrs: addrs
                    .iter()
                    .filter(|(d, _)| *d == n)
                    .map(|(_, a)| a.clone())
                    .collect(),
                name: n,
            }
        })
        .collect()
}

async fn dhcp_bindings(inp: &Inputs) -> Vec<String> {
    if inp.pool_ifaces.is_empty() {
        return Vec::new();
    }
    // /proc/net/udp loses SO_BINDTODEVICE. A server bound to the WAN
    // or just one LAN must not mask a missing listener on another LAN.
    let text = SystemCmd
        .run(
            "ss",
            &crate::linkstate::argv(&["-H", "-4", "-lun", "sport", "=", ":67"]),
        )
        .await
        .unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            line.split_whitespace()
                .nth(3)?
                .strip_suffix(":67")
                .map(str::to_owned)
        })
        .collect()
}

fn serves_port(binding: &str, dev: &str, ports: &[Port]) -> bool {
    let (ip, bound) = binding.split_once('%').unwrap_or((binding, dev));
    bound == dev
        && (ip == "*"
            || ip == "0.0.0.0"
            || ports
                .iter()
                .any(|p| p.name == dev && p.addrs.iter().any(|a| Some(a.ip) == ip.parse().ok())))
}

fn wan_unavailable(inp: &Inputs, ports: &[Port]) -> bool {
    inp.wans.iter().all(|w| {
        ports
            .iter()
            .find(|p| &p.name == w)
            .is_none_or(|p| p.link == Some(false) || !p.has_usable_addr())
    })
}

/// Boot needs active discovery only when it can establish a swap. Doctor
/// also looks for competing servers with a healthy WAN.
async fn read_live(roles: &[(String, String)], inp: &Inputs, boot: bool) -> Live {
    let cmd = SystemCmd;
    let ports = read_ports(roles, &cmd).await;
    let udp = std::fs::read_to_string("/proc/net/udp").unwrap_or_default();
    let tcp = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let tcp6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    let udp_ports = proc_ports(&udp, false);
    let mut tcp_listen = proc_ports(&tcp, true);
    for p in proc_ports(&tcp6, true) {
        if !tcp_listen.contains(&p) {
            tcp_listen.push(p);
        }
    }
    let nft = tokio::process::Command::new("nft")
        .args(["list", "ruleset"])
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    // is an upstream DHCP server on the LAN port? (our own addresses are not "upstream")
    let ours: Vec<Ipv4Addr> = ports
        .iter()
        .flat_map(|p| p.addrs.iter().map(|a| a.ip))
        .collect();
    let mut foreign_dhcp = Vec::new();
    let discover = !boot || wan_unavailable(inp, &ports);
    for p in ports.iter().filter(|p| {
        discover
            && inp.lans.contains(&p.name)
            && !inp.dhcp_client_ports.contains(&p.name)
            && p.link != Some(false)
    }) {
        let (dev, mac, ours) = (p.name.clone(), p.mac.clone(), ours.clone());
        let hit = tokio::task::spawn_blocking(move || {
            probe_dhcp(&dev, &mac, &ours, std::time::Duration::from_secs(5)).map(|s| (dev, s))
        })
        .await
        .ok()
        .flatten();
        foreign_dhcp.extend(hit);
    }
    Live {
        foreign_dhcp,
        ports,
        dhcp_bindings: dhcp_bindings(inp).await,
        port53: udp_ports.contains(&53) || tcp_listen.contains(&53),
        tcp_listen,
        nft,
        forwarding: read_trim("/proc/sys/net/ipv4/ip_forward").as_deref() == Some("1"),
    }
}

// ---------------------------------------------------------------------------
// DHCP probe
// ---------------------------------------------------------------------------

/// A DHCPDISCOVER (broadcast flag set, parameter request list: mask, router).
pub fn build_discover(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // flags: broadcast
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, 1, 55, 2, 1, 3, 255]);
    p
}

/// The server identifier (option 54, else siaddr) of a DHCPOFFER with this xid.
pub fn parse_offer(p: &[u8], xid: u32) -> Option<Ipv4Addr> {
    if p.len() < 241
        || p[0] != 2
        || p[4..8] != xid.to_be_bytes()
        || p[236..240] != [99, 130, 83, 99]
    {
        return None;
    }
    let (mut i, mut kind, mut sid) = (240, 0u8, None);
    while i < p.len() {
        match p[i] {
            0 => i += 1,
            255 => break,
            t => {
                let l = *p.get(i + 1)? as usize;
                let v = p.get(i + 2..i + 2 + l)?;
                if t == 53 && l == 1 {
                    kind = v[0];
                }
                if t == 54 && l == 4 {
                    sid = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
                }
                i += 2 + l;
            }
        }
    }
    if kind != 2 {
        return None;
    }
    sid.or_else(|| {
        let s = Ipv4Addr::new(p[20], p[21], p[22], p[23]);
        (!s.is_unspecified()).then_some(s)
    })
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = s
        .split(':')
        .filter_map(|h| u8::from_str_radix(h, 16).ok())
        .collect();
    <[u8; 6]>::try_from(v).ok()
}

fn ip_checksum(h: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in h.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 + UDP (68 -> 67, source 0.0.0.0, destination 255.255.255.255) around a DHCP payload, like a client without an address sends it.
pub fn frame_discover(payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut f = vec![0u8; 20];
    f[0] = 0x45;
    f[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    f[6] = 0x40; // don't fragment
    f[8] = 64;
    f[9] = 17;
    f[16..20].copy_from_slice(&[255, 255, 255, 255]);
    let c = ip_checksum(&f);
    f[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&68u16.to_be_bytes());
    f.extend_from_slice(&67u16.to_be_bytes());
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]); // UDP checksum 0 = none
    f.extend_from_slice(payload);
    f
}

/// The DHCP payload of an IPv4 packet that is UDP to port 68.
pub fn udp68_payload(p: &[u8]) -> Option<&[u8]> {
    if p.len() < 28 || p[0] >> 4 != 4 || p[9] != 17 {
        return None;
    }
    let ihl = usize::from(p[0] & 15) * 4;
    let u = p.get(ihl..ihl + 8)?;
    (u16::from_be_bytes([u[2], u[3]]) == 68).then(|| &p[ihl + 8..])
}

/// Ask for an address on `dev` and return the first server that is not `ours`. Blocking; call from `spawn_blocking`. Needs root.
/// Raw packet socket on purpose: a client without an address sends from 0.0.0.0, and the offer of a server on another subnet (the
/// swapped-cable case) would be dropped by reverse-path filtering and by the firewall before a UDP socket could see it.
pub fn probe_dhcp(
    dev: &str,
    mac: &str,
    ours: &[Ipv4Addr],
    wait: std::time::Duration,
) -> Option<Ipv4Addr> {
    struct Fd(i32);
    impl Drop for Fd {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let mac = parse_mac(mac)?;
    let cdev = std::ffi::CString::new(dev).ok()?;
    let ifindex = unsafe { libc::if_nametoindex(cdev.as_ptr()) };
    if ifindex == 0 {
        return None;
    }
    let proto = i32::from((libc::ETH_P_IP as u16).to_be());
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, proto) };
    if fd < 0 {
        eprintln!(
            "dhcp probe on {dev}: socket: {}",
            std::io::Error::last_os_error()
        );
        return None;
    }
    let fd = Fd(fd);
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    sll.sll_ifindex = ifindex as i32;
    let sz = std::mem::size_of::<libc::sockaddr_ll>() as u32;
    if unsafe { libc::bind(fd.0, &sll as *const _ as *const libc::sockaddr, sz) } < 0 {
        eprintln!(
            "dhcp probe on {dev}: bind: {}",
            std::io::Error::last_os_error()
        );
        return None;
    }
    let mut dst = sll;
    dst.sll_halen = 6;
    dst.sll_addr[..6].copy_from_slice(&[0xff; 6]);
    let xid = (chrono_now() as u32) ^ std::process::id().rotate_left(16);
    let frame = frame_discover(&build_discover(mac, xid));
    let end = std::time::Instant::now() + wait;
    let mut next_send = std::time::Instant::now();
    let mut buf = [0u8; 2048];
    while std::time::Instant::now() < end {
        if std::time::Instant::now() >= next_send {
            let r = unsafe {
                libc::sendto(
                    fd.0,
                    frame.as_ptr().cast(),
                    frame.len(),
                    0,
                    &dst as *const _ as *const libc::sockaddr,
                    sz,
                )
            };
            if r < 0 {
                eprintln!(
                    "dhcp probe on {dev}: send: {}",
                    std::io::Error::last_os_error()
                );
            }
            next_send = std::time::Instant::now() + std::time::Duration::from_millis(1200);
        }
        let mut pfd = libc::pollfd {
            fd: fd.0,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, 300) } <= 0 {
            continue;
        }
        let n = unsafe { libc::recv(fd.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            continue;
        }
        if let Some(sid) = udp68_payload(&buf[..n as usize]).and_then(|d| parse_offer(d, xid)) {
            if !ours.contains(&sid) {
                return Some(sid);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// dhcpcd.conf layout
// ---------------------------------------------------------------------------

/// Problems of a system dhcpcd.conf for ports Patronus addresses itself (`owned`): `noipv4ll` and `denyinterfaces` are only honoured in the
/// global part (before the first `interface`/`ssid`/`profile`/`arping` line).
pub fn dhcpcd_layout_problems(conf: &str, owned: &[String]) -> Vec<String> {
    let mut global_ll = false;
    let mut global_deny: Vec<String> = Vec::new();
    let mut misplaced = false;
    let mut in_scope = false;
    for l in conf.lines() {
        let t = l.trim();
        if t.starts_with('#') {
            continue;
        }
        let first = t.split_whitespace().next().unwrap_or("");
        if matches!(first, "interface" | "ssid" | "profile" | "arping") {
            in_scope = true;
            continue;
        }
        if first == "noipv4ll" && !in_scope {
            global_ll = true;
        }
        if first == "denyinterfaces" {
            if in_scope {
                misplaced = true;
            } else {
                global_deny.extend(t.split_whitespace().skip(1).map(str::to_string));
            }
        }
    }
    let mut out = Vec::new();
    if owned.is_empty() {
        return out;
    }
    if !global_ll {
        out.push("there is no global noipv4ll line, so dhcpcd can still give a port a self-assigned address".to_string());
    }
    let missing: Vec<&str> = owned
        .iter()
        .filter(|o| {
            !global_deny
                .iter()
                .any(|d| d == *o || (d.ends_with('*') && o.starts_with(d.trim_end_matches('*'))))
        })
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        out.push(format!(
            "the global part does not keep dhcpcd away from {}",
            missing.join(" ")
        ));
    }
    // a leftover ignored line is harmless once the global part does the job: only report it while it is all that is there
    if misplaced && !out.is_empty() {
        out.push(
            "a denyinterfaces line sits after an interface line, where dhcpcd ignores it"
                .to_string(),
        );
    }
    out
}

// ---------------------------------------------------------------------------
// the checks
// ---------------------------------------------------------------------------

/// Cables or roles look swapped: the LAN-role port holds a lease from an upstream DHCP server (and the WAN-role port is down or has
/// no address). Never swaps by itself: a router that silently changes roles is worse than one that says so.
pub fn check_roles(inp: &Inputs, live: &Live) -> Finding {
    let port = |n: &str| live.ports.iter().find(|p| p.name == n);
    for lan in &inp.lans {
        if inp.dhcp_client_ports.contains(lan) {
            continue; // the operator made this port a DHCP client on purpose
        }
        let Some(p) = port(lan) else { continue };
        let Some(lease) = p.upstream_lease() else {
            continue;
        };
        let wan = inp
            .wans
            .first()
            .map(String::as_str)
            .unwrap_or("the WAN port");
        let wan_state = inp
            .wans
            .iter()
            .filter_map(|w| port(w))
            .map(|w| {
                if w.link == Some(false) {
                    format!("{} has no cable link", w.name)
                } else if !w.has_usable_addr() {
                    format!("{} has no address", w.name)
                } else {
                    format!("{} has {}", w.name, w.addr_text())
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Finding::fail(
            "roles",
            "Cables or roles look swapped",
            format!(
                "The LAN port {lan} received the address {} from an upstream DHCP server{}",
                lease.cidr,
                if wan_state.is_empty() {
                    String::new()
                } else {
                    format!(" while {wan_state}")
                }
            ),
            format!(
                "Swap the two network cables so the internet cable is in {wan} and your own network is in {lan}, then run: patronus doctor. If the cables are right, change the roles instead: console menu, option 1"
            ),
            false,
        );
    }
    // no lease on the LAN port (Patronus owns its address), but an upstream DHCP server answers there while the WAN side is dead
    for (lan, server) in &live.foreign_dhcp {
        if !inp.lans.contains(lan) || inp.dhcp_client_ports.contains(lan) {
            continue;
        }
        if wan_unavailable(inp, &live.ports) {
            let wan = inp
                .wans
                .first()
                .map(String::as_str)
                .unwrap_or("the WAN port");
            return Finding::fail(
                "roles",
                "Cables or roles look swapped",
                format!("An upstream DHCP server ({server}) answers on the LAN port {lan}, and the WAN port {wan} has no upstream"),
                format!(
                    "Swap the two network cables so the internet cable is in {wan} and your own network is in {lan}, then run: patronus doctor. If the cables are right, change the roles instead: console menu, option 1"
                ),
                false,
            );
        }
    }
    Finding::pass("roles", "WAN and LAN roles match what the ports see")
}

/// Another DHCP server answers on the LAN while the WAN side is fine: two servers on one LAN hand out clashing addresses.
pub fn check_dhcp_conflict(inp: &Inputs, live: &Live) -> Finding {
    let swapped = check_roles(inp, live);
    for (lan, server) in &live.foreign_dhcp {
        if swapped.ok && inp.lans.contains(lan) && !inp.dhcp_client_ports.contains(lan) {
            return Finding::fail(
                "lan-dhcp-conflict",
                "Another DHCP server is on the LAN",
                format!("The device at {server} answers DHCP requests on the LAN port {lan}; two servers hand out clashing addresses"),
                format!("Switch off DHCP on the device at {server}, or unplug it from the LAN port {lan}, then run: patronus doctor"),
                false,
            );
        }
    }
    Finding::pass("lan-dhcp-conflict", "No other DHCP server on the LAN")
}

/// The LAN port has a usable address that Patronus owns (never a self-assigned one).
pub fn check_lan_address(inp: &Inputs, live: &Live) -> Finding {
    if inp.lans.is_empty() {
        return Finding::fail(
            "lan-address",
            "No LAN port",
            "No port has the LAN role",
            "Run: patronus apply  or pick the roles in console menu option 1",
            false,
        );
    }
    for lan in &inp.lans {
        let Some(p) = live.ports.iter().find(|p| &p.name == lan) else {
            return Finding::fail(
                "lan-address",
                "LAN port missing",
                format!("The LAN port {lan} does not exist on this machine (network card names can change)"),
                "Run: patronus nic-identity status  and pick the roles again in console menu option 1",
                false,
            );
        };
        if inp.dhcp_client_ports.contains(lan) {
            continue;
        }
        if p.has_link_local() || !p.has_usable_addr() {
            return Finding::fail(
                "lan-address",
                "LAN has no address",
                format!("The LAN port {lan} has {}", p.addr_text()),
                "Run: patronus doctor --repair",
                true,
            );
        }
    }
    Finding::pass("lan-address", "LAN port has an address")
}

pub fn check_dhcpcd(inp: &Inputs) -> Finding {
    if inp.dhcpcd_conf.is_empty() || inp.static_ports.is_empty() {
        return Finding::pass("dhcpcd", "dhcpcd.conf does not fight the LAN address");
    }
    let p = dhcpcd_layout_problems(&inp.dhcpcd_conf, &inp.static_ports);
    if p.is_empty() {
        Finding::pass("dhcpcd", "dhcpcd.conf keeps dhcpcd away from the LAN port")
    } else {
        Finding::fail(
            "dhcpcd",
            "dhcpcd.conf layout is wrong",
            p.join("; "),
            "Run: patronus doctor --repair",
            true,
        )
    }
}

pub fn check_dhcp_server(inp: &Inputs, live: &Live) -> Finding {
    if inp.pool_ifaces.is_empty() {
        return Finding::pass("dhcp-server", "No DHCP pool is configured");
    }
    let missing: Vec<_> = inp
        .pool_ifaces
        .iter()
        .filter(|dev| {
            dev.starts_with('@')
                || !live
                    .dhcp_bindings
                    .iter()
                    .any(|b| serves_port(b, dev, &live.ports))
        })
        .cloned()
        .collect();
    if missing.is_empty() {
        Finding::pass("dhcp-server", "DHCP server is listening")
    } else {
        Finding::fail(
            "dhcp-server",
            "DHCP server is not running",
            format!(
                "A DHCP pool exists for {} but nothing listens on udp port 67, so LAN clients get no address",
                missing.join(" ")
            ),
            "Run: patronus doctor --repair",
            true,
        )
    }
}

/// Firewall input for DHCP: an accept rule for udp 67 (or 67-68), or the blanket "LAN may reach the firewall itself" accept for a LAN port
/// (`iifname "lan0" accept`, the default rule), which lets the DHCP request in too.
pub fn nft_allows_dhcp(nft: &str, devices: &[String]) -> bool {
    devices.iter().all(|dev| {
        let mut input = false;
        nft.lines().any(|line| {
            let line = line.trim();
            if line.starts_with("chain ") {
                input = line == "chain input {";
            } else if line == "}" {
                input = false;
            } else if line.contains("hook input ") {
                input = true;
            }
            let rule = line.split(" comment ").next().unwrap_or_default();
            if !input || !rule.ends_with(" accept") {
                return false;
            }
            let bound = rule.split_once("iifname ").map(|(_, tail)| tail);
            if let Some(tail) = bound {
                let names = tail
                    .strip_prefix('{')
                    .and_then(|s| s.split_once('}').map(|(names, _)| names))
                    .unwrap_or_else(|| tail.split_whitespace().next().unwrap_or_default());
                if !names
                    .split(',')
                    .any(|name| name.trim().trim_matches('"') == dev)
                {
                    return false;
                }
            }
            if let Some((_, ports)) = rule.split_once("udp dport ") {
                let ports = ports.split('}').next().unwrap_or_default();
                return ports
                    .split([',', ' ', '{'])
                    .any(|p| matches!(p, "67" | "67-68"));
            }
            // The default LAN rule accepts all traffic from this device.
            bound.is_some()
                && rule.starts_with("iifname ")
                && ![
                    "dport",
                    "saddr",
                    "daddr",
                    "ct state",
                    "meta ",
                    " tcp ",
                    " udp ",
                    " icmp",
                    "ip protocol",
                    "ip6 ",
                ]
                .iter()
                .any(|s| rule.contains(s))
        })
    })
}

pub fn check_dhcp_firewall(inp: &Inputs, live: &Live) -> Finding {
    if inp.pool_ifaces.is_empty() {
        return Finding::pass("dhcp-firewall", "No DHCP pool, nothing to allow");
    }
    if live.nft.is_empty() {
        return Finding::fail(
            "dhcp-firewall",
            "Firewall rules are not loaded",
            "nft shows no ruleset",
            "Run: patronus doctor --repair",
            true,
        );
    }
    if nft_allows_dhcp(&live.nft, &inp.pool_ifaces) {
        Finding::pass("dhcp-firewall", "Firewall lets DHCP requests in")
    } else {
        Finding::fail(
            "dhcp-firewall",
            "Firewall blocks DHCP",
            "No input rule accepts udp ports 67 and 68 from the LAN, so LAN clients cannot ask for an address",
            "In the web UI open Firewall and add a rule that accepts udp ports 67 and 68 arriving on the LAN port, then run: patronus doctor",
            false,
        )
    }
}

pub fn check_dns(inp: &Inputs, live: &Live) -> Finding {
    if !inp.dns_on {
        return Finding::pass("dns", "DNS service is not enabled");
    }
    if live.port53 {
        Finding::pass("dns", "DNS is answering on port 53")
    } else {
        Finding::fail(
            "dns",
            "DNS is not running",
            "DNS is enabled but nothing listens on port 53",
            "Run: patronus doctor --repair",
            true,
        )
    }
}

pub fn check_firewall(live: &Live) -> Finding {
    if live.nft.is_empty() {
        return Finding::fail(
            "firewall",
            "Firewall rules are not loaded",
            "nft shows no ruleset",
            "Run: patronus firewall apply",
            true,
        );
    }
    if !live.nft.contains("table inet patronus") && !live.nft.contains("patronus") {
        return Finding::fail(
            "firewall",
            "Patronus firewall table is missing",
            "The loaded ruleset is not the Patronus one",
            "Run: patronus firewall apply",
            true,
        );
    }
    Finding::pass("firewall", "Firewall rules are loaded")
}

pub fn check_web(live: &Live) -> Finding {
    let https = live.tcp_listen.contains(&443);
    let http = live.tcp_listen.contains(&80);
    if https && http {
        Finding::pass("web", "Web UI listens on ports 443 and 80")
    } else {
        let mut missing = Vec::new();
        if !https {
            missing.push("443");
        }
        if !http {
            missing.push("80");
        }
        Finding::fail(
            "web",
            "Web UI is not listening",
            format!("Nothing listens on port {}", missing.join(" and ")),
            "Run: rc-service patronus-web restart  (systemd: systemctl restart patronus-web)",
            false,
        )
    }
}

/// All checks over one snapshot.
pub fn evaluate(inp: &Inputs, live: &Live) -> Report {
    Report {
        ts: chrono_now(),
        ports: live.ports.clone(),
        upstream_seen: live.foreign_dhcp.clone(),
        findings: vec![
            check_roles(inp, live),
            check_dhcp_conflict(inp, live),
            check_lan_address(inp, live),
            check_dhcpcd(inp),
            check_dhcp_server(inp, live),
            check_dhcp_firewall(inp, live),
            check_dns(inp, live),
            check_firewall(live),
            check_web(live),
        ],
    }
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Text of the report for a terminal: one PASS or FAIL line per item with the fix under it. No quote characters anywhere.
pub fn render_text(r: &Report) -> String {
    let mut s = String::from("Ports\n");
    for p in &r.ports {
        s.push_str(&format!(
            "  {:<10} {:<5} {:<22} {:<18} {}\n",
            p.name,
            if p.role.is_empty() { "-" } else { &p.role },
            p.link_text(),
            p.mac,
            p.addr_text()
        ));
    }
    s.push_str("\nChecks\n");
    for f in &r.findings {
        if f.ok {
            s.push_str(&format!("  PASS  {}\n", f.title));
        } else {
            s.push_str(&format!("  FAIL  {}\n        {}\n", f.title, f.detail));
            if !f.fix.is_empty() {
                s.push_str(&format!("        Fix: {}\n", f.fix));
            }
        }
    }
    s
}

/// Write [`STATUS_FILE`] (atomic, world-readable: the console and the web UI read it).
pub fn write_status(r: &Report) {
    write_status_to(std::path::Path::new(STATUS_FILE), r);
}

pub fn write_status_to(path: &std::path::Path, r: &Report) {
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(j) = serde_json::to_string_pretty(r) {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, j).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

/// Add a row to `system_events` unless the same one was written in the last hour (a boot loop must not flood the channels).
pub async fn record_event(
    store: &patronus_config::ConfigStore,
    subject: &str,
    severity: &str,
    detail: &str,
) -> Result<bool, String> {
    let pool = store.pool().map_err(|e| e.to_string())?;
    let now = chrono_now();
    let dup: Option<(i64,)> = sqlx::query_as(
        "SELECT id FROM system_events WHERE kind = ? AND subject = ? AND detail = ? AND ts > ? LIMIT 1",
    )
    .bind(EVENT_KIND)
    .bind(subject)
    .bind(detail)
    .bind(now - 3600)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    if dup.is_some() {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO system_events (ts, kind, subject, severity, detail) VALUES (?,?,?,?,?)",
    )
    .bind(now)
    .bind(EVENT_KIND)
    .bind(subject)
    .bind(severity)
    .bind(detail)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(true)
}

/// Read what the store says. `static_ports` are LAN/other ports Patronus addresses itself.
pub async fn read_inputs(store: &patronus_config::ConfigStore) -> Inputs {
    let roles = store.interface_roles().await.unwrap_or_default();
    let cfg = crate::netconf::NetConfig::load(store).await.ok();
    let named = |role: &str| -> Vec<String> {
        roles
            .iter()
            .filter(|(_, r)| r == role)
            .map(|(n, _)| n.clone())
            .collect()
    };
    let lans = named("lan");
    let wans = named("wan");
    let mut dhcp_client_ports = Vec::new();
    let mut static_ports = Vec::new();
    if let Some(c) = &cfg {
        for i in &c.interfaces {
            match i.ipv4_mode {
                crate::netconf::V4Mode::Dhcp => dhcp_client_ports.push(i.name.clone()),
                crate::netconf::V4Mode::Static => static_ports.push(i.name.clone()),
                _ => {}
            }
        }
    }
    static_ports.retain(|n| lans.contains(n));
    #[cfg(feature = "dhcp")]
    let pool_ifaces: Vec<String> = {
        // Match the applier: a role may cover several devices, but the
        // pool belongs to the one with the matching subnet.
        let pools = crate::dhcp::list_pools(store).await.unwrap_or_default();
        let mut devices = Vec::new();
        if pools.iter().any(|p| p.enabled) {
            let addrs = crate::lan::LanEnv::system().addrs().unwrap_or_default();
            let resolved = crate::dhcp::resolve_pools(store, &addrs, &mut Default::default())
                .await
                .unwrap_or_default();
            for pool in pools.iter().filter(|p| p.enabled) {
                let dev = resolved
                    .iter()
                    .find(|r| r.pool.id == pool.id)
                    .map_or(&pool.interface, |r| &r.dev);
                devices.push(dev.clone());
            }
            devices.sort();
            devices.dedup();
        }
        devices
    };
    #[cfg(not(feature = "dhcp"))]
    let pool_ifaces: Vec<String> = Vec::new();
    let conf_file = store
        .load_system_config(crate::system_dhcpcd::CONF_KEY)
        .await
        .ok()
        .flatten()
        .filter(|c| c.starts_with('/'))
        .unwrap_or_else(|| crate::system_dhcpcd::DEFAULT_CONF.to_string());
    let dhcpcd_conf = std::fs::read_to_string(conf_file).unwrap_or_default();
    #[cfg(feature = "dns")]
    let dns_on = crate::dns::dns_enabled(store, &crate::lan::LanEnv::system())
        .await
        .unwrap_or(false);
    #[cfg(not(feature = "dns"))]
    let dns_on = false;
    Inputs {
        lans,
        wans,
        dhcp_client_ports,
        static_ports,
        pool_ifaces,
        dhcpcd_present: crate::system_dhcpcd::manager_running(std::path::Path::new(
            crate::system_dhcpcd::DEFAULT_RUN_DIR,
        )),
        dhcpcd_conf,
        dns_on,
    }
}

/// What an unprivileged process (the web UI) can see: ports, addresses, udp listeners; no nft. Checks roles, LAN address, dhcpcd.conf
/// layout and the DHCP server only.
pub async fn inspect_quick(store: &patronus_config::ConfigStore) -> Report {
    let inp = read_inputs(store).await;
    let roles = store.interface_roles().await.unwrap_or_default();
    let ports = read_ports(&roles, &SystemCmd).await;
    // the web user cannot probe: take the last verify's probe result (this boot only, at most 6 hours old, root wrote it)
    let seen = std::fs::read_to_string(STATUS_FILE)
        .ok()
        .and_then(|t| serde_json::from_str::<Report>(&t).ok())
        .filter(|r| chrono_now() - r.ts < 6 * 3600)
        .map(|r| r.upstream_seen)
        .unwrap_or_default();
    let live = Live {
        ports: ports.clone(),
        dhcp_bindings: dhcp_bindings(&inp).await,
        foreign_dhcp: seen.clone(),
        ..Default::default()
    };
    Report {
        ts: chrono_now(),
        ports,
        upstream_seen: seen,
        findings: vec![
            check_roles(&inp, &live),
            check_dhcp_conflict(&inp, &live),
            check_lan_address(&inp, &live),
            check_dhcpcd(&inp),
            check_dhcp_server(&inp, &live),
        ],
    }
}

/// Snapshot + checks.
pub async fn inspect(store: &patronus_config::ConfigStore) -> Report {
    inspect_with_mode(store, false).await
}

pub async fn inspect_boot(store: &patronus_config::ConfigStore) -> Report {
    inspect_with_mode(store, true).await
}

async fn inspect_with_mode(store: &patronus_config::ConfigStore, boot: bool) -> Report {
    let inp = read_inputs(store).await;
    let roles = store.interface_roles().await.unwrap_or_default();
    let live = read_live(&roles, &inp, boot).await;
    let mut report = evaluate(&inp, &live);
    if boot && !wan_unavailable(&inp, &live.ports) {
        // Never publish a PASS for discovery we skipped.
        report.findings.retain(|f| f.id != "lan-dhcp-conflict");
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(cidr: &str, dynamic: bool) -> Addr {
        Addr {
            cidr: cidr.into(),
            ip: cidr.split('/').next().unwrap().parse().unwrap(),
            dynamic,
        }
    }
    fn port(name: &str, role: &str, link: bool, addrs: Vec<Addr>) -> Port {
        Port {
            name: name.into(),
            role: role.into(),
            link: Some(link),
            speed_mbps: Some(1000),
            duplex: "full".into(),
            mac: "52:54:00:00:00:01".into(),
            addrs,
        }
    }
    fn inputs() -> Inputs {
        Inputs {
            lans: vec!["enp2s0".into()],
            wans: vec!["enp1s0".into()],
            static_ports: vec!["enp2s0".into()],
            pool_ifaces: vec!["enp2s0".into()],
            dhcpcd_conf: "noipv4ll\ndenyinterfaces enp2s0\ninterface enp2s0\nstatic ip_address=192.168.1.1/24\n".into(),
            ..Default::default()
        }
    }

    #[test]
    fn address_parser_tells_leases_from_configured_addresses() {
        let t = "2: enp1s0    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic noprefixroute enp1s0\\       valid_lft 86000sec preferred_lft 86000sec\n3: enp2s0    inet 192.168.1.1/24 scope global enp2s0\\       valid_lft forever preferred_lft forever\n3: enp2s0    inet 169.254.7.7/16 brd 169.254.255.255 scope link noprefixroute enp2s0\\       valid_lft forever preferred_lft forever\n";
        let a = parse_addrs(t);
        assert_eq!(a.len(), 3);
        assert!(a[0].1.dynamic && !a[0].1.link_local());
        assert!(!a[1].1.dynamic);
        assert!(a[2].1.link_local());
    }

    #[test]
    fn swapped_cables_are_reported_and_never_swapped() {
        let live = Live {
            ports: vec![
                port("enp1s0", "wan", false, vec![]),
                port("enp2s0", "lan", true, vec![addr("10.0.2.15/24", true)]),
            ],
            ..Default::default()
        };
        let f = check_roles(&inputs(), &live);
        assert!(!f.ok);
        assert!(f.detail.contains("enp2s0") && f.detail.contains("enp1s0 has no cable link"));
        assert!(f.fix.contains("Swap the two network cables"));
        assert!(!f.fix.contains('\'') && !f.fix.contains('"') && !f.fix.contains("169.254"));
        assert!(!f.repairable);
    }

    #[test]
    fn a_lan_dhcp_client_on_purpose_is_not_a_swap() {
        let mut i = inputs();
        i.dhcp_client_ports = vec!["enp2s0".into()];
        let live = Live {
            ports: vec![port(
                "enp2s0",
                "lan",
                true,
                vec![addr("10.0.2.15/24", true)],
            )],
            ..Default::default()
        };
        assert!(check_roles(&i, &live).ok);
    }

    #[test]
    fn boot_discovery_requires_no_working_wan() {
        let mut i = inputs();
        let mut ports = vec![port(
            "enp1s0",
            "wan",
            true,
            vec![addr("203.0.113.2/24", false)],
        )];
        assert!(!wan_unavailable(&i, &ports));
        ports[0].link = Some(false);
        assert!(wan_unavailable(&i, &ports));
        ports[0].link = Some(true);
        ports[0].addrs = vec![addr("169.254.1.2/16", false)];
        assert!(wan_unavailable(&i, &ports));
        i.wans.push("wan2".into());
        ports.push(port("wan2", "wan", true, vec![addr("10.0.2.2/24", true)]));
        assert!(!wan_unavailable(&i, &ports));
    }

    #[test]
    fn upstream_dhcp_on_a_static_lan_with_a_dead_wan_is_a_swap() {
        let mut live = Live {
            ports: vec![
                port("enp1s0", "wan", false, vec![]),
                port("enp2s0", "lan", true, vec![addr("192.168.1.1/24", false)]),
            ],
            foreign_dhcp: vec![("enp2s0".into(), "10.0.2.2".parse().unwrap())],
            ..Default::default()
        };
        let f = check_roles(&inputs(), &live);
        assert!(!f.ok, "{f:?}");
        assert!(f.detail.contains("10.0.2.2") && f.fix.contains("Swap the two network cables"));
        assert!(
            check_dhcp_conflict(&inputs(), &live).ok,
            "the swap is reported once"
        );
        // WAN fine: not a swap, but two DHCP servers on one LAN
        live.ports[0] = port("enp1s0", "wan", true, vec![addr("10.0.2.15/24", true)]);
        assert!(check_roles(&inputs(), &live).ok);
        let c = check_dhcp_conflict(&inputs(), &live);
        assert!(!c.ok && c.fix.contains("Switch off DHCP"), "{c:?}");
    }

    #[test]
    fn raw_frame_is_a_valid_broadcast_from_zero() {
        let d = build_discover([2, 0, 0, 0, 0, 9], 7);
        let f = frame_discover(&d);
        assert_eq!(f[0], 0x45);
        assert_eq!(&f[12..16], &[0, 0, 0, 0]);
        assert_eq!(&f[16..20], &[255, 255, 255, 255]);
        assert_eq!(ip_checksum(&f[..20]), 0, "header checksum verifies");
        assert_eq!(&f[22..24], &67u16.to_be_bytes());
        // what a server sends back (to port 68) is found by udp68_payload
        let mut r = f.clone();
        r[20..22].copy_from_slice(&67u16.to_be_bytes());
        r[22..24].copy_from_slice(&68u16.to_be_bytes());
        assert_eq!(udp68_payload(&r), Some(&d[..]));
        assert_eq!(udp68_payload(&f), None);
    }

    #[test]
    fn discover_and_offer_round_trip() {
        let d = build_discover([2, 0, 0, 0, 0, 9], 0x1234_5678);
        assert_eq!(d[0], 1);
        assert_eq!(&d[4..8], &0x1234_5678u32.to_be_bytes());
        let mut o = d.clone();
        o[0] = 2;
        let l = o.len() - 8;
        o.truncate(l);
        o.extend_from_slice(&[53, 1, 2, 54, 4, 10, 0, 2, 2, 255]);
        assert_eq!(
            parse_offer(&o, 0x1234_5678),
            Some("10.0.2.2".parse().unwrap())
        );
        assert_eq!(parse_offer(&o, 1), None);
        assert_eq!(
            parse_offer(&d, 0x1234_5678),
            None,
            "a request is not an offer"
        );
    }

    #[test]
    fn healthy_roles_pass() {
        let live = Live {
            ports: vec![
                port("enp1s0", "wan", true, vec![addr("10.0.2.15/24", true)]),
                port("enp2s0", "lan", true, vec![addr("192.168.1.1/24", false)]),
            ],
            ..Default::default()
        };
        assert!(check_roles(&inputs(), &live).ok);
        assert!(check_lan_address(&inputs(), &live).ok);
    }

    #[test]
    fn link_local_lan_is_no_address() {
        let live = Live {
            ports: vec![port(
                "enp2s0",
                "lan",
                true,
                vec![addr("169.254.3.4/16", false)],
            )],
            ..Default::default()
        };
        let f = check_lan_address(&inputs(), &live);
        assert!(!f.ok && f.repairable);
        assert!(f.detail.contains("no address"));
        assert!(!f.detail.contains("169.254"), "{}", f.detail);
    }

    #[test]
    fn dhcpcd_layout_catches_the_installer_mistakes() {
        let own = vec!["enp2s0".to_string()];
        assert!(dhcpcd_layout_problems(
            "noipv4ll\ndenyinterfaces enp2s0\ninterface enp2s0\nstatic ip_address=1.1.1.1/24\n",
            &own
        )
        .is_empty());
        let bad =
            "duid\ninterface enp2s0\nstatic ip_address=192.168.1.1/24\ndenyinterfaces enp2s0\n";
        let p = dhcpcd_layout_problems(bad, &own);
        assert_eq!(p.len(), 3, "{p:?}");
        assert!(dhcpcd_layout_problems(bad, &[]).is_empty());
        let fixed = "noipv4ll\ndenyinterfaces enp2s0\ninterface enp2s0\nstatic ip_address=192.168.1.1/24\ndenyinterfaces enp2s0\n";
        assert!(
            dhcpcd_layout_problems(fixed, &own).is_empty(),
            "an ignored leftover line is harmless"
        );
        assert!(dhcpcd_layout_problems("noipv4ll\ndenyinterfaces enp*\n", &own).is_empty());
    }

    #[test]
    fn dhcp_server_and_firewall_checks() {
        let i = inputs();
        let mut live = Live::default();
        assert!(!check_dhcp_server(&i, &live).ok);
        live.dhcp_bindings = vec!["0.0.0.0%wan0".into()];
        assert!(!check_dhcp_server(&i, &live).ok);
        live.dhcp_bindings = vec!["0.0.0.0%enp2s0".into()];
        assert!(check_dhcp_server(&i, &live).ok);
        let mut two = i.clone();
        two.pool_ifaces.push("lan2".into());
        assert!(!check_dhcp_server(&two, &live).ok);
        live.dhcp_bindings = vec!["0.0.0.0".into()];
        assert!(check_dhcp_server(&two, &live).ok);
        assert!(check_dhcp_server(&i, &live).ok);
        assert!(!check_dhcp_firewall(&i, &live).ok);
        live.nft = "table inet patronus {\n chain input {\n  iifname enp2s0 udp dport { 67, 68 } accept\n }\n}\n".into();
        assert!(check_dhcp_firewall(&i, &live).ok);
        live.nft =
            "table inet patronus {\n chain input {\n  iifname enp2s0 udp dport 67 accept\n }\n}\n"
                .into();
        assert!(check_dhcp_firewall(&i, &live).ok);
        live.nft = "table inet patronus {\n chain input {\n  tcp dport 22 accept\n }\n}\n".into();
        assert!(!check_dhcp_firewall(&i, &live).ok);
        live.nft = "chain forward {\n udp dport 67 accept\n}\nchain input {\n iifname wan0 udp dport 67 accept\n iifname enp2s0 udp dport 670 accept\n}".into();
        assert!(!check_dhcp_firewall(&i, &live).ok);
        // the default rule: LAN may reach the firewall itself
        live.nft = "table inet patronus {\n chain input {\n  iifname \"enp2s0\" tcp dport { 22, 443 } accept\n  iifname \"enp2s0\" accept comment \"Default\"\n }\n}\n".into();
        assert!(check_dhcp_firewall(&i, &live).ok);
        // a blanket accept on another port does not count
        live.nft = "table inet patronus {\n chain input {\n  iifname \"enp9s0\" accept\n  iifname \"enp2s0\" tcp dport 22 accept\n }\n}\n".into();
        assert!(!check_dhcp_firewall(&i, &live).ok);
    }

    #[test]
    fn proc_port_parser() {
        let udp = "  sl  local_address rem_address   st\n  1: 00000000:0043 00000000:0000 07 x\n  2: 0100007F:0035 00000000:0000 07 x\n";
        assert_eq!(proc_ports(udp, false), vec![67, 53]);
        let tcp = "  sl  local_address rem_address   st\n  0: 00000000:01BB 00000000:0000 0A x\n  1: 00000000:0050 00000000:0000 01 x\n";
        assert_eq!(proc_ports(tcp, true), vec![443]);
    }

    #[test]
    fn rendered_text_has_no_quote_characters() {
        let live = Live {
            ports: vec![port(
                "enp2s0",
                "lan",
                true,
                vec![addr("169.254.3.4/16", false)],
            )],
            ..Default::default()
        };
        let r = evaluate(&inputs(), &live);
        let t = render_text(&r);
        assert!(
            !t.contains('\'') && !t.contains('"') && !t.contains('`'),
            "{t}"
        );
        assert!(!t.contains("169.254"), "{t}");
        assert!(t.contains("FAIL") && t.contains("PASS"));
        for l in r.console_lines() {
            assert!(!l.contains('\'') && !l.contains('"'));
        }
    }
}
