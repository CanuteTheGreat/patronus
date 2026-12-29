//! WAN lease copy and adoption (design-v2.md 2.2.D, E2's recipe): the standby does not run a DHCP client. The owner publishes
//! what its client holds ([`WanLease`], synced over the pair's sync link); at a takeover the new owner applies it with ONE
//! `ip -batch` and only then turns forwarding on, and confirms with the provider in the background. This module is the pure
//! half: the record, the command lists, the ordering rules (I1 to I5 of E2) and the fallback decision. The DHCP confirm
//! clients (INIT-REBOOT for v4, one REBIND of NA+PD for v6) are NOT built yet.
//!
//! Invariants, each a test below:
//! * I1 the ruleset is loaded and warm on the standby (nothing to load at the switch): [`standby_sysctls`] and the guard exist before.
//! * I2 forwarding is the LAST step of the adoption (after the addresses and routes exist).
//! * I3 the batch is committed before forwarding.
//! * I4 a postrouting guard at priority 300 drops private (RFC 1918 / ULA / link-local) sources leaving the WAN: an unconfirmed,
//!   wrongly adopted lease can never leak LAN addresses to the provider.
//! * I5 input policy stays drop (the firewall's own default; not touched here).

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const GUARD_TABLE: &str = "patronus_wan_guard";

/// What the owner's DHCP client and RA state say, as the standby needs it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WanLease {
    pub wan: String,
    pub lan: String,
    pub ip4: Ipv4Addr,
    pub plen4: u8,
    pub router4: Ipv4Addr,
    /// provider server identifier (the INIT-REBOOT confirm goes to the broadcast address with this as the expected server)
    pub server4: Option<Ipv4Addr>,
    /// seconds the lease had left when it was recorded, and the record's wall time (to age it on adoption)
    pub lease4_secs: u32,
    pub recorded_at: u64,
    pub na6: Option<Ipv6Addr>,
    /// delegated prefix (address, length) and the /64 used on the LAN
    pub pd6: Option<(Ipv6Addr, u8)>,
    pub lan_gua: Option<(Ipv6Addr, u8)>,
    pub ra_prefix: Option<String>,
    pub ra_src: Option<Ipv6Addr>,
    /// the client identity the provider bound the leases to: the new owner must present the same
    pub duid: Option<String>,
    pub iaid_na: Option<u32>,
    pub iaid_pd: Option<u32>,
}

impl WanLease {
    /// Does the record still make sense at `now` (v4 lease not expired)?
    pub fn v4_valid_at(&self, now: u64) -> bool {
        now.saturating_sub(self.recorded_at) < self.lease4_secs as u64
    }
}

/// Where the member keeps what the owner last published (written by the gate, read by the new owner's WAN watcher).
pub const PEER_LEASE_FILE: &str = "/run/patronus-ha/gate/peer-wan-lease";

/// What the receiver keeps: the owner's record with `recorded_at` set to the RECEIVER's clock. The two members' wall clocks differ
/// (measured: tens of seconds), and `lease4_secs` is the time left at the moment of capture, so the age of a record must be counted
/// on one clock only: the one of the member that reads it.
pub fn stamp_received(mut l: WanLease, now: u64) -> WanLease {
    l.recorded_at = now;
    l
}

pub fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One signed line for the sync link: `HGW1 <json> tag=<12 bytes of sha256(secret, body)>`.
pub fn lease_line(l: &WanLease, secret: &str) -> String {
    let body = format!("HGW1 {}", serde_json::to_string(l).unwrap_or_default());
    let t: String = crate::ha_gate::tag12(secret, body.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{body} tag={t}")
}

pub fn parse_lease_line(line: &str, secret: &str) -> Option<WanLease> {
    let (body, t) = line.trim().rsplit_once(" tag=")?;
    let want: String = crate::ha_gate::tag12(secret, body.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if t != want {
        return None;
    }
    serde_json::from_str(body.strip_prefix("HGW1 ")?).ok()
}

/// What the WAN device holds right now (global IPv4 address with its remaining lifetime, default route), as the standby needs it.
/// None while there is no address or no route.
pub fn capture(wan: &str) -> Option<WanLease> {
    let run = |a: &[&str]| {
        std::process::Command::new("ip")
            .args(a)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    };
    let mut l = parse_capture(
        wan,
        &run(&["-4", "-o", "addr", "show", "dev", wan, "scope", "global"]),
        &run(&["-4", "route", "show", "default", "dev", wan]),
        now_s(),
    )?;
    parse_capture_v6(
        &mut l,
        &run(&["-6", "-o", "addr", "show", "scope", "global"]),
        &run(&["-6", "route", "show", "default", "dev", wan]),
    );
    Some(l)
}

fn is_ula(a: &Ipv6Addr) -> bool {
    a.segments()[0] & 0xfe00 == 0xfc00
}

/// The IPv6 half of a capture (`ip -6 -o addr show scope global` for every device, `ip -6 route show default dev WAN`): the
/// provider-assigned address on the WAN (a /128 from DHCPv6 IA_NA), the delegated /64 address the router holds on its LAN
/// (a dynamic address on another device; ULA and the virtual-router devices are not it) and the provider's router (RA default
/// route). Without these the new owner has no route back to the clients' prefix until its own DHCPv6 client is done (3 to 7 s).
pub fn parse_capture_v6(l: &mut WanLease, addr: &str, route: &str) {
    for line in addr.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(i) = f.iter().position(|w| *w == "inet6") else {
            continue;
        };
        let (Some(dev), Some(cidr)) = (f.get(1), f.get(i + 1)) else {
            continue;
        };
        let dev = dev.trim_end_matches(':');
        let Some((a, p)) = cidr.split_once('/') else {
            continue;
        };
        let (Ok(a), Ok(p)) = (a.parse::<Ipv6Addr>(), p.parse::<u8>()) else {
            continue;
        };
        if is_ula(&a) || dev.starts_with("hav") || dev == "lo" {
            continue;
        }
        if dev == l.wan {
            if p == 128 && l.na6.is_none() {
                l.na6 = Some(a);
            }
        } else if f.contains(&"dynamic") && l.lan_gua.is_none() {
            l.lan = dev.to_string();
            l.lan_gua = Some((a, p));
        }
    }
    l.ra_src = route
        .lines()
        .find(|r| r.starts_with("default"))
        .and_then(|r| r.split_whitespace().skip_while(|w| *w != "via").nth(1))
        .and_then(|v| v.parse().ok());
}

pub fn parse_capture(wan: &str, addr: &str, route: &str, now: u64) -> Option<WanLease> {
    let line = addr.lines().find(|l| l.contains(" inet "))?;
    let mut it = line.split_whitespace();
    let mut cidr = None;
    let mut valid = None;
    while let Some(w) = it.next() {
        match w {
            "inet" => cidr = it.next(),
            "valid_lft" => valid = it.next(),
            _ => {}
        }
    }
    let (a, p) = cidr?.split_once('/')?;
    let rline = route.lines().find(|l| l.starts_with("default"))?;
    let via = rline
        .split_whitespace()
        .skip_while(|w| *w != "via")
        .nth(1)?;
    // a static address has "valid_lft forever": one hour is as long as a record is trusted
    let secs = valid
        .and_then(|v| v.trim_end_matches("sec").parse::<u32>().ok())
        .unwrap_or(3600);
    Some(WanLease {
        wan: wan.to_string(),
        lan: String::new(),
        ip4: a.parse().ok()?,
        plen4: p.parse().ok()?,
        router4: via.parse().ok()?,
        server4: None,
        lease4_secs: secs.max(1),
        recorded_at: now,
        na6: None,
        pd6: None,
        lan_gua: None,
        ra_prefix: None,
        ra_src: None,
        duid: None,
        iaid_na: None,
        iaid_pd: None,
    })
}

/// The record the peer published, if there is one that is still valid; `None` otherwise.
pub fn read_peer_lease(path: &str, now: u64) -> Option<WanLease> {
    let l: WanLease = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    l.v4_valid_at(now).then_some(l)
}

/// Why [`read_peer_lease`] gave nothing, in words for the log.
pub fn peer_lease_state(path: &str, now: u64) -> String {
    match std::fs::read_to_string(path) {
        Err(e) => format!("no record ({e})"),
        Ok(t) => match serde_json::from_str::<WanLease>(&t) {
            Err(e) => format!("record unreadable ({e})"),
            Ok(l) => format!(
                "record is {} s old, the lease had {} s left when it was taken",
                now.saturating_sub(l.recorded_at),
                l.lease4_secs
            ),
        },
    }
}

/// Apply the adoption's address and route in ONE `ip -batch` call.
pub fn apply_batch(l: &WanLease) -> Result<(), String> {
    use std::io::Write;
    let mut c = std::process::Command::new("ip")
        .args(["-batch", "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("ip: {e}"))?;
    let text = adopt_batch(l).join("\n") + "\n";
    c.stdin
        .take()
        .ok_or("ip: no stdin")?
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())?;
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
    }
}

/// Sysctls a standby sets on the WAN NIC so the adoption has nothing to wait for (no DHCP client runs there).
pub fn standby_sysctls(wan: &str) -> Vec<(String, &'static str)> {
    vec![
        // the kernel keeps learning the provider's router from RAs even with forwarding on (accept_ra=2)
        (format!("net/ipv6/conf/{wan}/accept_ra"), "2"),
        (format!("net/ipv6/conf/{wan}/accept_dad"), "0"),
        // addresses survive the link going down and up
        (format!("net/ipv6/conf/{wan}/keep_addr_on_down"), "1"),
    ]
}

/// The `ip -batch` lines of the adoption, in order. One call, so the kernel state changes together.
pub fn adopt_batch(l: &WanLease) -> Vec<String> {
    let mut b = vec![format!("link set {} up", l.wan)];
    if !l.lan.is_empty() {
        b.push(format!("link set {} up", l.lan));
    }
    b.extend([
        format!("addr replace {}/{} dev {}", l.ip4, l.plen4, l.wan),
        format!("route replace default via {} dev {}", l.router4, l.wan),
    ]);
    if let Some(a) = l.na6 {
        b.push(format!(
            "addr replace {a}/128 dev {} nodad valid_lft 900 preferred_lft 450",
            l.wan
        ));
    }
    if let Some(p) = &l.ra_prefix {
        b.push(format!("route replace {p} dev {}", l.wan));
    }
    if let Some(s) = l.ra_src {
        b.push(format!("route replace ::/0 via {s} dev {}", l.wan));
    }
    if let Some((a, plen)) = l.lan_gua {
        if !l.lan.is_empty() {
            b.push(format!(
                "addr replace {a}/{plen} dev {} nodad valid_lft 900 preferred_lft 450",
                l.lan
            ));
        }
    }
    b
}

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// `ip -batch -` with these lines, committed before anything else happens
    IpBatch(Vec<String>),
    /// sysctl net.ipv4.ip_forward=1 and net.ipv6.conf.all.forwarding=1
    ForwardingOn,
    /// start the background confirmations (never blocks the takeover)
    ConfirmInBackground,
}

/// The whole adoption, in the only order that is safe (I2, I3).
pub fn adoption_plan(l: &WanLease) -> Vec<Step> {
    vec![
        Step::IpBatch(adopt_batch(l)),
        Step::ForwardingOn,
        Step::ConfirmInBackground,
    ]
}

/// I4: nothing private leaves on the WAN, whatever the lease state. Loaded on both members all the time.
pub fn private_source_guard(wan: &str) -> String {
    format!(
        "table inet {GUARD_TABLE}\ndelete table inet {GUARD_TABLE}\n\
table inet {GUARD_TABLE} {{\n\
  chain post {{\n\
    type filter hook postrouting priority 300; policy accept;\n\
    oifname \"{wan}\" ip saddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 }} counter drop\n\
    oifname \"{wan}\" ip6 saddr {{ fc00::/7, fe80::/10 }} counter drop\n\
  }}\n\
}}\n"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    /// the provider re-confirmed the lease
    Ack,
    /// the provider refused (v4 NAK; v6 status NoBinding / NotOnLink)
    Refused,
    /// no answer within the confirmation window
    Silent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum After {
    /// keep what was adopted
    Keep,
    /// drop the adopted state of this family and run the ordinary client; its UDP sockets (68 / 546) must be free first,
    /// so the confirm sockets are closed BEFORE the client starts (PM decision on E2)
    FallBackToClient {
        family: Family,
        close_confirm_sockets_first: bool,
    },
}

/// What happens to a family after its background confirmation.
pub fn after_confirm(family: Family, c: Confirm) -> After {
    match c {
        Confirm::Ack => After::Keep,
        Confirm::Refused | Confirm::Silent => After::FallBackToClient {
            family,
            close_confirm_sockets_first: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease() -> WanLease {
        WanLease {
            wan: "wan0".into(),
            lan: "lan0".into(),
            ip4: "198.51.100.20".parse().unwrap(),
            plen4: 22,
            router4: "198.51.100.1".parse().unwrap(),
            server4: Some("198.51.100.1".parse().unwrap()),
            lease4_secs: 3600,
            recorded_at: 1000,
            na6: Some("2001:db8:1::20".parse().unwrap()),
            pd6: Some(("2001:db8:aa00::".parse().unwrap(), 56)),
            lan_gua: Some(("2001:db8:aa00::1".parse().unwrap(), 64)),
            ra_prefix: Some("2001:db8:1::/64".into()),
            ra_src: Some("fe80::1:1".parse().unwrap()),
            duid: Some("00030001aabbccddeeff".into()),
            iaid_na: Some(1),
            iaid_pd: Some(1),
        }
    }

    #[test]
    fn the_v6_half_of_a_capture_takes_the_wan_address_the_lan_address_and_the_providers_router() {
        let mut l = WanLease {
            na6: None,
            pd6: None,
            lan_gua: None,
            ra_src: None,
            lan: String::new(),
            wan: "enp0s1".into(),
            ..lease()
        };
        let addr = "2: enp0s1    inet6 2001:db8:ffff::10/128 scope global dynamic noprefixroute \\       valid_lft 3541sec preferred_lft 1741sec\n\
3: enp0s2    inet6 2001:db8:5500::1/64 scope global dynamic noprefixroute \\       valid_lft 3541sec preferred_lft 1741sec\n\
3: enp0s2    inet6 fda7:54c1:2161::8/64 scope global \\       valid_lft forever preferred_lft forever\n\
6: hav6_51    inet6 fda7:54c1:2161::1/64 scope global nodad proto keepalived \\       valid_lft forever preferred_lft forever\n";
        let route =
            "default via fe80::21c:73ff:fe00:99 proto ra metric 10 expires 1799sec pref medium\n";
        parse_capture_v6(&mut l, addr, route);
        assert_eq!(l.na6, Some("2001:db8:ffff::10".parse().unwrap()));
        assert_eq!(l.lan, "enp0s2");
        assert_eq!(l.lan_gua, Some(("2001:db8:5500::1".parse().unwrap(), 64)));
        assert_eq!(l.ra_src, Some("fe80::21c:73ff:fe00:99".parse().unwrap()));
        let b = adopt_batch(&l).join("\n");
        assert!(
            b.contains("addr replace 2001:db8:ffff::10/128 dev enp0s1 nodad"),
            "{b}"
        );
        assert!(
            b.contains("addr replace 2001:db8:5500::1/64 dev enp0s2 nodad"),
            "{b}"
        );
        assert!(
            b.contains("route replace ::/0 via fe80::21c:73ff:fe00:99 dev enp0s1"),
            "{b}"
        );
        // the unique-local and virtual-router addresses are never taken for the provider's
        assert!(!b.contains("fda7"), "{b}");
    }

    #[test]
    fn a_record_ages_on_the_receivers_clock_not_the_senders() {
        // the sender's clock runs 100 s behind the receiver: read as written the record looks expired at once
        let l = WanLease {
            lease4_secs: 30,
            recorded_at: 1_000,
            ..lease()
        };
        assert!(!l.v4_valid_at(1_100), "sender far behind: wrongly expired");
        let kept = stamp_received(l, 1_100);
        assert!(kept.v4_valid_at(1_100 + 29));
        assert!(!kept.v4_valid_at(1_100 + 30));
    }

    #[test]
    fn a_captured_lease_survives_the_signed_line_and_a_wrong_secret_or_a_cut_line_does_not() {
        let addr = "2: enp0s1    inet 198.51.100.10/24 brd 198.51.100.255 scope global dynamic enp0s1\\       valid_lft 3000sec preferred_lft 3000sec\n";
        let route = "default via 198.51.100.1 proto dhcp src 198.51.100.10 metric 10\n";
        let l = parse_capture("enp0s1", addr, route, 5000).unwrap();
        assert_eq!(
            (l.ip4.to_string(), l.plen4, l.lease4_secs),
            ("198.51.100.10".into(), 24, 3000)
        );
        assert_eq!(l.router4.to_string(), "198.51.100.1");
        let line = lease_line(&l, "s3cret");
        assert_eq!(parse_lease_line(&line, "s3cret"), Some(l.clone()));
        assert_eq!(parse_lease_line(&line, "other"), None);
        assert_eq!(parse_lease_line(&line[..line.len() - 3], "s3cret"), None);
        assert!(
            parse_capture("enp0s1", addr, "", 5000).is_none(),
            "no default route: nothing to adopt"
        );
        assert!(l.v4_valid_at(5000 + 2999) && !l.v4_valid_at(5000 + 3000));
        let b = adopt_batch(&l);
        assert!(
            b[0].starts_with("link set enp0s1 up") && b.len() == 3,
            "{b:?}"
        );
    }

    #[test]
    fn forwarding_is_the_last_state_change_and_the_batch_comes_first() {
        let p = adoption_plan(&lease());
        assert!(
            matches!(p[0], Step::IpBatch(_)),
            "I3: the batch is committed first"
        );
        let fwd = p.iter().position(|s| *s == Step::ForwardingOn).unwrap();
        let batch = p
            .iter()
            .position(|s| matches!(s, Step::IpBatch(_)))
            .unwrap();
        assert!(batch < fwd, "I2: forwarding after the addresses and routes");
        assert_eq!(
            p.last(),
            Some(&Step::ConfirmInBackground),
            "confirmation never blocks the takeover"
        );
        assert_eq!(p.len(), 3);
    }

    #[test]
    fn the_batch_carries_every_address_and_route_of_the_record() {
        let b = adopt_batch(&lease());
        for want in [
            "link set wan0 up",
            "addr replace 198.51.100.20/22 dev wan0",
            "route replace default via 198.51.100.1 dev wan0",
            "addr replace 2001:db8:1::20/128 dev wan0 nodad valid_lft 900 preferred_lft 450",
            "route replace 2001:db8:1::/64 dev wan0",
            "route replace ::/0 via fe80::1:1 dev wan0",
            "addr replace 2001:db8:aa00::1/64 dev lan0 nodad valid_lft 900 preferred_lft 450",
        ] {
            assert!(b.iter().any(|l| l == want), "{want} in {b:?}");
        }
        let mut v4only = lease();
        v4only.na6 = None;
        v4only.ra_prefix = None;
        v4only.ra_src = None;
        v4only.lan_gua = None;
        assert_eq!(
            adopt_batch(&v4only).len(),
            4,
            "a v4-only provider adopts only v4"
        );
    }

    #[test]
    fn private_sources_never_leave_the_wan() {
        let g = private_source_guard("wan0");
        assert!(g.contains("priority 300"), "I4");
        assert!(g.contains("hook postrouting"));
        assert!(
            g.contains("192.168.0.0/16") && g.contains("10.0.0.0/8") && g.contains("172.16.0.0/12")
        );
        assert!(g.contains("fc00::/7") && g.contains("fe80::/10"));
        assert!(g.contains("oifname \"wan0\""));
        assert!(
            g.starts_with("table inet patronus_wan_guard\ndelete table"),
            "reloadable"
        );
    }

    #[test]
    fn standby_prepares_the_kernel_without_a_dhcp_client() {
        let s = standby_sysctls("wan0");
        assert!(s.contains(&("net/ipv6/conf/wan0/accept_ra".to_string(), "2")));
        assert!(s.contains(&("net/ipv6/conf/wan0/accept_dad".to_string(), "0")));
        assert!(s.contains(&("net/ipv6/conf/wan0/keep_addr_on_down".to_string(), "1")));
    }

    #[test]
    fn a_refused_or_silent_confirmation_falls_back_to_the_client_with_the_sockets_closed_first() {
        assert_eq!(after_confirm(Family::V4, Confirm::Ack), After::Keep);
        for c in [Confirm::Refused, Confirm::Silent] {
            for f in [Family::V4, Family::V6] {
                assert_eq!(
                    after_confirm(f, c),
                    After::FallBackToClient {
                        family: f,
                        close_confirm_sockets_first: true
                    }
                );
            }
        }
    }

    #[test]
    fn the_record_roundtrips_and_ages() {
        let l = lease();
        let j = serde_json::to_string(&l).unwrap();
        assert_eq!(serde_json::from_str::<WanLease>(&j).unwrap(), l);
        assert!(l.v4_valid_at(1000 + 3599));
        assert!(
            !l.v4_valid_at(1000 + 3600),
            "an expired v4 lease is never adopted"
        );
    }
}
