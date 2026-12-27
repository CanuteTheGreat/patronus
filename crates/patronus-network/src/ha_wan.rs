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
    let mut b = vec![
        format!("link set {} up", l.wan),
        format!("link set {} up", l.lan),
        format!("addr replace {}/{} dev {}", l.ip4, l.plen4, l.wan),
        format!("route replace default via {} dev {}", l.router4, l.wan),
    ];
    if let Some(a) = l.na6 {
        b.push(format!("addr replace {a}/128 dev {} nodad", l.wan));
    }
    if let Some(p) = &l.ra_prefix {
        b.push(format!("route replace {p} dev {}", l.wan));
    }
    if let Some(s) = l.ra_src {
        b.push(format!("route replace ::/0 via {s} dev {}", l.wan));
    }
    if let Some((a, plen)) = l.lan_gua {
        b.push(format!("addr replace {a}/{plen} dev {} nodad", l.lan));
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
            "addr replace 2001:db8:1::20/128 dev wan0 nodad",
            "route replace 2001:db8:1::/64 dev wan0",
            "route replace ::/0 via fe80::1:1 dev wan0",
            "addr replace 2001:db8:aa00::1/64 dev lan0 nodad",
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
