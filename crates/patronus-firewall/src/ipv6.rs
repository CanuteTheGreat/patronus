//! The IPv6 allow setting (pfSense System > Advanced > Networking "Allow IPv6", SY-038).
//!
//! On (the default): nothing here, IPv6 follows the rules like IPv4. Off: own table `inet patronus_v6`
//! at priority -30 (ahead of the main table and of every other lane) drops every IPv6 packet that is
//! not loopback, in input, forward and output. IPv4 is never matched: the table is rendered inside the
//! same atomic transaction as the main ruleset, so a toggle does not touch IPv4 connections (an open
//! SSH or web session over IPv4 keeps its conntrack entry and keeps flowing).
//!
//! The web API refuses to switch IPv6 off for an admin who is connected over IPv6 (that request would
//! cut the admin's own session): see [`cuts_this_admin`].

use std::net::IpAddr;

pub const TABLE: &str = "inet patronus_v6";

/// The nft lines: always starts by removing the table (on = nothing else).
pub fn script(allow: bool) -> String {
    let t = TABLE;
    let mut s = format!("add table {t}\ndelete table {t}\n");
    if allow {
        return s;
    }
    for (chain, hook, lo) in [
        ("input", "input", "iifname \"lo\""),
        ("forward", "forward", ""),
        ("output", "output", "oifname \"lo\""),
    ] {
        s.push_str(&format!(
            "add table {t}\nadd chain {t} {chain} {{ type filter hook {hook} priority -30; policy accept; }}\n"
        ));
        if !lo.is_empty() {
            s.push_str(&format!(
                "add rule {t} {chain} meta nfproto ipv6 {lo} accept\n"
            ));
        }
        s.push_str(&format!(
            "add rule {t} {chain} meta nfproto ipv6 counter drop comment \"IPv6 not allowed\"\n"
        ));
    }
    s
}

/// True when switching IPv6 off would cut the admin who asks: the request itself came over IPv6
/// (an IPv4-mapped address is IPv4).
pub fn cuts_this_admin(peer: Option<IpAddr>) -> bool {
    match peer {
        Some(IpAddr::V6(a)) => a.to_ipv4_mapped().is_none() && !a.is_loopback(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_only_removes_the_table() {
        assert_eq!(
            script(true),
            "add table inet patronus_v6\ndelete table inet patronus_v6\n"
        );
    }

    #[test]
    fn off_drops_ipv6_in_all_three_hooks_and_never_matches_ipv4() {
        let s = script(false);
        for h in ["input", "forward", "output"] {
            assert!(
                s.contains(&format!("hook {h} priority -30")),
                "{h}: {s}"
            );
        }
        assert_eq!(s.matches("meta nfproto ipv6 counter drop").count(), 3);
        assert!(!s.contains("ipv4") && !s.contains("ip saddr") && !s.contains("flush"));
        assert!(s.contains("input meta nfproto ipv6 iifname \"lo\" accept"));
        assert!(s.contains("output meta nfproto ipv6 oifname \"lo\" accept"));
        // the drop comes after the loopback accept
        assert!(s.find("iifname \"lo\"").unwrap() < s.find("input meta nfproto ipv6 counter").unwrap());
    }

    #[test]
    fn an_admin_on_ipv6_is_not_cut_off_by_a_silent_switch() {
        assert!(cuts_this_admin(Some("2001:db8::5".parse().unwrap())));
        assert!(cuts_this_admin(Some("fe80::1".parse().unwrap())));
        assert!(!cuts_this_admin(Some("192.168.1.5".parse().unwrap())));
        assert!(!cuts_this_admin(Some("::ffff:192.168.1.5".parse().unwrap())));
        assert!(!cuts_this_admin(Some("::1".parse().unwrap())));
        assert!(!cuts_this_admin(None));
    }
}
