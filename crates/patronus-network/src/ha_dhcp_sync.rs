//! DHCP lease continuity across a role change (design-v2.md 2.2.B): a client that renews exactly while the roles change keeps its address.
//!
//! The owner's dnsmasq lease database is copied to the standby over the sync link ([`crate::ha_link`], kind [`crate::ha_link::KIND_DHCP`]).
//! dnsmasq has no way to load leases into a running daemon, but it re-reads every file of a `dhcp-hostsdir` by itself (inotify, no signal,
//! no restart, nothing starts at the switch). So the standby turns the copy into reservations (`mac,ip,hostname`) in such a directory:
//! a renewing client from a known MAC for its known address is then answered with an ACK by the new owner, as if the lease were its own.
//!
//! The reservations clean themselves up: an entry is dropped as soon as the member's own lease database holds that MAC (the client
//! renewed here, dnsmasq made a real lease) or the copied lease has expired. A member that is the owner receives nothing new, so its
//! file only shrinks; a member that is the standby gets the owner's whole database every time it changes.

use std::collections::BTreeSet;

/// One line of dnsmasq's lease file: `EXPIRY MAC IP HOSTNAME CLIENT-ID` (expiry 0 = infinite, hostname `*` = none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub expiry: u64,
    pub mac: String,
    pub ip: String,
    pub host: Option<String>,
}

/// Pure: parse the lease file. IPv6 lines (`duid ...`) and anything malformed are skipped.
pub fn parse_leases(text: &str) -> Vec<Lease> {
    let mut v = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 || f[0] == "duid" {
            continue;
        }
        let Ok(expiry) = f[0].parse::<u64>() else {
            continue;
        };
        let mac = f[1].to_ascii_lowercase();
        if mac.split(':').count() != 6
            || !mac
                .split(':')
                .all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            continue;
        }
        if f[2].parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        let host = (f[3] != "*"
            && f[3]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_'))
        .then(|| f[3].to_string());
        v.push(Lease {
            expiry,
            mac,
            ip: f[2].to_string(),
            host,
        });
    }
    v
}

/// Pure: the reservations file of the standby: one `mac,ip[,hostname]` line per copied lease that is still valid at `now` and whose
/// MAC is not already in `own` (the member's own lease database). Sorted, so an unchanged database gives an identical file.
pub fn reservations(copied: &[Lease], own: &[Lease], now: u64) -> String {
    let own_macs: BTreeSet<&str> = own.iter().map(|l| l.mac.as_str()).collect();
    let mut lines: BTreeSet<String> = BTreeSet::new();
    for l in copied {
        if (l.expiry != 0 && l.expiry <= now) || own_macs.contains(l.mac.as_str()) {
            continue;
        }
        lines.insert(match &l.host {
            Some(h) => format!("{},{},{}", l.mac, l.ip, h),
            None => format!("{},{}", l.mac, l.ip),
        });
    }
    let mut out = String::from("# Managed by Patronus (HA v2): leases copied from the other member, dropped when this member holds them itself\n");
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    out
}

/// Pure: the owner side is only worth sending when the file changed (a byte-wise compare of what was sent last).
pub fn changed(last_sent: Option<&str>, now: &str) -> bool {
    last_sent != Some(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DB: &str = "\
1798440000 aa:bb:cc:dd:ee:01 10.77.0.100 laptop 01:aa:bb:cc:dd:ee:01
1798440100 AA:BB:CC:DD:EE:02 10.77.0.101 * *
0 aa:bb:cc:dd:ee:03 10.77.0.102 printer *
1798439000 aa:bb:cc:dd:ee:04 10.77.0.103 gone *
duid 00:01:00:01:aa:bb
1798440000 aa:bb:cc:dd:ee:05 2001:db8::5 v6host *
garbage line
1798440000 zz:bb:cc:dd:ee:06 10.77.0.106 badmac *
";

    #[test]
    fn the_lease_file_is_parsed_and_the_odd_lines_skipped() {
        let l = parse_leases(DB);
        assert_eq!(l.len(), 4, "{l:?}");
        assert_eq!(l[0].host.as_deref(), Some("laptop"));
        assert_eq!(l[1].mac, "aa:bb:cc:dd:ee:02", "lower-cased");
        assert_eq!(l[1].host, None);
        assert_eq!(l[2].expiry, 0);
    }

    #[test]
    fn only_valid_leases_that_the_member_does_not_hold_itself_become_reservations() {
        let copied = parse_leases(DB);
        let now = 1_798_439_500;
        let own = parse_leases("1798440500 aa:bb:cc:dd:ee:02 10.77.0.101 * *\n");
        let r = reservations(&copied, &own, now);
        assert!(r.contains("aa:bb:cc:dd:ee:01,10.77.0.100,laptop\n"));
        assert!(
            r.contains("aa:bb:cc:dd:ee:03,10.77.0.102,printer\n"),
            "an infinite lease stays"
        );
        assert!(!r.contains("ee:02"), "the member holds this one itself");
        assert!(!r.contains("ee:04"), "expired");
    }

    #[test]
    fn the_same_database_gives_the_same_file() {
        let a = parse_leases(DB);
        let mut b = a.clone();
        b.reverse();
        assert_eq!(reservations(&a, &[], 1), reservations(&b, &[], 1));
        assert!(!changed(Some("x"), "x"));
        assert!(changed(Some("x"), "y"));
        assert!(changed(None, "y"));
    }

    #[test]
    fn a_hostile_hostname_cannot_inject_a_line() {
        let l = parse_leases("9999999999 aa:bb:cc:dd:ee:09 10.77.0.9 evil,10.0.0.1 *\n");
        assert_eq!(l.len(), 1);
        assert_eq!(
            l[0].host, None,
            "a name with a comma is dropped, not escaped"
        );
        assert!(!reservations(&l, &[], 1).contains("10.0.0.1"));
    }
}
