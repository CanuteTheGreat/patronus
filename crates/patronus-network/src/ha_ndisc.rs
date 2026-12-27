//! The member that gives the household up tells the LAN it is no longer a router.
//!
//! Found in the r16 failover series: a LAN client keeps every router it ever heard (router advertisement lifetime 1800 s). The
//! old master's own link-local address stayed one of them. After a switch the client sent IPv6 packets to that router until its
//! neighbour probing failed (15-25 s, a third of all switches), although the new master had taken over. A neighbour
//! advertisement with the router flag clear (RFC 4861 7.2.5) makes the client drop the router and its default route at once;
//! that is what the kernel does by itself when a router stops forwarding, but only when something asks it. So the demoted member
//! sends one itself, from every link-local address it has on the LAN port (never the virtual router address: the new master owns
//! it), a few times while its router advertisements are being stopped.
//!
//! Dec 26 (house run 2): the neighbour advertisement is not enough. The kernel's own RA client honours it, but NetworkManager (libndp) and
//! systemd-networkd handle router advertisements in user space and drop a router only on an advertisement from it with Router Lifetime 0
//! (RFC 4861 6.2.5). The LAN RAs carry 1800 s, so such a client kept the demoted member's own link-local address as one of two ECMP default
//! routers and sent every flow hashed to it into a dead router. Every withdrawal therefore sends BOTH: the NA and a Router Lifetime 0 RA that
//! carries only the source link-layer address option (no prefix or RDNSS option, so no lifetime of those is cut).

use std::net::Ipv6Addr;
use std::time::Duration;

/// Seconds after the demotion (or promotion) at which the withdrawal is repeated. On a demotion the RA daemon stops within a few seconds
/// and may still advertise this member once more before that; on a promotion the RA daemon starts (the services-up apply) and its first
/// advertisement may come from the member's own link-local address instead of the shared one (house lab, 2 of 32 switches).
pub const REPEAT_AT_S: [u64; 9] = [0, 1, 2, 4, 7, 11, 16, 22, 30];

/// The RFC 5798 virtual router link-local address `fe80::200:5eff:fe00:2XX` (IPv6 VRRP, VRID XX) belongs to the master.
pub fn is_virtual_router_ll(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    s[0] == 0xfe80
        && s[1..4] == [0, 0, 0]
        && s[4] == 0x0200
        && s[5] == 0x5eff
        && s[6] == 0xfe00
        && (s[7] & 0xff00) == 0x0200
}

/// Neighbour advertisement, router flag clear, override set, unsolicited (to all nodes), with the target link-layer option.
pub fn build_na_not_a_router(target: Ipv6Addr, mac: [u8; 6]) -> Vec<u8> {
    let mut v = vec![136, 0, 0, 0, 0x20, 0, 0, 0]; // type, code, checksum (the kernel fills it in), flags O only
    v.extend_from_slice(&target.octets());
    v.extend_from_slice(&[2, 1]); // option: target link-layer address, 1 x 8 octets
    v.extend_from_slice(&mac);
    v
}

/// Neighbour advertisement for the SHARED router address: router flag SET, override set, unsolicited, with the virtual MAC as target
/// link-layer address (RFC 9568 6.4.2). keepalived's own advertisement for the same address has the router flag clear, which makes a
/// kernel that learned its default route from a router advertisement delete that route (E1, 25 of 25 runs); the egress filter in
/// `ha_identity` drops that one and this one replaces it.
pub fn build_na_router(target: Ipv6Addr, mac: [u8; 6]) -> Vec<u8> {
    let mut v = build_na_not_a_router(target, mac);
    v[4] = 0xa0; // R and O
    v
}

/// Send [`build_na_router`] for `target` from `target` on `dev` (the vmac interface, which carries `target` and whose MAC is the
/// target link-layer address), `repeat` times 50 ms apart.
pub fn announce_router(dev: &str, target: Ipv6Addr, repeat: u32) -> std::io::Result<()> {
    let mac = dev_mac(dev).ok_or_else(|| std::io::Error::other(format!("no MAC for {dev}")))?;
    let idx = nix::net::if_::if_nametoindex(dev).map_err(std::io::Error::from)?;
    let p = build_na_router(target, mac);
    for i in 0..repeat.max(1) {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        send_from(idx, target, &p)?;
    }
    Ok(())
}

/// Router advertisement with Router Lifetime 0 (RFC 4861 6.2.5: "not a default router"), unsolicited to all nodes. Only the source
/// link-layer address option follows: no prefix information and no RDNSS option, so the prefix and DNS lifetimes clients hold are not touched
/// (a client reads a prefix option of a lifetime-0 RA as new information). Checksum left to the kernel (raw ICMPv6 socket).
pub fn build_ra_lifetime_zero(mac: [u8; 6]) -> Vec<u8> {
    let mut v = vec![
        134, 0, 0, 0, // type, code, checksum
        0, // cur hop limit: unspecified
        0, // flags: M and O clear, preference medium
        0, 0, // router lifetime 0
        0, 0, 0, 0, // reachable time unspecified
        0, 0, 0, 0, // retrans timer unspecified
        1, 1, // option: source link-layer address, 1 x 8 octets
    ];
    v.extend_from_slice(&mac);
    v
}

/// Link-local addresses out of `ip -6 -o addr show dev X scope link`.
pub fn parse_link_locals(ip_output: &str) -> Vec<Ipv6Addr> {
    ip_output
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            while let Some(w) = it.next() {
                if w == "inet6" {
                    return it
                        .next()
                        .and_then(|a| a.split('/').next())
                        .and_then(|a| a.parse::<Ipv6Addr>().ok());
                }
            }
            None
        })
        .filter(|a| (a.segments()[0] & 0xffc0) == 0xfe80)
        .collect()
}

fn dev_mac(dev: &str) -> Option<[u8; 6]> {
    let t = std::fs::read_to_string(format!("/sys/class/net/{dev}/address")).ok()?;
    let v: Vec<u8> = t
        .trim()
        .split(':')
        .filter_map(|x| u8::from_str_radix(x, 16).ok())
        .collect();
    v.try_into().ok()
}

fn link_locals_of(dev: &str) -> Vec<Ipv6Addr> {
    std::process::Command::new("ip")
        .args(["-6", "-o", "addr", "show", "dev", dev, "scope", "link"])
        .output()
        .map(|o| parse_link_locals(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

fn send_from(dev_index: u32, src: Ipv6Addr, payload: &[u8]) -> std::io::Result<()> {
    // SAFETY: plain libc socket calls on a descriptor we own and close before returning; the sockaddr structures are zeroed and sized.
    unsafe {
        let fd = libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMPV6,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let hops: libc::c_int = 255;
        let idx: libc::c_int = dev_index as libc::c_int;
        let mut err = None;
        let sz = std::mem::size_of::<libc::c_int>() as u32;
        for (opt, val) in [
            (libc::IPV6_UNICAST_HOPS, &hops),
            (libc::IPV6_MULTICAST_HOPS, &hops),
            (libc::IPV6_MULTICAST_IF, &idx),
        ] {
            if libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                opt,
                val as *const _ as *const libc::c_void,
                sz,
            ) < 0
            {
                err = Some(std::io::Error::last_os_error());
            }
        }
        let mut me: libc::sockaddr_in6 = std::mem::zeroed();
        me.sin6_family = libc::AF_INET6 as u16;
        me.sin6_addr.s6_addr = src.octets();
        me.sin6_scope_id = dev_index;
        if err.is_none()
            && libc::bind(
                fd,
                &me as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as u32,
            ) < 0
        {
            err = Some(std::io::Error::last_os_error());
        }
        let mut to: libc::sockaddr_in6 = std::mem::zeroed();
        to.sin6_family = libc::AF_INET6 as u16;
        to.sin6_addr.s6_addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets();
        to.sin6_scope_id = dev_index;
        if err.is_none()
            && libc::sendto(
                fd,
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
                0,
                &to as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as u32,
            ) < 0
        {
            err = Some(std::io::Error::last_os_error());
        }
        libc::close(fd);
        err.map_or(Ok(()), Err)
    }
}

/// `lan_dev=` of an ha-fence.conf.
pub fn lan_dev_of_conf(conf: &str) -> Option<String> {
    conf.lines()
        .find_map(|l| l.strip_prefix("lan_dev="))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Which link-local addresses of the LAN port a withdrawal covers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Which {
    /// the member's own addresses (never the virtual router address: the master owns it)
    Own,
    /// only the shared virtual router address (a pair that is being taken apart: nobody will advertise from it any more)
    Shared,
}

fn selected(which: Which, a: &Ipv6Addr) -> bool {
    is_virtual_router_ll(a) == (which == Which::Shared)
}

fn withdraw_round(dev: &str, which: Which) -> usize {
    let (Some(mac), Ok(name)) = (dev_mac(dev), std::ffi::CString::new(dev)) else {
        return 0;
    };
    // SAFETY: if_nametoindex only reads the NUL-terminated name.
    let idx = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if idx == 0 {
        return 0;
    }
    link_locals_of(dev)
        .into_iter()
        .filter(|a| selected(which, a))
        .filter(|a| {
            let na = send_from(idx, *a, &build_na_not_a_router(*a, mac)).is_ok();
            let ra = send_from(idx, *a, &build_ra_lifetime_zero(mac)).is_ok();
            na || ra
        })
        .count()
}

/// One round: an "I am not a router" neighbour advertisement AND a Router Lifetime 0 advertisement for every link-local address of `dev`
/// that is not the virtual router address. Returns how many addresses were withdrawn.
pub fn withdraw_once(dev: &str) -> usize {
    withdraw_round(dev, Which::Own)
}

/// The same for the shared (virtual router) address only: for a pair that is being taken apart (HA disabled, rolled back), where the
/// shared address stops being a router for good. The member's own address is left alone: it is the router again.
pub fn withdraw_shared_once(dev: &str) -> usize {
    withdraw_round(dev, Which::Shared)
}

/// [`withdraw_shared_once`] at 0, 1 and 2 s, on the calling thread.
pub fn withdraw_shared_blocking(dev: &str) {
    for i in 0..3 {
        if i > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        withdraw_shared_once(dev);
    }
}

/// Repeat [`withdraw_once`] at [`REPEAT_AT_S`] on the calling thread (the `ha-fence withdraw-ra` command).
pub fn withdraw_repeated_blocking(dev: &str) {
    let mut at = 0u64;
    for t in REPEAT_AT_S {
        std::thread::sleep(Duration::from_secs(t - at));
        at = t;
        withdraw_once(dev);
    }
}

/// The same on a thread of its own (the controller's tick must not stall).
pub fn withdraw_repeated(dev: String) {
    std::thread::spawn(move || withdraw_repeated_blocking(&dev));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_address_is_announced_as_a_router() {
        let t: Ipv6Addr = "fe80::1".parse().unwrap();
        let p = build_na_router(t, [0, 0, 0x5e, 0, 2, 0x33]);
        assert_eq!(p.len(), 32);
        assert_eq!(p[4], 0xa0, "router flag and override set, not solicited");
        assert_eq!(&p[8..24], &t.octets());
        assert_eq!(
            &p[26..],
            &[0, 0, 0x5e, 0, 2, 0x33],
            "target link-layer address = the virtual MAC"
        );
    }

    #[test]
    fn the_na_is_a_32_octet_unsolicited_not_a_router_advertisement() {
        let t: Ipv6Addr = "fe80::c823:83ff:fe2f:bb47".parse().unwrap();
        let p = build_na_not_a_router(t, [0xca, 0x23, 0x83, 0x2f, 0xbb, 0x47]);
        assert_eq!(p.len(), 32);
        assert_eq!(p[0], 136, "neighbour advertisement");
        assert_eq!(p[4] & 0x80, 0, "router flag clear");
        assert_eq!(p[4] & 0x40, 0, "not solicited");
        assert_eq!(p[4] & 0x20, 0x20, "override");
        assert_eq!(&p[8..24], &t.octets());
        assert_eq!(&p[24..26], &[2, 1], "target link-layer address option");
        assert_eq!(&p[26..], &[0xca, 0x23, 0x83, 0x2f, 0xbb, 0x47]);
    }

    #[test]
    fn the_lan_device_is_read_from_the_fence_conf_and_shared_means_only_the_virtual_address() {
        assert_eq!(
            lan_dev_of_conf("node=a\nwan_dev=ens19\nlan_dev=ens18\nwan_mac=x\n").as_deref(),
            Some("ens18")
        );
        assert_eq!(lan_dev_of_conf("node=a\n"), None);
        let own: Ipv6Addr = "fe80::c823:83ff:fe2f:bb47".parse().unwrap();
        let shared: Ipv6Addr = "fe80::200:5eff:fe00:234".parse().unwrap();
        assert!(selected(Which::Own, &own) && !selected(Which::Own, &shared));
        assert!(selected(Which::Shared, &shared) && !selected(Which::Shared, &own));
    }

    #[test]
    fn the_ra_is_lifetime_zero_with_only_the_source_link_layer_option() {
        let mac = [0xca, 0x23, 0x83, 0x2f, 0xbb, 0x47];
        let p = build_ra_lifetime_zero(mac);
        assert_eq!(p.len(), 24, "16 octets of header + one 8 octet option");
        assert_eq!(p[0], 134, "router advertisement");
        assert_eq!(p[1], 0, "code");
        assert_eq!(&p[2..4], &[0, 0], "checksum is the kernel's");
        assert_eq!(p[5] & 0xc0, 0, "no managed/other flags");
        assert_eq!(&p[6..8], &[0, 0], "Router Lifetime 0");
        assert_eq!(&p[8..16], &[0u8; 8], "reachable and retrans unspecified");
        assert_eq!(
            &p[16..18],
            &[1, 1],
            "source link-layer address option, 1 unit"
        );
        assert_eq!(&p[18..], &mac);
        // walk the options: nothing but option 1 (no prefix information 3, no RDNSS 25, no MTU 5)
        let mut i = 16;
        let mut kinds = vec![];
        while i < p.len() {
            kinds.push(p[i]);
            i += usize::from(p[i + 1]) * 8;
        }
        assert_eq!(kinds, [1]);
    }

    #[test]
    fn only_the_members_own_link_locals_are_withdrawn_never_the_virtual_router_address() {
        let out = "2: ens18    inet6 fe80::c823:83ff:fe2f:bb47/64 scope link \\       valid_lft forever preferred_lft forever\n\
                   2: ens18    inet6 fe80::200:5eff:fe00:234/64 scope link \\       valid_lft forever preferred_lft forever\n\
                   2: ens18    inet6 fda7:54c1:2161::8/64 scope global \\       valid_lft forever preferred_lft forever\n";
        let all = parse_link_locals(out);
        assert_eq!(all.len(), 2, "{all:?}");
        let own: Vec<_> = all.iter().filter(|a| !is_virtual_router_ll(a)).collect();
        assert_eq!(
            own,
            [&"fe80::c823:83ff:fe2f:bb47".parse::<Ipv6Addr>().unwrap()]
        );
        assert!(is_virtual_router_ll(
            &"fe80::200:5eff:fe00:233".parse().unwrap()
        ));
        assert!(!is_virtual_router_ll(
            &"fe80::200:5eff:fe01:233".parse().unwrap()
        ));
    }

    #[test]
    fn the_repeats_start_at_once_and_end_after_the_ra_daemon_has_stopped() {
        assert_eq!(REPEAT_AT_S[0], 0);
        assert!(REPEAT_AT_S.windows(2).all(|w| w[0] < w[1]));
        assert!(*REPEAT_AT_S.last().unwrap() >= 10);
    }
}
