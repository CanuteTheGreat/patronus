//! The member that gives the household up tells the LAN it is no longer a router.
//!
//! Found in the r16 failover series: a LAN client keeps every router it ever heard (router advertisement lifetime 1800 s). The
//! old master's own link-local address stayed one of them. After a switch the client sent IPv6 packets to that router until its
//! neighbour probing failed (15-25 s, a third of all switches), although the new master had taken over. A neighbour
//! advertisement with the router flag clear (RFC 4861 7.2.5) makes the client drop the router and its default route at once;
//! that is what the kernel does by itself when a router stops forwarding, but only when something asks it. So the demoted member
//! sends one itself, from every link-local address it has on the LAN port (never the virtual router address: the new master owns
//! it), a few times while its router advertisements are being stopped.

use std::net::Ipv6Addr;
use std::time::Duration;

/// Seconds after the demotion at which the advertisement is repeated (the RA daemon stops within a few seconds and may still
/// advertise this member once more before that).
pub const REPEAT_AT_S: [u64; 6] = [0, 1, 2, 4, 7, 11];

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

/// One round: an "I am not a router" neighbour advertisement for every link-local address of `dev` that is not the virtual router
/// address. Returns how many were sent.
pub fn withdraw_once(dev: &str) -> usize {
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
        .filter(|a| !is_virtual_router_ll(a))
        .filter(|a| send_from(idx, *a, &build_na_not_a_router(*a, mac)).is_ok())
        .count()
}

/// Repeat [`withdraw_once`] at [`REPEAT_AT_S`] on a thread of its own (the controller's tick must not stall).
pub fn withdraw_repeated(dev: String) {
    std::thread::spawn(move || {
        let mut at = 0u64;
        for t in REPEAT_AT_S {
            std::thread::sleep(Duration::from_secs(t - at));
            at = t;
            withdraw_once(&dev);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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
