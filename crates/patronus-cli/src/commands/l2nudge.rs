//! `patronus l2-nudge`: after a station roams to this access point its kernel has flushed its neighbour table and sent an
//! ARP request for the gateway in the ~10 ms between association and the end of the 4-way handshake, while this access
//! point still drops its frames; the station retries only after its 1 s retransmit timer, so a call stalls for ~1.1 s
//! (measured in hwsim, docs/embedded-routers.md 12.18c). This sends the station, as soon as it is authorised, the answer
//! it is waiting for: a unicast ARP reply (and an unsolicited neighbour advertisement) that says where the gateway is,
//! so its INCOMPLETE entry resolves at once.
//!
//! Safe by construction: the frame goes only to the station's own MAC; the gateway's addresses come from the caller
//! (`libexec/patronus/ap-event` reads them from this access point's own neighbour table and default route; nothing is
//! invented); the Ethernet source is this bridge's own MAC (the gateway's MAC would teach the bridge the wrong port); a
//! station that already has a valid entry just refreshes the same data.

use anyhow::{anyhow, bail, Result};
use std::net::{Ipv4Addr, Ipv6Addr};

pub type Mac = [u8; 6];

pub fn parse_mac(s: &str) -> Result<Mac> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        bail!("not a MAC address: {s}");
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            bail!("not a MAC address: {s}");
        }
        m[i] = u8::from_str_radix(p, 16).map_err(|_| anyhow!("not a MAC address: {s}"))?;
    }
    Ok(m)
}

/// A MAC that may be a station or a gateway: not all-zero, not broadcast, not multicast.
pub fn is_unicast(m: &Mac) -> bool {
    *m != [0u8; 6] && *m != [0xffu8; 6] && m[0] & 1 == 0
}

/// Ethernet + ARP reply: `gw_ip` is at `gw_mac`, told to `station` (`station_ip`, 0.0.0.0 when unknown).
pub fn arp_reply(
    src: Mac,
    station: Mac,
    station_ip: Ipv4Addr,
    gw_ip: Ipv4Addr,
    gw_mac: Mac,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(60);
    f.extend_from_slice(&station);
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0x08, 0x06]); // ARP
    f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]); // Ethernet, IPv4, 6, 4, reply
    f.extend_from_slice(&gw_mac);
    f.extend_from_slice(&gw_ip.octets());
    f.extend_from_slice(&station);
    f.extend_from_slice(&station_ip.octets());
    f.resize(60, 0); // minimum frame (QEMU's pcnet and some drivers drop runts)
    f
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Ethernet + IPv6 + unsolicited Neighbor Advertisement for `router` (its link-local address) with its MAC as target
/// link-layer address, router + override flags, to the all-nodes address but only on the station's own MAC.
pub fn neighbor_advert(src: Mac, station: Mac, router: Ipv6Addr, router_mac: Mac) -> Vec<u8> {
    let all_nodes: Ipv6Addr = "ff02::1".parse().unwrap();
    let mut icmp = Vec::with_capacity(32);
    icmp.extend_from_slice(&[136, 0, 0, 0]); // NA, code, checksum
    icmp.extend_from_slice(&[0xa0, 0, 0, 0]); // router + override
    icmp.extend_from_slice(&router.octets());
    icmp.extend_from_slice(&[2, 1]); // target link-layer address option
    icmp.extend_from_slice(&router_mac);
    let mut pseudo = Vec::with_capacity(40 + icmp.len());
    pseudo.extend_from_slice(&router.octets());
    pseudo.extend_from_slice(&all_nodes.octets());
    pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&icmp);
    let c = checksum(&pseudo);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut f = Vec::with_capacity(14 + 40 + icmp.len());
    f.extend_from_slice(&station);
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0x86, 0xdd]);
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    f.push(58); // next header: ICMPv6
    f.push(255); // hop limit: on-link only
    f.extend_from_slice(&router.octets());
    f.extend_from_slice(&all_nodes.octets());
    f.extend_from_slice(&icmp);
    f
}

#[cfg(target_os = "linux")]
fn send_raw(iface: &str, dst: Mac, frame: &[u8]) -> Result<()> {
    use std::ffi::CString;
    let name = CString::new(iface)?;
    // SAFETY: plain libc calls on a socket this function owns and closes; the sockaddr_ll is fully initialised.
    unsafe {
        let ifindex = libc::if_nametoindex(name.as_ptr());
        if ifindex == 0 {
            bail!("no interface {iface}");
        }
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
        if fd < 0 {
            bail!("raw socket: {}", std::io::Error::last_os_error());
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = u16::from_be_bytes([frame[12], frame[13]]).to_be();
        sll.sll_ifindex = ifindex as i32;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&dst);
        let n = libc::sendto(
            fd,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            std::ptr::addr_of!(sll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        );
        let err = std::io::Error::last_os_error();
        libc::close(fd);
        if n < 0 {
            bail!("send: {err}");
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn send_raw(_iface: &str, _dst: Mac, _frame: &[u8]) -> Result<()> {
    bail!("l2-nudge needs Linux")
}

fn iface_mac(iface: &str) -> Result<Mac> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))?;
    parse_mac(s.trim())
}

/// One nudge. `gw` = (IPv4, MAC), `router6` = (link-local, MAC), each optional; at least one is needed.
pub fn run(
    iface: &str,
    station: &str,
    station_ip: Option<Ipv4Addr>,
    gw: Option<(Ipv4Addr, &str)>,
    router6: Option<(Ipv6Addr, &str)>,
) -> Result<()> {
    let st = parse_mac(station)?;
    if !is_unicast(&st) {
        bail!("the station address {station} is not a unicast MAC");
    }
    let src = iface_mac(iface)?;
    let mut sent = 0;
    if let Some((ip, mac)) = gw {
        let gm = parse_mac(mac)?;
        if !is_unicast(&gm) || ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
            bail!("refusing a gateway of {ip} / {mac}");
        }
        send_raw(
            iface,
            st,
            &arp_reply(src, st, station_ip.unwrap_or(Ipv4Addr::UNSPECIFIED), ip, gm),
        )?;
        sent += 1;
    }
    if let Some((ip, mac)) = router6 {
        let rm = parse_mac(mac)?;
        if !is_unicast(&rm) || (ip.segments()[0] & 0xffc0) != 0xfe80 {
            bail!("refusing a router of {ip} / {mac} (needs a link-local address)");
        }
        send_raw(iface, st, &neighbor_advert(src, st, ip, rm))?;
        sent += 1;
    }
    if sent == 0 {
        bail!("nothing to send: give --gw-ip/--gw-mac and/or --router6/--router6-mac");
    }
    println!("l2-nudge {iface}: sent {sent} frame(s) to {station} only");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ST: Mac = [0x02, 0xc1, 0x9a, 0x7e, 0x10, 0x01];
    const GW: Mac = [0x94, 0x83, 0xc4, 0x00, 0x00, 0x01];
    const BR: Mac = [0x94, 0x83, 0xc4, 0x12, 0x83, 0xd5];

    #[test]
    fn arp_reply_layout() {
        let f = arp_reply(
            BR,
            ST,
            Ipv4Addr::new(192, 168, 77, 50),
            Ipv4Addr::new(192, 168, 77, 1),
            GW,
        );
        assert_eq!(f.len(), 60);
        assert_eq!(&f[0..6], &ST); // only the station
        assert_eq!(&f[6..12], &BR); // the bridge's own MAC, never the gateway's
        assert_eq!(&f[12..14], &[0x08, 0x06]);
        assert_eq!(&f[20..22], &[0, 2]); // reply
        assert_eq!(&f[22..28], &GW); // sender hardware: the gateway
        assert_eq!(&f[28..32], &[192, 168, 77, 1]);
        assert_eq!(&f[32..38], &ST);
        assert_eq!(&f[38..42], &[192, 168, 77, 50]);
        assert!(f[42..].iter().all(|b| *b == 0));
    }

    #[test]
    fn neighbor_advert_checksum_verifies() {
        let r: Ipv6Addr = "fe80::9683:c4ff:fe00:1".parse().unwrap();
        let f = neighbor_advert(BR, ST, r, GW);
        assert_eq!(&f[0..6], &ST);
        assert_eq!(&f[12..14], &[0x86, 0xdd]);
        assert_eq!(f[20], 58);
        assert_eq!(f[21], 255);
        let icmp = &f[54..];
        assert_eq!(icmp[0], 136);
        assert_eq!(icmp[4], 0xa0);
        assert_eq!(&icmp[8..24], &r.octets());
        assert_eq!(&icmp[26..32], &GW);
        // the checksum over pseudo header + message (with the checksum in place) is zero
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&f[22..38]);
        pseudo.extend_from_slice(&f[38..54]);
        pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(icmp);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn macs_are_checked() {
        assert_eq!(parse_mac("02:c1:9a:7e:10:01").unwrap(), ST);
        assert!(parse_mac("02:c1:9a:7e:10").is_err());
        assert!(parse_mac("zz:c1:9a:7e:10:01").is_err());
        assert!(!is_unicast(&[0xff; 6]));
        assert!(!is_unicast(&[0; 6]));
        assert!(!is_unicast(&[0x01, 0, 0x5e, 0, 0, 1]));
        assert!(is_unicast(&ST));
    }
}
