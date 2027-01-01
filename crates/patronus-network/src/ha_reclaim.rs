//! The owner takes its virtual MACs back when somebody else spoke with them.
//!
//! Found by the pairing-faults work (fault 3, "the gateway is silent for up to 20 s"): while the owner is starved of CPU its VRRP
//! adverts stall for a few hundred ms, the standby's dead interval (3 x the advert interval + skew, about 0.4 s) runs out, the standby
//! becomes MASTER for a moment and sends a gratuitous ARP and an unsolicited NA from the virtual MACs. The switch learns the virtual
//! MAC on the standby's port. The standby then falls back to BACKUP, but the owner never became anything else, so it says nothing
//! new: the switch keeps sending the clients' frames to the standby, whose guard drops them. Clients only recover when their own
//! neighbour entry expires (17 to 40 s measured).
//!
//! The fix is the one thing a real master does after such a flap: re-announce. This listens on the base NIC for INCOMING frames
//! whose source is one of the virtual MACs (only another speaker produces them; our own frames are PACKET_OUTGOING) and, while this
//! member holds `fe80::1`, sends the v6 R=1 NA and the v4 gratuitous ARP again, twice (+0.2 s, +1.2 s) so that it also lands after
//! the other speaker's last late frame.
use crate::ha_identity::{vmac, vmac_ifname, ROUTER_LL};
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

/// Delays after the trigger at which the owner announces again.
pub const REANNOUNCE_AT_MS: [u64; 2] = [200, 1200];
/// At most one burst per this long (a real double master must not turn into an announcement storm).
pub const MIN_BURST_GAP_MS: u64 = 1500;
/// While this member holds the identity it announces once at least this often. The other member can take the virtual MAC on the switch without
/// this member ever seeing a frame: its answers are addressed to the very MAC they come from, and the switch drops those (browser series C, run 04:
/// the old owner's keepalived, starved for 5 s during its update, was master for a moment and sent only such frames; 4.2 s of silence until its next
/// VRRP advertisement). The watch cannot react to what it cannot see; a short refresh bounds the silence.
pub const REFRESH_MS: u64 = 1000;

/// Classic BPF: accept INCOMING frames whose source MAC is `00:00:5e:00:0{1,2}:<vrid>`.
pub fn filter_program(vrid: u8) -> Vec<libc::sock_filter> {
    const LD_W: u16 = 0x20;
    const LD_B: u16 = 0x30;
    const JEQ: u16 = 0x15;
    const RET: u16 = 0x06;
    const PKTTYPE: u32 = (-0x1000i32 + 4) as u32; // SKF_AD_OFF + SKF_AD_PKTTYPE
    let ins = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let m = vmac(vrid, false);
    let w = u32::from_be_bytes([m[0], m[1], m[2], m[3]]);
    vec![
        ins(LD_W, 0, 0, PKTTYPE),
        ins(JEQ, 8, 0, 4), // outgoing: reject (10)
        ins(LD_W, 0, 0, 6),
        ins(JEQ, 0, 6, w),
        ins(LD_B, 0, 0, 11),
        ins(JEQ, 0, 4, vrid as u32),
        ins(LD_B, 0, 0, 10),
        ins(JEQ, 1, 0, 1), // v4 vmac: accept (9)
        ins(JEQ, 0, 1, 2), // v6 vmac: accept (9), else reject (10)
        ins(RET, 0, 0, 0xffff),
        ins(RET, 0, 0, 0),
    ]
}

/// Does `m` (the first 12 bytes of an Ethernet frame are dst+src) carry one of this identity's virtual MACs as source?
pub fn is_vmac_source(frame: &[u8], vrid: u8) -> bool {
    frame.len() >= 12 && (frame[6..12] == vmac(vrid, false) || frame[6..12] == vmac(vrid, true))
}

/// Pure: may a burst start now?
pub fn burst_allowed(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|l| now.duration_since(l) >= Duration::from_millis(MIN_BURST_GAP_MS))
}

/// Does `/proc/net/if_inet6` (`<32 hex> idx plen scope flags name`) show `fe80::1` on `dev` and not tentative?
pub fn holds_router_ll(if_inet6: &str, dev: &str) -> bool {
    let want = format!("{:032x}", u128::from(ROUTER_LL));
    if_inet6.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 6
            && f[0] == want
            && f[5] == dev
            && u32::from_str_radix(f[4], 16).is_ok_and(|fl| fl & 0x40 == 0)
    })
}

fn open(base: &str, vrid: u8) -> std::io::Result<RawFd> {
    let cdev = std::ffi::CString::new(base).map_err(std::io::Error::other)?;
    // SAFETY: plain libc socket/bind/setsockopt with fully initialised structures; the fd is closed on every error path.
    unsafe {
        let idx = libc::if_nametoindex(cdev.as_ptr());
        if idx == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = idx as i32;
        let mut prog = filter_program(vrid);
        let fp = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_mut_ptr(),
        };
        let ok = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &fp as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as u32,
        ) == 0
            && libc::bind(
                fd,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            ) == 0;
        if !ok {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

/// The parent (base) NIC of the macvlan `dev`: `iflink` is its ifindex.
fn parent_of(dev: &str) -> Option<String> {
    let n: u32 = std::fs::read_to_string(format!("/sys/class/net/{dev}/iflink"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: buf is IF_NAMESIZE long as if_indextoname requires
    let p = unsafe { libc::if_indextoname(n, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: if_indextoname wrote a NUL-terminated name into buf
    Some(
        unsafe { std::ffi::CStr::from_ptr(p) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn v4_vips(dev: &str) -> Vec<Ipv4Addr> {
    let out = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", dev])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    out.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            it.find(|w| *w == "inet")?;
            it.next()?.split('/').next()?.parse().ok()
        })
        .collect()
}

/// An Ethernet + ARP frame: gratuitous reply, `ip` is at `mac`.
pub fn garp_frame(mac: [u8; 6], ip: Ipv4Addr) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[0..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    f[14..16].copy_from_slice(&1u16.to_be_bytes());
    f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&2u16.to_be_bytes());
    f[22..28].copy_from_slice(&mac);
    f[28..32].copy_from_slice(&ip.octets());
    f[32..38].copy_from_slice(&[0xff; 6]);
    f[38..42].copy_from_slice(&ip.octets());
    f
}

fn send_garp(dev: &str, mac: [u8; 6], ip: Ipv4Addr) -> std::io::Result<()> {
    let cdev = std::ffi::CString::new(dev).map_err(std::io::Error::other)?;
    let frame = garp_frame(mac, ip);
    // SAFETY: plain libc socket calls on a descriptor we own and close; the sockaddr is zeroed and sized.
    unsafe {
        let idx = libc::if_nametoindex(cdev.as_ptr());
        if idx == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            (libc::ETH_P_ARP as u16).to_be() as i32,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_ifindex = idx as i32;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);
        let r = libc::sendto(
            fd,
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        );
        let e = std::io::Error::last_os_error();
        libc::close(fd);
        if r < 0 {
            Err(e)
        } else {
            Ok(())
        }
    }
}

/// One round of announcements, only while this member still holds `fe80::1` (it is the master).
fn announce(vrid: u8) -> bool {
    let h6 = vmac_ifname(vrid, true);
    let h4 = vmac_ifname(vrid, false);
    let held = std::fs::read_to_string("/proc/net/if_inet6")
        .map(|t| holds_router_ll(&t, &h6))
        .unwrap_or(false);
    if !held {
        return false;
    }
    let _ = crate::ha_ndisc::announce_router(&h6, ROUTER_LL, 2);
    for ip in v4_vips(&h4) {
        let _ = send_garp(&h4, vmac(vrid, false), ip);
    }
    true
}

/// Is `fe80::1` on this identity's v6 device (this member holds the identity)?
fn holds(vrid: u8) -> bool {
    std::fs::read_to_string("/proc/net/if_inet6")
        .map(|t| holds_router_ll(&t, &vmac_ifname(vrid, true)))
        .unwrap_or(false)
}

/// Why a burst starts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Why {
    /// frames from our virtual MACs arrived that we did not send
    OtherSpeaker,
    /// this member has just become the owner. The old owner may answer our gratuitous ARP request ("who has 192.0.2.1") from its
    /// still configured address: that reply carries the virtual MAC as source and the switch moves the MAC to the old owner's port;
    /// the frame is addressed to the same MAC, so the switch drops it and nobody here ever sees it (bench: 15 to 50 s of silence
    /// after a planned hand-over, until the clients' own ARP probes fell back to broadcast). A second announcement after the old
    /// owner has given the address up puts the MAC back.
    TookOver,
}

/// Pure: what starts a burst, given what was seen in this round (`took_over` = held now and not before).
pub fn burst_reason(seen_foreign: bool, took_over: bool) -> Option<Why> {
    if took_over {
        Some(Why::TookOver)
    } else if seen_foreign {
        Some(Why::OtherSpeaker)
    } else {
        None
    }
}

/// The gap check of one round of the watch: `None` = no gap, `Some(true)` = the member is marked unconfirmed, `Some(false)` = the gap was noticed
/// but the member had been confirmed after it woke (see `ha_awake::mark_unconfirmed_after_gap`).
pub fn gap_step(adir: &std::path::Path, last_round: Option<Instant>, now: Instant) -> Option<bool> {
    crate::ha_awake::gap_detected(last_round, now)
        .then(|| crate::ha_awake::mark_unconfirmed_after_gap(adir, "reclaim-gap"))
}

/// One round of the watch with the "awake and confirmed" state (`ha_awake`): while the member must not act nothing is announced and a foreign
/// frame is only remembered; afterwards the normal rules apply (the remembered frame starts its burst, a take-over during the wait announces).
pub fn round(
    r: &mut Reclaim,
    waiting: bool,
    seen: bool,
    took_over: bool,
    now: Instant,
) -> Option<Why> {
    if waiting {
        if seen {
            r.defer();
        }
        return None;
    }
    r.tick(seen, took_over, now)
}

/// What the watch remembers between rounds. A foreign frame that arrives while no burst may start (the pause after the last burst) or while a burst
/// runs is NOT dropped: it starts a burst as soon as one may. Before, such a frame was ignored and the switch kept the virtual MAC on the other
/// speaker's port until that speaker sent again (browser series B, run 12: the gateway silent for 41 s during the standby's update, the
/// owner's bursts had ended 1.5 s before the last foreign frame).
#[derive(Default)]
pub struct Reclaim {
    last: Option<Instant>,
    pending: bool,
    /// the last burst was started by frames that arrived at its end: one more such round is allowed, no endless chain (an echo of our own announcements)
    chained: bool,
    last_refresh: Option<Instant>,
}

impl Reclaim {
    /// One round: `seen` = a foreign frame arrived while idle, `took_over` = held now and not before.
    pub fn tick(&mut self, seen: bool, took_over: bool, now: Instant) -> Option<Why> {
        if seen {
            self.pending = true;
            self.chained = false;
        }
        let why = burst_reason(self.pending && burst_allowed(self.last, now), took_over)?;
        if why == Why::OtherSpeaker {
            self.pending = false;
        }
        self.last = Some(now);
        Some(why)
    }

    /// A foreign frame arrived while the member must not announce (see `ha_awake`): it is remembered, the burst starts when the wait is over.
    pub fn defer(&mut self) {
        self.pending = true;
        self.chained = false;
    }

    /// Idle and holding the identity: is a plain refresh announcement due? (A burst counts as an announcement.)
    pub fn refresh_due(&mut self, holding: bool, now: Instant) -> bool {
        if !holding {
            self.last_refresh = None;
            return false;
        }
        let newest = match (self.last, self.last_refresh) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let due = newest.is_none_or(|l| now.duration_since(l) >= Duration::from_millis(REFRESH_MS));
        if due {
            self.last_refresh = Some(now);
        }
        due
    }

    /// A burst has ended at `now`; `late` = foreign frames arrived while it ran or right after its last announcement.
    pub fn burst_done(&mut self, now: Instant, late: bool) {
        self.last = Some(now);
        if late && !self.chained {
            self.pending = true;
            self.chained = true;
        }
    }
}

/// Thread body: never returns. Waits for the virtual interfaces, then watches.
pub fn watch(vrid: u8) -> ! {
    let h6 = vmac_ifname(vrid, true);
    let mut fd: Option<RawFd> = None;
    let mut state = Reclaim::default();
    let mut held_before = holds(vrid);
    let mut last_round: Option<Instant> = None;
    let mut logged_wait = false;
    let mut buf = [0u8; 256];
    loop {
        if fd.is_none() {
            fd = parent_of(&h6).and_then(|b| open(&b, vrid).ok());
        }
        let mut seen = false;
        if let Some(f) = fd {
            let mut pfd = libc::pollfd {
                fd: f,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd
            let n = unsafe { libc::poll(&mut pfd, 1, 100) };
            if n > 0 {
                loop {
                    // SAFETY: buf is valid for buf.len() bytes
                    let r = unsafe { libc::recv(f, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                    if r <= 0 {
                        break;
                    }
                    seen |= is_vmac_source(&buf[..r as usize], vrid);
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(100));
        }
        let now = Instant::now();
        // "Awake and confirmed" (ha_awake): a member that was paused (a gap in this very loop) or that the gate saw being replaced acts on nothing it
        // believed before: no announcement, no refresh, no reclaim until the connection table is committed (or a bounded fallback).
        let adir = std::path::Path::new(crate::ha_identity::GATE_CTL);
        match gap_step(adir, last_round, now) {
            Some(true) => eprintln!("ha-identity: a gap of the announcer loop: waiting to be confirmed before announcing"),
            Some(false) => eprintln!("ha-identity: a gap of the announcer loop, but this member was confirmed after it woke: no wait"),
            None => {}
        }
        last_round = Some(now);
        if seen {
            crate::ha_awake::peer_heard(adir);
        }
        if let Some(why) = crate::ha_awake::must_wait(adir) {
            round(&mut state, true, seen, false, now);
            if !logged_wait {
                logged_wait = true;
                eprintln!("ha-identity: no announcement yet ({why})");
            }
            continue; // `held_before` is kept: a take-over during the wait still announces afterwards
        }
        logged_wait = false;
        let held = holds(vrid);
        let took_over = held && !held_before;
        held_before = held;
        let Some(why) = round(&mut state, false, seen, took_over, now) else {
            if state.refresh_due(held, now) {
                announce(vrid);
            }
            continue;
        };
        let mut prev = 0;
        for at in REANNOUNCE_AT_MS {
            std::thread::sleep(Duration::from_millis(at - prev));
            prev = at;
            // the gate marks the member unconfirmed within milliseconds of the thaw; the first announcement is 200 ms after the trigger
            if let Some(why) = crate::ha_awake::must_wait(adir) {
                eprintln!("ha-identity: announcement dropped ({why})");
                state.defer();
                break;
            }
            if !announce(vrid) {
                break;
            }
        }
        eprintln!("ha-identity: announced the virtual MACs again ({why:?})");
        held_before = holds(vrid);
        // frames that arrived while we announced: kept (see `Reclaim`), not thrown away
        let mut late = false;
        if let Some(f) = fd {
            loop {
                // SAFETY: as above
                let r = unsafe { libc::recv(f, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if r <= 0 {
                    break;
                }
                late |= is_vmac_source(&buf[..r as usize], vrid);
            }
        }
        state.burst_done(Instant::now(), late);
        last_round = None; // the burst slept on purpose: that is no gap
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny classic-BPF interpreter for the three opcodes the filter uses.
    fn run(prog: &[libc::sock_filter], frame: &[u8], pkttype: u32) -> u32 {
        let (mut a, mut pc) = (0u32, 0usize);
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                0x20 if i.k == (-0x1000i32 + 4) as u32 => a = pkttype,
                0x20 => {
                    a = u32::from_be_bytes(
                        frame[i.k as usize..i.k as usize + 4].try_into().unwrap(),
                    )
                }
                0x28 => {
                    a = u16::from_be_bytes(
                        frame[i.k as usize..i.k as usize + 2].try_into().unwrap(),
                    ) as u32
                }
                0x30 => a = frame[i.k as usize] as u32,
                0x15 => pc += if a == i.k { i.jt } else { i.jf } as usize,
                0x06 => return i.k,
                c => panic!("opcode {c:#x}"),
            }
        }
    }

    fn frame(src: [u8; 6]) -> Vec<u8> {
        let mut f = vec![0xffu8; 6];
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x08, 0x06, 0, 0]);
        f
    }

    #[test]
    fn only_incoming_frames_from_the_virtual_macs_pass() {
        let p = filter_program(7);
        assert_eq!(run(&p, &frame(vmac(7, false)), 0), 0xffff);
        assert_eq!(run(&p, &frame(vmac(7, true)), 0), 0xffff);
        assert_eq!(run(&p, &frame(vmac(7, false)), 4), 0, "our own frames");
        assert_eq!(run(&p, &frame(vmac(8, false)), 0), 0, "another vrid");
        assert_eq!(run(&p, &frame([0x7a, 0xc8, 0x34, 0x62, 0x13, 0x8a]), 0), 0);
        assert!(is_vmac_source(&frame(vmac(7, true)), 7));
        assert!(!is_vmac_source(&frame(vmac(7, true)), 8));
    }

    #[test]
    fn taking_over_always_announces_and_a_foreign_frame_only_when_nothing_else_does() {
        assert_eq!(burst_reason(false, false), None);
        assert_eq!(burst_reason(true, false), Some(Why::OtherSpeaker));
        assert_eq!(burst_reason(false, true), Some(Why::TookOver));
        assert_eq!(burst_reason(true, true), Some(Why::TookOver));
    }

    #[test]
    fn a_member_that_must_wait_announces_nothing_and_remembers_the_foreign_frame() {
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        let mut r = Reclaim::default();
        assert_eq!(
            round(&mut r, true, true, false, ms(0)),
            None,
            "thawed: the foreign frame of the peer does not start a burst"
        );
        assert_eq!(
            round(&mut r, true, false, true, ms(100)),
            None,
            "not even a take-over"
        );
        assert_eq!(
            round(&mut r, false, false, false, ms(1600)),
            Some(Why::OtherSpeaker),
            "confirmed: the remembered frame announces once"
        );
        assert_eq!(round(&mut r, false, false, false, ms(1700)), None);
    }

    /// The order found with the SIGSTOP lane (4.6 to 7.5 s of gateway silence): after a thaw the take-over notify of keepalived confirms
    /// (`ctready`) BEFORE the announcer loop notices its gap. Red without `mark_unconfirmed_after_gap`: the gap mark then follows the
    /// confirmation, nothing confirms again, and a member that holds the address and has heard its peer waits for the 6 s bound.
    #[test]
    fn a_gap_noticed_after_the_takeover_confirmation_does_not_silence_the_announcer() {
        let d = std::env::temp_dir().join(format!("reclaim-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let t = Instant::now();
        // 1. thaw: the notify confirms (the file as the notify script writes it)
        crate::ha_awake::confirm(&d);
        // 2. 80 ms later the loop wakes: a gap of 2 s since its last round
        assert_eq!(
            gap_step(&d, Some(t), t + Duration::from_secs(2)),
            Some(false),
            "a confirmation after the thaw is not undone"
        );
        // 3. the peer's frames arrive: still nothing to wait for
        crate::ha_awake::peer_heard(&d);
        assert_eq!(crate::ha_awake::must_wait(&d), None);
        // the other order (gap first, confirmation later) still waits for the confirmation
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(
            gap_step(&d, Some(t), t + Duration::from_secs(2)),
            Some(true)
        );
        crate::ha_awake::peer_heard(&d);
        assert!(crate::ha_awake::must_wait(&d).is_some());
        crate::ha_awake::confirm(&d);
        assert_eq!(crate::ha_awake::must_wait(&d), None);
        // no gap: nothing is marked
        assert_eq!(gap_step(&d, Some(t), t + Duration::from_millis(100)), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bursts_are_rate_limited() {
        let t = Instant::now();
        assert!(burst_allowed(None, t));
        assert!(!burst_allowed(Some(t), t + Duration::from_millis(500)));
        assert!(burst_allowed(Some(t), t + Duration::from_millis(1600)));
    }

    #[test]
    fn a_foreign_frame_in_the_pause_is_not_lost() {
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        let mut r = Reclaim::default();
        assert_eq!(r.tick(true, false, ms(0)), Some(Why::OtherSpeaker));
        r.burst_done(ms(1400), false);
        // the run-12 case: the other speaker sends once more, 0.5 s after our last announcement
        assert_eq!(r.tick(true, false, ms(1900)), None, "inside the pause");
        assert_eq!(
            r.tick(false, false, ms(2500)),
            None,
            "still inside the pause"
        );
        assert_eq!(
            r.tick(false, false, ms(2950)),
            Some(Why::OtherSpeaker),
            "the pause is over: the remembered frame starts a burst"
        );
        assert_eq!(r.tick(false, false, ms(9000)), None, "and only one");
    }

    #[test]
    fn frames_at_the_end_of_a_burst_start_one_more_burst_not_a_chain() {
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        let mut r = Reclaim::default();
        assert_eq!(r.tick(true, false, ms(0)), Some(Why::OtherSpeaker));
        r.burst_done(ms(1400), true);
        assert_eq!(r.tick(false, false, ms(3000)), Some(Why::OtherSpeaker));
        r.burst_done(ms(4400), true); // an echo of our own announcements, again: no third round
        assert_eq!(r.tick(false, false, ms(9000)), None);
        // a frame that arrives while idle starts over
        assert_eq!(r.tick(true, false, ms(9500)), Some(Why::OtherSpeaker));
    }

    #[test]
    fn a_take_over_announces_in_the_pause() {
        let t = Instant::now();
        let mut r = Reclaim::default();
        assert_eq!(r.tick(true, false, t), Some(Why::OtherSpeaker));
        r.burst_done(t + Duration::from_millis(1400), false);
        assert_eq!(
            r.tick(false, true, t + Duration::from_millis(1500)),
            Some(Why::TookOver)
        );
    }

    #[test]
    fn the_holder_refreshes_every_second_and_only_the_holder() {
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        let mut r = Reclaim::default();
        assert!(!r.refresh_due(false, ms(0)), "a backup never announces");
        assert!(r.refresh_due(true, ms(10)));
        assert!(!r.refresh_due(true, ms(900)));
        assert!(r.refresh_due(true, ms(1100)));
        // a burst counts as an announcement
        assert_eq!(r.tick(true, false, ms(1200)), Some(Why::OtherSpeaker));
        r.burst_done(ms(2400), false);
        assert!(!r.refresh_due(true, ms(3000)));
        assert!(r.refresh_due(true, ms(3500)));
        // losing the identity starts over
        assert!(!r.refresh_due(false, ms(3600)));
        assert!(r.refresh_due(true, ms(3700)));
    }

    #[test]
    fn only_the_holder_of_the_router_address_announces() {
        let l = "fe800000000000000000000000000001 09 40 20 80 hav6_7\n";
        assert!(holds_router_ll(l, "hav6_7"));
        assert!(!holds_router_ll(l, "hav6_8"));
        let tentative = "fe800000000000000000000000000001 09 40 20 40 hav6_7\n";
        assert!(!holds_router_ll(tentative, "hav6_7"));
        assert!(!holds_router_ll("", "hav6_7"));
    }
}
