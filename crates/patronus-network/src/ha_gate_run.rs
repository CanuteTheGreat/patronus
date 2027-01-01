//! Runtime of the HA gate (`ha_gate`): the 100 ms refresher, the WAN listener, beacon sender,
//! nft driver and the peer message sockets. NOT wired into any Patronus binary or unit; it is
//! started by hand (`cargo run --example ha_gate -- ...`) by the netns tests until the whole
//! failover design is proven.
//!
//! Everything that can hang does so safely: the gate is a kernel timeout, so a stuck `nft`, a
//! stopped process or a starved refresher end the egress within `window_ms` by themselves, and
//! the first tick after such a stall flushes and starts again from silence (the core's gap rule).
//!
//! Inputs from the rest of the system arrive as small files in the control directory, read every
//! tick (keepalived notify scripts and health checks write them): `want` (1 = VRRP MASTER),
//! `fault` (1 = local fault), `provider` (0 = upstream down, informational), `force` (planned
//! hand-off, skips flap damping). Output: `status` (key=value lines) rewritten every tick.

use crate::ha_fence::State;
use crate::ha_gate::*;
use crate::ha_gate_nl::Nl;
use std::io::Write;
use std::net::UdpSocket;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// How long a respawned gate (owner marker found at start) ignores `want`.
pub const RESPAWN_HOLD_MS: u64 = 3000;
// longer than the supervisor needs to notice a dead keepalived (1 s) and write want=0
const _: () = assert!(RESPAWN_HOLD_MS >= 2000);

pub fn mono_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: plain libc call with a valid out pointer
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

fn wall_ms(offset_file: Option<&Path>) -> u64 {
    let real = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let off = offset_file
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0);
    (real + off).max(0) as u64
}

#[derive(Debug, Clone)]
pub struct Run {
    pub cfg: Config,
    pub wan: String,
    pub shared_mac: [u8; 6],
    pub member_mac: [u8; 6],
    pub ctl: PathBuf,
    pub state_file: PathBuf,
    pub sync_local: Option<String>,
    pub sync_peer: Option<String>,
    pub lan_local: Option<String>,
    pub lan_peer: Option<String>,
    /// test hook: wall clock offset in ms read from this file every tick
    pub wall_offset_file: Option<PathBuf>,
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let p: Vec<u8> = s
        .split(':')
        .filter_map(|x| u8::from_str_radix(x, 16).ok())
        .collect();
    <[u8; 6]>::try_from(p).ok()
}

pub fn mac_str(m: &[u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl Run {
    pub fn from_args(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut kv = std::collections::HashMap::new();
        for a in args {
            let (k, v) = a
                .split_once('=')
                .ok_or(format!("argument `{a}` is not key=value"))?;
            kv.insert(k.to_string(), v.to_string());
        }
        let get = |k: &str| kv.get(k).cloned().ok_or(format!("missing {k}="));
        let node = get("node")?;
        let peer = get("peer")?;
        if node == peer {
            return Err("node and peer must differ".into());
        }
        let secret = std::fs::read_to_string(get("secret_file")?)
            .map_err(|e| format!("secret_file: {e}"))?;
        let mut cfg = Config::new(&node, secret.trim(), if node < peer { 0 } else { 1 });
        let num = |k: &str, d: &mut u64| -> Result<(), String> {
            if let Some(v) = kv.get(k) {
                *d = v.parse().map_err(|_| format!("{k}= is not a number"))?;
            }
            Ok(())
        };
        // overrides exist for tests with a different time scale; `validate` still has the last word
        num("window_ms", &mut cfg.window_ms)?;
        num("refresh_ms", &mut cfg.refresh_ms)?;
        num("probe_ms", &mut cfg.probe_ms)?;
        num("probe_period_ms", &mut cfg.probe_period_ms)?;
        num("tau_ms", &mut cfg.tau_ms)?;
        num("stagger_ms", &mut cfg.stagger_ms)?;
        if let Some(v) = kv.get("collision_stagger") {
            cfg.collision_stagger = v == "1" || v == "true";
        }
        num("damp_base_ms", &mut cfg.damp_base_ms)?;
        num("damp_cap_ms", &mut cfg.damp_cap_ms)?;
        num("fault_clear_ms", &mut cfg.fault_clear_ms)?;
        cfg.validate()?;
        let mac = |k: &str| parse_mac(&get(k)?).ok_or(format!("{k}= is not a MAC"));
        Ok(Run {
            cfg,
            wan: get("wan")?,
            shared_mac: mac("shared_mac")?,
            member_mac: mac("member_mac")?,
            ctl: PathBuf::from(get("ctl")?),
            state_file: PathBuf::from(
                kv.get("state")
                    .cloned()
                    .unwrap_or_else(|| STATE_FILE.into()),
            ),
            sync_local: kv.get("sync_local").cloned(),
            sync_peer: kv.get("sync_peer").cloned(),
            lan_local: kv.get("lan_local").cloned(),
            lan_peer: kv.get("lan_peer").cloned(),
            wall_offset_file: kv.get("wall_offset_file").map(PathBuf::from),
        })
    }
}

// ---------------------------------------------------------------------------
// raw sockets
// ---------------------------------------------------------------------------

const ETH_P_ALL: u16 = 0x0003;

fn raw_socket(dev: &str) -> std::io::Result<RawFd> {
    let cdev = std::ffi::CString::new(dev).unwrap();
    // SAFETY: libc socket/bind with a fully initialised sockaddr_ll
    unsafe {
        let ifindex = libc::if_nametoindex(cdev.as_ptr());
        if ifindex == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, (ETH_P_ALL.to_be()) as i32);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = ETH_P_ALL.to_be();
        sll.sll_ifindex = ifindex as i32;
        if libc::bind(
            fd,
            &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        ) < 0
        {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

enum Ev {
    Msg(PeerMsg),
    /// the peer's WAN lease (a signed line, already verified), as JSON
    Lease(crate::ha_wan::WanLease),
}

/// Kernel-side filter: only (a) signed-ethertype beacons to the beacon address and (b) frames with the
/// shared MAC as source reach user space, and never our own outgoing frames. The WAN carries the whole
/// uplink; the owner must not parse a packet of it.
fn attach_filter(fd: RawFd, shared: &[u8; 6]) -> std::io::Result<()> {
    const LD_W: u16 = 0x20;
    const LD_H: u16 = 0x28;
    const JEQ: u16 = 0x15;
    const RET: u16 = 0x06;
    const PKTTYPE: u32 = (-0x1000i32 + 4) as u32; // SKF_AD_OFF + SKF_AD_PKTTYPE
    let w = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());
    let h = |b: &[u8]| u16::from_be_bytes(b.try_into().unwrap()) as u32;
    let ins = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let prog = [
        // 0-1: how did the frame reach us?
        ins(LD_W, 0, 0, PKTTYPE),
        ins(JEQ, 0, 6, 4), // outgoing -> 2, else -> 8
        // 2-7: OUTGOING: only our own frames with the shared MAC as source (the user-space echo table needs them; see `Echo`)
        ins(LD_W, 0, 0, 6),
        ins(JEQ, 0, 3, w(&shared[0..4])),
        ins(LD_H, 0, 0, 10),
        ins(JEQ, 0, 1, h(&shared[4..6])),
        ins(RET, 0, 0, 0xffff),
        ins(RET, 0, 0, 0),
        // 8-13: INCOMING signed beacons to the beacon address
        ins(LD_H, 0, 0, 12),
        ins(JEQ, 0, 4, BEACON_ETHERTYPE as u32),
        ins(LD_W, 0, 0, 0),
        ins(JEQ, 0, 7, w(&BEACON_DST[0..4])),
        ins(LD_H, 0, 0, 4),
        ins(JEQ, 4, 5, h(&BEACON_DST[4..6])),
        // 14-19: INCOMING frames with the shared MAC as source
        ins(LD_W, 0, 0, 6),
        ins(JEQ, 0, 3, w(&shared[0..4])),
        ins(LD_H, 0, 0, 10),
        ins(JEQ, 0, 1, h(&shared[4..6])),
        ins(RET, 0, 0, 0xffff),
        ins(RET, 0, 0, 0),
    ];

    let fp = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: attaching a classic BPF program that lives for the duration of the call
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &fp as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as u32,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblock(fd: RawFd) {
    // SAFETY: fcntl on our own fd
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
}

/// Everything queued on the socket right now, in order. Returns Err on a dead socket.
fn drain_frames(
    fd: RawFd,
    secret: &str,
    echo: &mut Echo,
    out: &mut Vec<Seen>,
) -> Result<(), String> {
    let mut buf = vec![0u8; 2048];
    for _ in 0..10_000 {
        // SAFETY: recv into our own buffer
        // SAFETY: sockaddr_ll is plain data; recvfrom fills it
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sl = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut sll as *mut _ as *mut libc::sockaddr,
                &mut sl,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => Ok(()),
                _ => Err(format!("rx socket: {e}")),
            };
        }
        let f = &buf[..n as usize];
        if f.len() < 14 {
            continue;
        }
        if sll.sll_pkttype == PACKET_OUTGOING {
            // our own send (shared MAC as source): remember it, a reflected copy is not a second speaker
            echo.sent(f, mono_ms());
            continue;
        }
        if f[12..14] == BEACON_ETHERTYPE.to_be_bytes() {
            // unsigned noise on our ethertype proves nothing
            if let Some(b) = Beacon::parse(f, secret) {
                out.push(Seen::Beacon(b));
            }
        } else if echo.reflected(f, mono_ms()) {
            // a copy of a frame this member sent a moment ago, handed back by a bridge, tap or hypervisor: not a foreign speaker
            continue;
        } else if is_link_chatter(f) {
            // a NIC that has just come up (or firmware) announces itself: IPv6 duplicate address detection and MLD reports. Nobody
            // forwards traffic with these; a returning member sends them before it knows it is not the owner (bench s16, idx 28).
            continue;
        } else {
            // what exactly counted as "the shared MAC speaks"? (bench s13 idx 28: a double owner nobody could attribute)
            // At most one line per second.
            static LAST_LOG_MS: AtomicU64 = AtomicU64::new(0);
            let now = mono_ms();
            if now.saturating_sub(LAST_LOG_MS.load(Ordering::Relaxed)) >= 1000 {
                LAST_LOG_MS.store(now, Ordering::Relaxed);
                log(&format!(
                    "shared-MAC frame seen: {}",
                    describe_frame(f, sll.sll_pkttype)
                ));
            }
            out.push(Seen::SharedData);
        }
    }
    Ok(())
}

const PACKET_OUTGOING: u8 = 4;

/// IPv6 DAD neighbour solicitations (source `::`) and MLD reports/done messages: what a NIC says when it comes up, not forwarded traffic.
pub fn is_link_chatter(f: &[u8]) -> bool {
    if f.len() < 14 + 40 + 4 || f[12..14] != [0x86, 0xdd] {
        return false;
    }
    let src = &f[22..38];
    let unspecified = src.iter().all(|b| *b == 0);
    let link_local = src[0] == 0xfe && (src[1] & 0xc0) == 0x80;
    let (nh, icmp) = match f[20] {
        58 => (58, 54),
        0 if f.len() >= 14 + 40 + 8 + 4 => (f[54], 62),
        _ => return false,
    };
    if nh != 58 {
        return false;
    }
    match f[icmp] {
        135 => unspecified,
        130 | 131 | 132 | 143 => unspecified || link_local,
        _ => false,
    }
}

/// Frames this member sent with the shared MAC as source, as the kernel handed them to the NIC (an AF_PACKET socket sees them with
/// pkttype OUTGOING). Some lab bridges, taps and hypervisors reflect multicast and broadcast back to the sender: such a copy has the
/// shared MAC as source too and used to count as "somebody else is on the line" (bench s14, a DAD neighbour solicitation of our own).
/// A frame that arrives from outside and equals one of ours sent within `ECHO_MS` uses up one credit instead. A real second speaker
/// sends frames we did not send; the one case that stays hidden is a byte-identical frame of the peer inside the window (once).
#[derive(Default)]
pub struct Echo {
    credits: std::collections::HashMap<u64, (u32, u64)>,
    last_prune: u64,
}

pub const ECHO_MS: u64 = 2000;

fn frame_key(f: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    f.hash(&mut h);
    h.finish()
}

impl Echo {
    pub fn sent(&mut self, f: &[u8], now: u64) {
        if now.saturating_sub(self.last_prune) > 1000 || self.credits.len() > 8192 {
            self.last_prune = now;
            self.credits
                .retain(|_, (_, t)| now.saturating_sub(*t) <= ECHO_MS);
        }
        let e = self.credits.entry(frame_key(f)).or_insert((0, now));
        e.0 += 1;
        e.1 = now;
    }

    /// true: `f` is the reflected copy of a frame we sent (and the credit is used up)
    pub fn reflected(&mut self, f: &[u8], now: u64) -> bool {
        let k = frame_key(f);
        match self.credits.get_mut(&k) {
            Some((n, t)) if now.saturating_sub(*t) <= ECHO_MS && *n > 0 => {
                *n -= 1;
                if *n == 0 {
                    self.credits.remove(&k);
                }
                true
            }
            _ => false,
        }
    }
}

/// One line about a frame: src, dst, ethertype, how it reached us (`pkttype`: 0 host, 1 broadcast, 2 multicast, 3 other host, 4 outgoing).
pub fn describe_frame(f: &[u8], pkttype: u8) -> String {
    if f.len() < 14 {
        return format!("short frame ({} bytes)", f.len());
    }
    let kind = match pkttype {
        0 => "host",
        1 => "broadcast",
        2 => "multicast",
        3 => "otherhost",
        4 => "outgoing",
        _ => "?",
    };
    format!(
        "src={} dst={} ethertype=0x{:04x} len={} pkttype={kind}",
        mac_str(f[6..12].try_into().unwrap()),
        mac_str(f[0..6].try_into().unwrap()),
        u16::from_be_bytes([f[12], f[13]]),
        f.len()
    )
}

fn rx_packets(wan: &str) -> u64 {
    std::fs::read_to_string(format!("/sys/class/net/{wan}/statistics/rx_packets"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn poll_readable(fd: RawFd, ms: u64) {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll on one valid pollfd
    unsafe { libc::poll(&mut p, 1, ms as i32) };
}

fn udp_listener(sock: UdpSocket, secret: String, tx: mpsc::Sender<Ev>) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buf = [0u8; 2048];
    while !STOP.load(Ordering::Relaxed) {
        if let Ok(n) = sock.recv(&mut buf) {
            let Ok(text) = std::str::from_utf8(&buf[..n]) else {
                continue;
            };
            let ev = if text.starts_with("HGW1 ") {
                crate::ha_wan::parse_lease_line(text, &secret).map(Ev::Lease)
            } else {
                PeerMsg::parse(text, &secret).map(Ev::Msg)
            };
            if let Some(ev) = ev {
                if tx.send(ev).is_err() {
                    return;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the kernel side
// ---------------------------------------------------------------------------

fn nft(script: &str) -> Result<(), String> {
    let mut c = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn nft: {e}"))?;
    c.stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .map_err(|e| format!("nft stdin: {e}"))?;
    let o = c.wait_with_output().map_err(|e| format!("nft wait: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ))
    }
}

/// Load the closed gate. One nft transaction: `add` makes sure the table exists, `delete` removes it
/// with whatever lease element it holds, then it is defined again. There is no instant at which the
/// device has no gate, so installing (or re-installing after a crash) never opens the WAN. The
/// ruleset belongs to the boot sequence (`ha_gate install`, before the WAN link comes up): a process
/// that is not running yet must not mean an open line.
pub fn install_ruleset(wan: &str) -> Result<(), String> {
    nft(&format!(
        "add table netdev {GATE_TABLE}\ndelete table netdev {GATE_TABLE}\n{}",
        render_ruleset(wan)
    ))
}

/// Install the closed gate table unless one is already there (a running owner must not lose its element when a boot unit runs again).
pub fn install_ruleset_if_missing(wan: &str) -> Result<(), String> {
    let there = Command::new("nft")
        .args(["list", "table", "netdev", GATE_TABLE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if there {
        return Ok(());
    }
    install_ruleset(wan)
}

/// Close the gate: netlink first, the `nft` binary if the socket fails (closing must not depend on one path).
fn flush_gate(nl: &mut Nl) -> Result<(), String> {
    nl.flush(GATE_TABLE, "owner")
        .or_else(|_| nft(&render_flush()))
}

fn read_flag(ctl: &Path, name: &str, default: bool) -> bool {
    match std::fs::read_to_string(ctl.join(name)) {
        Ok(s) => s.trim() == "1",
        Err(_) => default,
    }
}

/// Entries in the internal cache of our conntrackd (what a peer that resyncs from us will be sent). A helper thread reads it every 500 ms, so a
/// slow or hung conntrackd can never stall the gate's own tick. None: no state sync configured or not readable.
fn ct_cache_count() -> Option<u32> {
    use std::sync::atomic::AtomicI64;
    static V: AtomicI64 = AtomicI64::new(-1);
    static START: std::sync::Once = std::sync::Once::new();
    START.call_once(|| {
        std::thread::spawn(|| loop {
            let bin = std::env::var("PATRONUS_HA_CONNTRACKD")
                .unwrap_or_else(|_| "/usr/sbin/conntrackd".into());
            let conf = std::env::var("PATRONUS_HA_CONNTRACKD_CONF")
                .unwrap_or_else(|_| "/etc/conntrackd/conntrackd.conf".into());
            let v = std::process::Command::new(&bin)
                .args(["-C", &conf, "-s", "cache"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| parse_internal_cache(&String::from_utf8_lossy(&o.stdout)));
            V.store(v.map_or(-1, i64::from), Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(500));
        });
    });
    u32::try_from(V.load(Ordering::SeqCst)).ok()
}

/// `cache:internal\tactive objects:\t\t 5` of `conntrackd -s cache`.
pub fn parse_internal_cache(out: &str) -> Option<u32> {
    let mut in_internal = false;
    for l in out.lines() {
        if l.starts_with("cache:") {
            in_internal = l.starts_with("cache:internal");
        }
        if in_internal && l.contains("active objects:") {
            return l.rsplit(':').next()?.trim().parse().ok();
        }
    }
    None
}

fn carrier(wan: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{wan}/carrier")).is_ok_and(|s| s.trim() == "1")
}

fn write_atomic(p: &Path, s: &str) {
    let tmp = p.with_extension("tmp");
    if std::fs::write(&tmp, s).is_ok() {
        let _ = std::fs::rename(&tmp, p);
    }
}

fn log(msg: &str) {
    eprintln!("{} ha-gate: {msg}", mono_ms());
}

pub fn main_args(args: impl Iterator<Item = String>) -> i32 {
    match run_cli(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ha-gate: {e}");
            2
        }
    }
}

fn run_cli(args: impl Iterator<Item = String>) -> Result<(), String> {
    let args: Vec<String> = args.collect();
    match args.first().map(String::as_str) {
        Some("ruleset") => {
            print!(
                "{}",
                render_ruleset(args.get(1).map(String::as_str).unwrap_or("wan0"))
            );
            return Ok(());
        }
        Some("install-if-missing") => {
            return install_ruleset_if_missing(
                args.get(1)
                    .ok_or("install-if-missing needs the WAN device")?,
            )
        }
        Some("install") => {
            return install_ruleset(args.get(1).ok_or("install needs the WAN device")?)
        }
        Some("nl-renew") => {
            let mac = parse_mac(args.get(1).ok_or("nl-renew MAC MS")?).ok_or("bad MAC")?;
            let ms = args
                .get(2)
                .and_then(|v| v.parse().ok())
                .ok_or("nl-renew MAC MS")?;
            let t = mono_ms();
            Nl::open()?.renew(GATE_TABLE, "owner", mac, ms)?;
            println!("renewed in {} ms", mono_ms() - t);
            return Ok(());
        }
        Some("nl-flush") => return Nl::open()?.flush(GATE_TABLE, "owner"),
        _ => {}
    }
    let run = Run::from_args(args.into_iter())?;
    serve(run)
}

pub fn serve(run: Run) -> Result<(), String> {
    std::fs::create_dir_all(&run.ctl).map_err(|e| format!("ctl dir: {e}"))?;
    if let Some(d) = run.state_file.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    // SAFETY: installing a handler that only stores to an atomic
    unsafe {
        libc::signal(libc::SIGTERM, on_term as *const () as usize);
        libc::signal(libc::SIGINT, on_term as *const () as usize);
    }
    install_ruleset(&run.wan)?;
    let persisted = std::fs::read_to_string(&run.state_file)
        .map(|s| State::parse(&s))
        .unwrap_or_default();
    let boot = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);
    // A gate that finds an owner marker was killed while it owned the WAN: the `want` it finds may be that of the dead life
    // (keepalived died with it, the supervisor has not written 0 yet). Ignore `want` for a moment so that the answer is
    // the current one, then do the full listen and probe like any take-over.
    let respawn_hold_until =
        (persisted.phase == crate::ha_fence::Phase::Owner).then(|| mono_ms() + RESPAWN_HOLD_MS);
    let mut gate = Gate::new(run.cfg.clone(), persisted, mono_ms());
    // an owner marker found at boot is a previous life; write what we start as
    write_atomic(&run.state_file, &gate.st.render());

    let rx_fd = raw_socket(&run.wan).map_err(|e| format!("rx socket on {}: {e}", run.wan))?;
    attach_filter(rx_fd, &run.shared_mac).map_err(|e| format!("socket filter: {e}"))?;
    set_nonblock(rx_fd);
    let tx_fd = raw_socket(&run.wan).map_err(|e| format!("tx socket on {}: {e}", run.wan))?;
    let (tx, rx) = mpsc::channel::<Ev>();
    let mut socks: Vec<(UdpSocket, String)> = vec![];
    for (local, peer) in [
        (&run.sync_local, &run.sync_peer),
        (&run.lan_local, &run.lan_peer),
    ] {
        if let (Some(l), Some(p)) = (local, peer) {
            // the sync / LAN address may come up a moment after the gate starts (start order against the interface applier, bench s12):
            // wait for it instead of exiting and being restarted
            let mut waited = 0;
            let s = loop {
                match UdpSocket::bind(l) {
                    Ok(s) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable && waited < 120 => {
                        if waited == 0 {
                            log(&format!("bind {l}: address not there yet, waiting for it"));
                        }
                        waited += 1;
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    Err(e) => return Err(format!("bind {l}: {e}")),
                }
            };
            let rs = s.try_clone().map_err(|e| e.to_string())?;
            let (secret, t) = (run.cfg.secret.clone(), tx.clone());
            std::thread::spawn(move || udp_listener(rs, secret, t));
            socks.push((s, p.clone()));
        }
    }

    // what this member's WAN holds, rendered for the peer every 3 s (a thread: `ip` must never delay the gate's refresh)
    let lease_text: std::sync::Arc<std::sync::Mutex<Option<String>>> = Default::default();
    {
        let (slot, wan, secret) = (lease_text.clone(), run.wan.clone(), run.cfg.secret.clone());
        std::thread::spawn(move || {
            while !STOP.load(Ordering::Relaxed) {
                let line =
                    crate::ha_wan::capture(&wan).map(|l| crate::ha_wan::lease_line(&l, &secret));
                if let Ok(mut g) = slot.lock() {
                    *g = line;
                }
                for _ in 0..30 {
                    if STOP.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
    }
    let mut echo = Echo::default();
    let mut beacon_seq = 0u64;
    let mut next_tick = mono_ms();
    let mut last_status = String::new();
    let mut last_rx = rx_packets(&run.wan);
    log(&format!(
        "started node={} rank={} wan={} window={}ms refresh={}ms probe={}ms",
        run.cfg.node,
        run.cfg.rank,
        run.wan,
        run.cfg.window_ms,
        run.cfg.refresh_ms,
        run.cfg.probe_ms
    ));

    let mut nl = Nl::open()?;
    let mac = run.shared_mac;
    // `t_dec`: when the decision behind this action list was taken. A renewal that reaches the kernel later
    // than `exec_lag_ms` after that was decided before a stall (SIGSTOP, a paused VM, a starved scheduler)
    // and must not be executed: the peer may own the line by now. The same check runs again right after the
    // kernel call; a renewal that turned stale in between is undone at once. What remains is the few
    // instructions between the first check and the `send` (see ha_gate_nl.rs and docs/HA-GATE.md).
    let exec = |gate: &mut Gate, nl: &mut Nl, acts: Vec<Act>, beacon_seq: &mut u64, t_dec: u64| {
        let lag = run.cfg.exec_lag_ms();
        for a in acts {
            let r = match a {
                Act::Renew => {
                    if mono_ms() > t_dec + lag {
                        Err(format!(
                            "renewal decided {} ms ago is stale (limit {lag} ms)",
                            mono_ms() - t_dec
                        ))
                    } else {
                        nl.renew(GATE_TABLE, "owner", mac, run.cfg.window_ms)
                            .and_then(|_| {
                                if mono_ms() > t_dec + lag {
                                    Err(format!(
                                        "renewal turned stale during the kernel call ({} ms)",
                                        mono_ms() - t_dec
                                    ))
                                } else {
                                    send_beacon(tx_fd, &run, Kind::Own, gate.epoch(), beacon_seq)
                                }
                            })
                    }
                }
                Act::Flush => flush_gate(nl),
                Act::TableWait => {
                    crate::ha_awake::mark_unconfirmed(&run.ctl, "gate");
                    Ok(())
                }
                Act::Beacon(k) => send_beacon(tx_fd, &run, k, gate.epoch(), beacon_seq),
                Act::Persist(s) => {
                    write_atomic(&run.state_file, &s.render());
                    Ok(())
                }
                Act::Log(l) => {
                    log(&l);
                    Ok(())
                }
            };
            if let Err(e) = r {
                log(&format!("ERROR {e}: closing the gate"));
                for b in gate.io_error(mono_ms()) {
                    match b {
                        Act::Flush => {
                            let _ = flush_gate(nl);
                        }
                        Act::Persist(s) => write_atomic(&run.state_file, &s.render()),
                        Act::Log(l) => log(&l),
                        _ => {}
                    }
                }
                return;
            }
        }
    };

    let mut seen: Vec<Seen> = Vec::new();
    let mut was_open = false;
    while !STOP.load(Ordering::SeqCst) {
        poll_readable(rx_fd, next_tick.saturating_sub(mono_ms()).min(50));
        // Every frame that reached the socket before this instant is processed BEFORE any decision
        // below. A stall (a slow nft, a starved process) therefore never lets a decision overtake the
        // beacons that arrived meanwhile.
        seen.clear();
        if let Err(e) = drain_frames(rx_fd, &run.cfg.secret, &mut echo, &mut seen) {
            log(&format!("ERROR {e}: gate closed, exiting"));
            let _ = flush_gate(&mut nl);
            return Err(e);
        }
        for s in seen.drain(..) {
            if matches!(s, Seen::Beacon(_) | Seen::SharedData) {
                crate::ha_awake::peer_heard(&run.ctl);
            }
            let t = mono_ms();
            let acts = gate.frame(t, s);
            exec(&mut gate, &mut nl, acts, &mut beacon_seq, t);
        }
        while let Ok(ev) = rx.try_recv() {
            match ev {
                Ev::Msg(m) => {
                    crate::ha_awake::peer_heard(&run.ctl);
                    match m.ctn {
                        Some(n) if m.node != run.cfg.node => {
                            write_atomic(&run.ctl.join("peer-ctn"), &format!("{n} {}\n", mono_ms()))
                        }
                        Some(_) => {}
                        None => {
                            let _ = std::fs::remove_file(run.ctl.join("peer-ctn"));
                        }
                    }
                    gate.peer_msg(mono_ms(), m);
                }
                Ev::Lease(l) => {
                    // keep what the owner holds: the new owner adopts it at a take-over (one lease, one address)
                    let l = crate::ha_wan::stamp_received(l, crate::ha_wan::now_s());
                    if let Ok(j) = serde_json::to_string(&l) {
                        write_atomic(Path::new(crate::ha_wan::PEER_LEASE_FILE), &j);
                    }
                }
            }
        }
        // The gate just opened: tell the LAN who the router is. A member that stayed VRRP master through a pause (or a
        // gate restart) gets no keepalived notify, so nobody else would move the switch's entry for the virtual MAC
        // back from the peer's port (measured: v6 hole of 11 to 30 s after a hand-back).
        let open_now = matches!(gate.mode, Mode::Open);
        if open_now && !was_open {
            std::thread::spawn(announce_router_everywhere);
        }
        was_open = open_now;
        let now = mono_ms();
        if now >= next_tick {
            // the medium is alive when the NIC received anything since the last tick (modem chatter,
            // router advertisements, the peer's beacons): our receive path demonstrably works
            let rxp = rx_packets(&run.wan);
            if rxp != last_rx {
                gate.frame(now, Seen::Modem);
                last_rx = rxp;
            }
            let inp = Inputs {
                want: read_flag(&run.ctl, "want", false)
                    && respawn_hold_until.is_none_or(|t| mono_ms() >= t),
                carrier: carrier(&run.wan),
                ctn: ct_cache_count(),
                local_fault: read_flag(&run.ctl, "fault", false),
                provider_up: read_flag(&run.ctl, "provider", true),
                force: read_flag(&run.ctl, "force", false),
                table_pending: crate::ha_awake::must_wait(&run.ctl).is_some(),
            };
            let t_dec = mono_ms();
            let acts = gate.tick(t_dec, wall_ms(run.wall_offset_file.as_deref()), &inp);
            exec(&mut gate, &mut nl, acts, &mut beacon_seq, t_dec);
            let msg = gate.my_msg(boot, &inp).render(&run.cfg.secret);
            for (s, p) in &socks {
                let _ = s.send_to(msg.as_bytes(), p);
            }
            if matches!(gate.mode, Mode::Open) {
                if let Some(line) = lease_text.lock().ok().and_then(|g| g.clone()) {
                    for (s, p) in &socks {
                        let _ = s.send_to(line.as_bytes(), p);
                    }
                }
            }
            let st = format!(
                "mode={} open={} epoch={} opens={} takeovers={} conflicts={} t={}\n",
                match gate.mode {
                    Mode::Closed => "closed",
                    Mode::Listen => "listen",
                    Mode::Probe { .. } => "probe",
                    Mode::Open => "open",
                },
                gate.is_open() as u8,
                gate.epoch(),
                gate.opens,
                gate.takeovers,
                gate.conflicts,
                mono_ms()
            );
            if st != last_status {
                write_atomic(&run.ctl.join("status"), &st);
                last_status = st;
            }
            next_tick = mono_ms() + run.cfg.refresh_ms;
        }
    }
    // planned stop: close first, then say goodbye
    let _ = flush_gate(&mut nl);
    let _ = send_beacon(tx_fd, &run, Kind::Bye, gate.epoch(), &mut beacon_seq);
    log("stopped");
    Ok(())
}

/// Neighbour advertisements for the shared router link-local on every `hav6_*` identity device that holds it (the standby
/// does not hold it: the send fails and is ignored). Safe to repeat; it only refreshes what clients and switches know.
fn announce_router_everywhere() {
    let Ok(rd) = std::fs::read_dir("/sys/class/net") else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with("hav6_") {
            let _ = crate::ha_ndisc::announce_router(&n, crate::ha_identity::ROUTER_LL, 3);
        }
    }
}

fn send_beacon(fd: RawFd, run: &Run, kind: Kind, epoch: u64, seq: &mut u64) -> Result<(), String> {
    *seq += 1;
    let b = Beacon {
        kind,
        node: run.cfg.node.clone(),
        epoch,
        seq: *seq,
    };
    let f = b.frame(run.member_mac, &run.cfg.secret);
    // SAFETY: send on a bound AF_PACKET socket from a valid buffer
    let n = unsafe { libc::send(fd, f.as_ptr() as *const libc::c_void, f.len(), 0) };
    if n < 0 {
        return Err(format!("beacon send: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_internal_cache_count_is_read_from_the_stats() {
        let out = "cache:internal\tactive objects:\t\t           5\n\tactive/total entries:\t\t           5/           5\n\ncache:external\tactive objects:\t\t        6189\n";
        assert_eq!(super::parse_internal_cache(out), Some(5));
        assert_eq!(super::parse_internal_cache("nothing"), None);
    }

    use super::*;

    #[test]
    fn a_reflected_copy_of_our_own_frame_is_not_a_second_speaker() {
        let mut e = Echo::default();
        let own = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x86, 0xdd, 1, 2];
        let other = [9u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x86, 0xdd, 1, 2];
        assert!(!e.reflected(&own, 0), "never sent");
        e.sent(&own, 100);
        assert!(
            !e.reflected(&other, 150),
            "a different frame is a foreign one"
        );
        assert!(e.reflected(&own, 150), "the copy of ours");
        assert!(!e.reflected(&own, 160), "one credit per send");
        e.sent(&own, 200);
        assert!(!e.reflected(&own, 200 + ECHO_MS + 1), "too old");
    }

    #[test]
    fn a_frame_is_described_with_how_it_reached_us() {
        let mut f = vec![0u8; 20];
        f[0..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 2]);
        f[6..12].copy_from_slice(&[0xaa, 1, 0x99, 0x8b, 0x4c, 0x6f]);
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let d = describe_frame(&f, 2);
        assert_eq!(
            d,
            "src=aa:01:99:8b:4c:6f dst=33:33:00:00:00:02 ethertype=0x86dd len=20 pkttype=multicast"
        );
        assert!(describe_frame(&f[..5], 0).starts_with("short frame"));
    }
}

#[cfg(test)]
mod chatter_tests {
    use super::is_link_chatter;

    fn frame(src: [u8; 16], hbh: bool, icmp_type: u8) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend([0x86, 0xdd]);
        f.extend([0x60, 0, 0, 0, 0, 24, if hbh { 0 } else { 58 }, 1]);
        f.extend(src);
        f.extend([
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0x8b, 0x4c, 0x6f,
        ]);
        if hbh {
            f.extend([58, 0, 5, 2, 0, 0, 1, 0]);
        }
        f.extend([icmp_type, 0, 0, 0, 0, 0, 0, 0]);
        f
    }

    #[test]
    fn dad_and_mld_from_a_coming_up_nic_are_chatter_but_real_traffic_is_not() {
        let unspec = [0u8; 16];
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        let mut global = [0u8; 16];
        global[0] = 0x20;
        assert!(is_link_chatter(&frame(unspec, false, 135)));
        assert!(is_link_chatter(&frame(unspec, true, 143)));
        assert!(is_link_chatter(&frame(ll, true, 143)));
        assert!(
            !is_link_chatter(&frame(ll, false, 135)),
            "a solicitation from a real address is routing traffic"
        );
        assert!(!is_link_chatter(&frame(global, false, 128)));
        assert!(!is_link_chatter(&frame(unspec, false, 128)));
        assert!(!is_link_chatter(&[0u8; 20]));
    }
}
