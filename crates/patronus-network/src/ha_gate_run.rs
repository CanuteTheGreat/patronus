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
use std::io::Write;
use std::net::UdpSocket;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

pub fn mono_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: plain libc call with a valid out pointer
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

fn wall_ms(offset_file: Option<&Path>) -> u64 {
    let real = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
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
    let p: Vec<u8> = s.split(':').filter_map(|x| u8::from_str_radix(x, 16).ok()).collect();
    <[u8; 6]>::try_from(p).ok()
}

pub fn mac_str(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

impl Run {
    pub fn from_args(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut kv = std::collections::HashMap::new();
        for a in args {
            let (k, v) = a.split_once('=').ok_or(format!("argument `{a}` is not key=value"))?;
            kv.insert(k.to_string(), v.to_string());
        }
        let get = |k: &str| kv.get(k).cloned().ok_or(format!("missing {k}="));
        let node = get("node")?;
        let peer = get("peer")?;
        if node == peer {
            return Err("node and peer must differ".into());
        }
        let secret = std::fs::read_to_string(get("secret_file")?).map_err(|e| format!("secret_file: {e}"))?;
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
        num("damp_base_ms", &mut cfg.damp_base_ms)?;
        num("fault_clear_ms", &mut cfg.fault_clear_ms)?;
        cfg.validate()?;
        let mac = |k: &str| parse_mac(&get(k)?).ok_or(format!("{k}= is not a MAC"));
        Ok(Run {
            cfg,
            wan: get("wan")?,
            shared_mac: mac("shared_mac")?,
            member_mac: mac("member_mac")?,
            ctl: PathBuf::from(get("ctl")?),
            state_file: PathBuf::from(kv.get("state").cloned().unwrap_or_else(|| STATE_FILE.into())),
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
        if libc::bind(fd, &sll as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as u32) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

enum Ev {
    Frame(Seen),
    Msg(PeerMsg),
}

fn listener(fd: RawFd, run: Run, tx: mpsc::Sender<Ev>) {
    let tv = libc::timeval { tv_sec: 0, tv_usec: 50_000 };
    // SAFETY: setsockopt with a valid timeval
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32);
    }
    let mut buf = vec![0u8; 4096];
    while !STOP.load(Ordering::Relaxed) {
        // SAFETY: recvfrom into our own buffer; sll receives the packet type
        let (n, outgoing) = unsafe {
            let mut sll: libc::sockaddr_ll = std::mem::zeroed();
            let mut l = std::mem::size_of::<libc::sockaddr_ll>() as u32;
            let n = libc::recvfrom(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0, &mut sll as *mut _ as *mut libc::sockaddr, &mut l);
            (n, sll.sll_pkttype == libc::PACKET_OUTGOING)
        };
        if n < 14 || outgoing {
            continue;
        }
        let f = &buf[..n as usize];
        let seen = if f[12..14] == BEACON_ETHERTYPE.to_be_bytes() && f[0..6] == BEACON_DST {
            match Beacon::parse(f, &run.cfg.secret) {
                Some(b) => Seen::Beacon(b),
                None => continue, // unsigned noise on our ethertype proves nothing
            }
        } else if f[6..12] == run.shared_mac {
            Seen::SharedData
        } else {
            Seen::Modem
        };
        if tx.send(Ev::Frame(seen)).is_err() {
            return;
        }
    }
}

fn udp_listener(sock: UdpSocket, secret: String, tx: mpsc::Sender<Ev>) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buf = [0u8; 512];
    while !STOP.load(Ordering::Relaxed) {
        if let Ok(n) = sock.recv(&mut buf) {
            if let Some(m) = std::str::from_utf8(&buf[..n]).ok().and_then(|s| PeerMsg::parse(s, &secret)) {
                if tx.send(Ev::Msg(m)).is_err() {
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
    c.stdin.take().unwrap().write_all(script.as_bytes()).map_err(|e| format!("nft stdin: {e}"))?;
    let o = c.wait_with_output().map_err(|e| format!("nft wait: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("nft: {}", String::from_utf8_lossy(&o.stderr).trim()))
    }
}

/// Load the closed gate. One nft transaction: `add` makes sure the table exists, `delete` removes it
/// with whatever lease element it holds, then it is defined again. There is no instant at which the
/// device has no gate, so installing (or re-installing after a crash) never opens the WAN. The
/// ruleset belongs to the boot sequence (`ha_gate install`, before the WAN link comes up): a process
/// that is not running yet must not mean an open line.
pub fn install_ruleset(wan: &str) -> Result<(), String> {
    nft(&format!("add table netdev {GATE_TABLE}\ndelete table netdev {GATE_TABLE}\n{}", render_ruleset(wan)))
}

fn read_flag(ctl: &Path, name: &str, default: bool) -> bool {
    match std::fs::read_to_string(ctl.join(name)) {
        Ok(s) => s.trim() == "1",
        Err(_) => default,
    }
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
            print!("{}", render_ruleset(args.get(1).map(String::as_str).unwrap_or("wan0")));
            return Ok(());
        }
        Some("install") => return install_ruleset(args.get(1).ok_or("install needs the WAN device")?),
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
        libc::signal(libc::SIGTERM, on_term as usize);
        libc::signal(libc::SIGINT, on_term as usize);
    }
    install_ruleset(&run.wan)?;
    let persisted = std::fs::read_to_string(&run.state_file).map(|s| State::parse(&s)).unwrap_or_default();
    let boot = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(1);
    let mut gate = Gate::new(run.cfg.clone(), persisted, mono_ms());
    // an owner marker found at boot is a previous life; write what we start as
    write_atomic(&run.state_file, &gate.st.render());

    let rx_fd = raw_socket(&run.wan).map_err(|e| format!("rx socket on {}: {e}", run.wan))?;
    let tx_fd = raw_socket(&run.wan).map_err(|e| format!("tx socket on {}: {e}", run.wan))?;
    let (tx, rx) = mpsc::channel::<Ev>();
    {
        let (r, t) = (run.clone(), tx.clone());
        std::thread::spawn(move || listener(rx_fd, r, t));
    }
    let mut socks: Vec<(UdpSocket, String)> = vec![];
    for (local, peer) in [(&run.sync_local, &run.sync_peer), (&run.lan_local, &run.lan_peer)] {
        if let (Some(l), Some(p)) = (local, peer) {
            let s = UdpSocket::bind(l).map_err(|e| format!("bind {l}: {e}"))?;
            let rs = s.try_clone().map_err(|e| e.to_string())?;
            let (secret, t) = (run.cfg.secret.clone(), tx.clone());
            std::thread::spawn(move || udp_listener(rs, secret, t));
            socks.push((s, p.clone()));
        }
    }

    let mut beacon_seq = 0u64;
    let mut next_tick = mono_ms();
    let mut last_status = String::new();
    log(&format!("started node={} rank={} wan={} window={}ms refresh={}ms probe={}ms", run.cfg.node, run.cfg.rank, run.wan, run.cfg.window_ms, run.cfg.refresh_ms, run.cfg.probe_ms));

    let mut exec = |gate: &mut Gate, acts: Vec<Act>, beacon_seq: &mut u64| {
        for a in acts {
            let r = match a {
                Act::Renew => nft(&render_renew(&mac_str(&run.shared_mac), run.cfg.window_ms)).and_then(|_| {
                    send_beacon(tx_fd, &run, Kind::Own, gate.epoch(), beacon_seq)
                }),
                Act::Flush => nft(&render_flush()),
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
                let more = gate.io_error(mono_ms());
                for b in more {
                    match b {
                        Act::Flush => {
                            let _ = nft(&render_flush());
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

    while !STOP.load(Ordering::SeqCst) {
        let now = mono_ms();
        let wait = next_tick.saturating_sub(now).min(50);
        match rx.recv_timeout(Duration::from_millis(wait)) {
            Ok(Ev::Frame(seen)) => {
                let acts = gate.frame(mono_ms(), seen);
                exec(&mut gate, acts, &mut beacon_seq);
            }
            Ok(Ev::Msg(m)) => {
                gate.peer_msg(mono_ms(), m);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        let now = mono_ms();
        if now >= next_tick {
            let inp = Inputs {
                want: read_flag(&run.ctl, "want", false),
                carrier: carrier(&run.wan),
                local_fault: read_flag(&run.ctl, "fault", false),
                provider_up: read_flag(&run.ctl, "provider", true),
                force: read_flag(&run.ctl, "force", false),
            };
            let acts = gate.tick(now, wall_ms(run.wall_offset_file.as_deref()), &inp);
            exec(&mut gate, acts, &mut beacon_seq);
            let msg = gate.my_msg(boot, &inp).render(&run.cfg.secret);
            for (s, p) in &socks {
                let _ = s.send_to(msg.as_bytes(), p);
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
    let _ = nft(&render_flush());
    let _ = send_beacon(tx_fd, &run, Kind::Bye, gate.epoch(), &mut beacon_seq);
    log("stopped");
    Ok(())
}

fn send_beacon(fd: RawFd, run: &Run, kind: Kind, epoch: u64, seq: &mut u64) -> Result<(), String> {
    *seq += 1;
    let b = Beacon { kind, node: run.cfg.node.clone(), epoch, seq: *seq };
    let f = b.frame(run.member_mac, &run.cfg.secret);
    // SAFETY: send on a bound AF_PACKET socket from a valid buffer
    let n = unsafe { libc::send(fd, f.as_ptr() as *const libc::c_void, f.len(), 0) };
    if n < 0 {
        return Err(format!("beacon send: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}
