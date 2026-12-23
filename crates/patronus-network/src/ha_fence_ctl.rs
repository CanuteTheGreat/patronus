//! The ha-fence controller: peer-view sync protocol, the pure decision step and the I/O runner.
//!
//! * [`PeerMsg`] / [`PeerTracker`]: every member sends a small authenticated datagram over the
//!   sync link ten times a second (`HAF1 node seq gen phase master wan_down tag`). The tracker
//!   turns what it hears into a [`PeerView`]: *released* needs a fresh message saying the peer's
//!   WAN is down and it is not owner; *dead on every path* needs the sync link silent for the
//!   fence timeout AND the WAN quiet probe to say the peer's WAN is silent.
//! * [`Controller::step`]: pure. Inputs (time, VRRP role, peer view, carrier, readiness) in,
//!   ordered [`Action`]s out. WAN down always comes first.
//! * [`run`]: the loop (`patronus ha-fence run`): 50 ms ticks, renews the in-kernel egress
//!   allowances, executes the actions, exchanges peer messages.
//!
//! Config: `/etc/patronus/ha-fence.conf` (key=value). See docs/HA-HOUSE-ROUTER.md.

use crate::ha_fence::{self as f, PeerView, Phase, Readiness, State, Watchdog};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const READY: &str = "/run/patronus/ha-fence-ready";
pub const CONF_FILE: &str = "/etc/patronus/ha-fence.conf";
pub const PEER_PORT: u16 = 3781;
pub const TICK_MS: u64 = 50;
pub const SEND_EVERY_MS: u64 = 100;
/// A peer message older than this is stale (it proves nothing about the peer's WAN now).
pub const FRESH_MS: u64 = 600;
pub const DEFAULT_FENCE_TIMEOUT_MS: u64 = 1500;
/// A WAN carrier that is gone this long after bring-up makes the owner hand over.
/// A successful WAN quiet probe stays valid this long.
pub const PROBE_VALID_MS: u64 = 3000;
pub const CARRIER_GRACE_MS: u64 = 2000;
/// After a carrier-loss hand-over keepalived is restarted (as a backup) this much later.
pub const CARRIER_RETRY_MS: u64 = 10_000;
/// No-owner watchdog: both members alive and talking, neither holding the WAN, for this long
/// means VRRP is stuck (a split or stalled election). The pair then breaks the tie itself:
/// the winner restarts keepalived clean, the loser is held out (superseded) until the winner
/// owns the WAN. Documented bound in docs/HA-HOUSE-ROUTER.md ("No-owner recovery").
pub const NO_OWNER_MS: u64 = 15_000;
/// Maintenance hand-off: this member is in maintenance (keepalived priority = MAINTENANCE_PRIORITY), still
/// owns the WAN, and its peer is alive, released and a plain backup for this long: the owner hands the WAN
/// over (WAN down, keepalived stopped so the peer sees the priority-0 advert). Without it a restart in the
/// middle of the peer's post-resume hold left the maintenance member as the owner for good: the peer has the
/// higher priority but runs `nopreempt` (f-cyc1 cycle 8: 86 s until the operator's `maintenance off`).
pub const HANDOFF_MS: u64 = 5_000;

// ---------------------------------------------------------------------------
// peer-view sync protocol
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerMsg {
    pub node: String,
    pub seq: u64,
    pub generation: u64,
    pub phase: Phase,
    pub master: bool,
    pub wan_down: bool,
}

fn phase_word(p: Phase) -> &'static str {
    match p {
        Phase::Backup => "backup",
        Phase::Owner => "owner",
        Phase::Superseded => "superseded",
    }
}

fn tag(secret: &str, body: &str) -> String {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    h.update(b"\n");
    h.update(body.as_bytes());
    h.finalize()[..12]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl PeerMsg {
    pub fn render(&self, secret: &str) -> String {
        let body = format!(
            "HAF1 node={} seq={} gen={} phase={} master={} wan_down={}",
            self.node,
            self.seq,
            self.generation,
            phase_word(self.phase),
            self.master as u8,
            self.wan_down as u8
        );
        format!("{body} tag={}", tag(secret, &body))
    }

    /// `None` for anything malformed or not signed with `secret`.
    pub fn parse(line: &str, secret: &str) -> Option<Self> {
        let line = line.trim();
        let (body, t) = line.rsplit_once(" tag=")?;
        if t != tag(secret, body) {
            return None;
        }
        let mut it = body.split_whitespace();
        if it.next()? != "HAF1" {
            return None;
        }
        let kv: HashMap<&str, &str> = it.filter_map(|x| x.split_once('=')).collect();
        let phase = match *kv.get("phase")? {
            "owner" => Phase::Owner,
            "superseded" => Phase::Superseded,
            "backup" => Phase::Backup,
            _ => return None,
        };
        Some(Self {
            node: kv.get("node")?.to_string(),
            seq: kv.get("seq")?.parse().ok()?,
            generation: kv.get("gen")?.parse().ok()?,
            phase,
            master: *kv.get("master")? == "1",
            wan_down: *kv.get("wan_down")? == "1",
        })
    }
}

/// What the sync link says about the peer.
#[derive(Debug)]
pub struct PeerTracker {
    started: u64,
    fence_ms: u64,
    last: Option<(u64, PeerMsg)>,
    /// when this member became VRRP master (continuously). "Released" needs a peer message that
    /// arrived after that claim, from a peer that is not itself claiming master: two members
    /// booting at once both go VRRP master for a moment and each would otherwise take the other's
    /// pre-claim "WAN down" message as proof.
    claim: Option<u64>,
    /// this member's node name (tie-break between two superseded members)
    own_node: String,
}

impl PeerTracker {
    pub fn new(now: u64, fence_ms: u64) -> Self {
        Self {
            started: now,
            fence_ms,
            last: None,
            claim: None,
            own_node: String::new(),
        }
    }

    pub fn set_own_node(&mut self, node: &str) {
        self.own_node = node.to_string();
    }

    /// Tell the tracker whether we are VRRP master now (call once per tick, before `view`).
    pub fn set_master(&mut self, now: u64, master: bool) {
        match (master, self.claim) {
            (true, None) => self.claim = Some(now),
            (false, Some(_)) => self.claim = None,
            _ => {}
        }
    }

    pub fn record(&mut self, now: u64, m: PeerMsg) {
        self.last = Some((now, m));
    }

    /// `quiet`: the WAN quiet probe (false when none is configured) says the peer's WAN
    /// carries no frames of the shared MAC.
    pub fn view(&self, now: u64, quiet: bool) -> PeerView {
        match &self.last {
            Some((t, m)) if now.saturating_sub(*t) < FRESH_MS => PeerView {
                generation: Some(m.generation),
                is_master: m.phase == Phase::Owner && m.master,
                released: m.wan_down
                    && m.phase != Phase::Owner
                    && !m.master
                    && self.claim.is_none_or(|c| *t > c),
                dead_on_every_path: false,
                superseded: m.phase == Phase::Superseded,
                peer_wins_tie: m.node.as_str() < self.own_node.as_str(),
                alive_no_owner: m.wan_down && m.phase != Phase::Owner,
            },
            Some((t, m)) => PeerView {
                generation: Some(m.generation),
                is_master: false,
                released: false,
                dead_on_every_path: now.saturating_sub(*t) >= self.fence_ms && quiet,
                ..Default::default()
            },
            None => PeerView {
                dead_on_every_path: now.saturating_sub(self.started) >= self.fence_ms && quiet,
                ..Default::default()
            },
        }
    }

    /// The peer's silence has lasted the fence timeout (the quiet probe is worth running).
    pub fn silent_for_fence(&self, now: u64) -> bool {
        let since = self.last.as_ref().map_or(self.started, |(t, _)| *t);
        now.saturating_sub(since) >= self.fence_ms
    }
}

// ---------------------------------------------------------------------------
// the pure controller step
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vrrp {
    Master,
    Backup,
    Fault,
    Unknown,
}

impl Vrrp {
    pub fn parse(word: &str) -> Self {
        match word.trim() {
            "MASTER" => Vrrp::Master,
            "BACKUP" => Vrrp::Backup,
            "FAULT" | "STOP" => Vrrp::Fault,
            _ => Vrrp::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Inputs {
    pub now: u64,
    pub wall: u64,
    pub vrrp: Vrrp,
    pub peer: PeerView,
    /// the WAN carrier (only meaningful while the WAN is administratively up)
    pub carrier: bool,
    pub ready: Readiness,
    /// the old owner has been silent on the WAN for `QUIET_MS`
    pub quiet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    WanDown,
    WanUp,
    /// refresh the in-kernel allowances (`owner`: egress of the shared MAC, `l2`: ARP/NA,
    /// `vrrp`: VRRP adverts). All false = flush everything.
    Renew {
        owner: bool,
        l2: bool,
        vrrp: bool,
    },
    StopKeepalived,
    StartKeepalived {
        superseded: bool,
    },
    /// raise the running keepalived to the owner priority for this generation (reload)
    SetPriority(u8),
    /// back to the configured priority (delta 0)
    ClearPriority,
    Announce,
    ServicesStart,
    ServicesStop,
    Persist(State),
}

#[derive(Debug)]
pub struct Controller {
    pub st: State,
    wd: Watchdog,
    pub wan_up: bool,
    up_since: u64,
    services_on: bool,
    announced: bool,
    /// keepalived must be (re)started with the superseded config at the next tick
    vrrp_open: bool,
    carrier_fault: bool,
    fault_since: u64,
    /// since when both members have been alive without anybody owning the WAN
    stalled_since: Option<u64>,
    /// this member is in maintenance (set from the rendered keepalived priority at start)
    pub maintenance: bool,
    /// since when the maintenance owner has had a healthy, released peer waiting to take over
    handoff_since: Option<u64>,
}

impl Controller {
    /// `persisted` is the state file content (an owner marker found at boot is a previous life).
    pub fn new(persisted: State) -> Self {
        Self {
            st: persisted.after_boot(),
            wd: Watchdog::default(),
            wan_up: false,
            up_since: 0,
            services_on: false,
            announced: false,
            vrrp_open: true,
            carrier_fault: false,
            fault_since: 0,
            stalled_since: None,
            maintenance: false,
            handoff_since: None,
        }
    }

    /// The maintenance hand-off (see [`HANDOFF_MS`]). Same safe order as the carrier-loss hand-over:
    /// WAN down first, then keepalived is stopped (the peer sees the priority-0 advert and its own
    /// released proof), and it is restarted as a plain backup later by the carrier-retry path.
    fn maintenance_handoff(&mut self, i: &Inputs, a: &mut Vec<Action>) {
        let waiting = self.maintenance
            && self.st.phase == Phase::Owner
            && self.wan_up
            && i.peer.alive_no_owner
            && !i.peer.superseded;
        match (waiting, self.handoff_since) {
            (true, None) => self.handoff_since = Some(i.now),
            (false, Some(_)) => self.handoff_since = None,
            _ => {}
        }
        let Some(since) = self.handoff_since else {
            return;
        };
        if i.now.saturating_sub(since) < HANDOFF_MS {
            return;
        }
        self.handoff_since = None;
        self.st = self.st.on_backup();
        self.wan_up = false;
        self.announced = false;
        self.carrier_fault = true;
        self.fault_since = i.now;
        a.push(Action::WanDown);
        a.push(Action::Renew {
            owner: false,
            l2: false,
            vrrp: true,
        });
        a.push(Action::StopKeepalived);
        a.push(Action::ClearPriority);
        a.push(Action::Persist(self.st));
    }

    /// The no-owner watchdog (see [`NO_OWNER_MS`]). Safe by construction: it never raises the WAN and
    /// never writes an Owner phase. The WAN still only comes up through `on_master` with the peer's
    /// released proof; this only decides who competes for VRRP mastership again.
    fn no_owner_watchdog(&mut self, i: &Inputs, a: &mut Vec<Action>) {
        let owner_here = self.st.phase == Phase::Owner && self.wan_up;
        let stalled = !owner_here && i.peer.alive_no_owner;
        match (stalled, self.stalled_since) {
            (true, None) => self.stalled_since = Some(i.now),
            (false, Some(_)) => self.stalled_since = None,
            _ => {}
        }
        let Some(since) = self.stalled_since else {
            return;
        };
        if i.now.saturating_sub(since) < NO_OWNER_MS {
            return;
        }
        self.stalled_since = Some(i.now); // one attempt per NO_OWNER_MS
        let win = match (self.st.phase, i.peer.superseded) {
            // a member in maintenance never wins the election against a peer that is not itself held out
            _ if self.maintenance && !i.peer.superseded => false,
            (Phase::Superseded, false) => false,
            (Phase::Superseded, true) => !i.peer.peer_wins_tie,
            (_, true) => true,
            (_, false) => !i.peer.peer_wins_tie,
        };
        self.carrier_fault = false;
        self.vrrp_open = true;
        if win {
            if self.st.phase == Phase::Superseded {
                self.st.phase = Phase::Backup;
            }
            a.push(Action::Persist(self.st));
            a.push(Action::ClearPriority);
            a.push(Action::StartKeepalived { superseded: false });
        } else {
            self.st.phase = Phase::Superseded;
            a.push(Action::Persist(self.st));
            a.push(Action::SetPriority(crate::ha::MAINTENANCE_PRIORITY));
            a.push(Action::StartKeepalived { superseded: true });
        }
    }

    fn renew(&self, i: &Inputs) -> Action {
        Action::Renew {
            owner: self.st.phase == Phase::Owner && self.wan_up,
            l2: self.st.phase == Phase::Owner && self.wan_up && i.quiet,
            vrrp: self.vrrp_open,
        }
    }

    pub fn step(&mut self, i: &Inputs) -> Vec<Action> {
        let mut a = Vec::new();
        // 1. resume: whatever we were, the WAN goes down first, keepalived restarts superseded
        if self.wd.tick(i.now, i.wall) {
            self.st = self.st.on_resume();
            self.wan_up = false;
            self.announced = false;
            self.carrier_fault = false;
            a.push(Action::WanDown);
            self.vrrp_open = false;
            // the stale keepalived still runs: shut its adverts, drop its priority, then kill it
            a.push(Action::Renew {
                owner: false,
                l2: false,
                vrrp: false,
            });
            a.push(Action::SetPriority(crate::ha::MAINTENANCE_PRIORITY));
            a.push(Action::StopKeepalived);
            if self.services_on {
                self.services_on = false;
                a.push(Action::ServicesStop);
            }
            a.push(Action::Persist(self.st));
            a.push(Action::StartKeepalived { superseded: true });
            return a;
        }
        self.vrrp_open = true;
        // 2. superseded: only a re-sync (or a dead peer) turns us back into a backup
        if self.st.phase == Phase::Superseded {
            let n = self.st.on_resync(i.peer);
            if n != self.st {
                self.st = n;
                a.push(Action::Persist(n));
                a.push(Action::ClearPriority);
                a.push(Action::StartKeepalived { superseded: false });
            }
        }
        if self.carrier_fault && i.now.saturating_sub(self.fault_since) > CARRIER_RETRY_MS {
            // the WAN carrier cannot be read while the link is down: try again as a plain backup
            self.carrier_fault = false;
            a.push(Action::StartKeepalived { superseded: false });
        }
        match i.vrrp {
            Vrrp::Master => {
                let (n, allowed) = self.st.on_master(i.peer);
                if n != self.st {
                    self.st = n;
                    a.push(Action::Persist(n));
                }
                if allowed && !self.carrier_fault {
                    if !self.wan_up {
                        self.wan_up = true;
                        a.push(self.renew(i));
                        a.push(Action::WanUp);
                        a.push(Action::SetPriority(f::owner_priority(self.st.generation)));
                        self.up_since = i.now;
                        self.announced = false;
                    } else if !i.carrier && i.now.saturating_sub(self.up_since) > CARRIER_GRACE_MS {
                        // master WAN carrier loss: hand over, WAN down first
                        self.st = self.st.on_backup();
                        self.wan_up = false;
                        self.carrier_fault = true;
                        self.fault_since = i.now;
                        a.push(Action::WanDown);
                        a.push(Action::Renew {
                            owner: false,
                            l2: false,
                            vrrp: true,
                        });
                        a.push(Action::StopKeepalived);
                        a.push(Action::ClearPriority);
                        a.push(Action::Persist(self.st));
                    }
                } else if !allowed && self.wan_up {
                    self.wan_up = false;
                    a.push(Action::WanDown);
                }
            }
            Vrrp::Backup | Vrrp::Fault => {
                if self.wan_up || self.st.phase == Phase::Owner {
                    self.st = self.st.on_backup();
                    self.wan_up = false;
                    a.push(Action::WanDown);
                    a.push(Action::ClearPriority);
                    a.push(Action::Persist(self.st));
                }
            }
            Vrrp::Unknown => {}
        }
        self.maintenance_handoff(i, &mut a);
        self.no_owner_watchdog(i, &mut a);
        // 3. announce once the old owner is quiet
        if self.wan_up && !self.announced && i.quiet && self.st.phase == Phase::Owner {
            self.announced = true;
            a.push(Action::Announce);
        }
        // 4. services follow the lease
        let svc = f::services_allowed(&self.st, self.wan_up, i.ready);
        if svc && !self.services_on {
            self.services_on = true;
            a.push(Action::ServicesStart);
        } else if !svc && self.services_on {
            self.services_on = false;
            a.push(Action::ServicesStop);
        }
        a.push(self.renew(i));
        a
    }

    /// The message this member sends its peer (built after the actions ran).
    pub fn msg(&self, node: &str, seq: u64, vrrp: Vrrp) -> PeerMsg {
        PeerMsg {
            node: node.into(),
            seq,
            generation: self.st.generation,
            phase: self.st.phase,
            master: vrrp == Vrrp::Master,
            wan_down: !self.wan_up,
        }
    }
}

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Conf {
    pub managed_start: bool,
    pub node: String,
    pub wan_dev: String,
    pub wan_mac: String,
    pub lan_dev: String,
    pub lan_mac: String,
    /// peer address on the sync link
    pub peer: String,
    /// our address on the sync link
    pub listen: String,
    pub secret: String,
    pub fence_timeout_ms: u64,
    pub window_ms: u32,
    pub v4: String,
    pub v6_ll: String,
    pub pd_wanted: bool,
    pub keepalived_conf: String,
    pub keepalived_stop: String,
    pub keepalived_start: String,
    /// DHCP client etc. that acquires the WAN lease: runs right after the link is up
    pub wan_up_cmd: String,
    pub wan_down_cmd: String,
    pub services_up: String,
    pub services_down: String,
    /// optional shell command: exit 0 = the peer's WAN is silent (ARP probe on an observer port)
    pub quiet_probe: String,
    pub ready_pd: String,
    pub state_file: String,
}

impl Conf {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut m = HashMap::new();
        for l in text.lines() {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let (k, v) = l.split_once('=').ok_or_else(|| format!("bad line {l:?}"))?;
            m.insert(k.trim().to_string(), v.trim().to_string());
        }
        let req = |k: &str| m.get(k).cloned().ok_or_else(|| format!("{k} is required"));
        let opt = |k: &str, d: &str| m.get(k).cloned().unwrap_or_else(|| d.to_string());
        Ok(Self {
            managed_start: opt("managed_start", "0") == "1",
            node: req("node")?,
            wan_dev: req("wan_dev")?,
            wan_mac: req("wan_mac")?,
            lan_dev: req("lan_dev")?,
            lan_mac: req("lan_mac")?,
            peer: req("peer")?,
            listen: req("listen")?,
            secret: req("secret")?,
            fence_timeout_ms: opt("fence_timeout_ms", "")
                .parse()
                .unwrap_or(DEFAULT_FENCE_TIMEOUT_MS),
            window_ms: opt("window_ms", "").parse().unwrap_or(f::DEFAULT_WINDOW_MS),
            v4: opt("v4", ""),
            v6_ll: opt("v6_ll", ""),
            pd_wanted: opt("pd_wanted", "0") == "1",
            keepalived_conf: opt("keepalived_conf", "/etc/keepalived/keepalived.conf"),
            keepalived_stop: opt("keepalived_stop", "pkill -x keepalived"),
            keepalived_start: opt(
                "keepalived_start",
                "keepalived -f /run/patronus/ha-keepalived.conf",
            ),
            wan_up_cmd: opt("wan_up_cmd", ""),
            wan_down_cmd: opt("wan_down_cmd", ""),
            services_up: opt("services_up", ""),
            services_down: opt("services_down", ""),
            quiet_probe: opt("quiet_probe", ""),
            ready_pd: opt("ready_pd", ""),
            state_file: opt("state_file", f::FENCE_FILE),
        })
    }
}

// ---------------------------------------------------------------------------
// the runner
// ---------------------------------------------------------------------------

fn sh(cmd: &str) -> bool {
    !cmd.is_empty()
        && Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .stdin(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
}

/// Fire and forget (reaped by a thread): must not delay the next action.
fn sh_bg(cmd: &str) {
    if cmd.is_empty() {
        return;
    }
    if let Ok(mut c) = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::null())
        .spawn()
    {
        std::thread::spawn(move || {
            let _ = c.wait();
        });
    }
}

fn nft(script: &str) -> bool {
    // a file, not stdin: /dev/stdin may not exist (initramfs, minimal containers)
    let _ = std::fs::create_dir_all("/run/patronus");
    let path = "/run/patronus/ha-fence.nft";
    if std::fs::write(path, script).is_err() {
        return false;
    }
    Command::new("nft")
        .args(["-f", path])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Forget the keepalived state files (the aggregate and the per-instance ones) before a restart.
/// The superseded hold script ([`f::HOLD_SCRIPT`]) must exist, be root-owned and not writable by others
/// before any keepalived that references it starts, or keepalived disables the track script.
fn ensure_hold_script() {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::create_dir_all("/run/patronus");
    if std::fs::read_to_string(f::HOLD_SCRIPT).ok().as_deref() != Some(f::HOLD_SCRIPT_BODY) {
        let tmp = format!("{}.tmp", f::HOLD_SCRIPT);
        if std::fs::write(&tmp, f::HOLD_SCRIPT_BODY).is_ok() {
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::rename(&tmp, f::HOLD_SCRIPT);
        }
    }
}

fn clear_ha_state() {
    let _ = std::fs::remove_file("/run/patronus/ha-state");
    if let Ok(d) = std::fs::read_dir("/run/patronus") {
        for e in d.flatten() {
            if e.file_name().to_string_lossy().starts_with("ha-inst.") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

fn wan_link(dev: &str, up: bool) -> bool {
    Command::new("ip")
        .args(["link", "set", "dev", dev, if up { "up" } else { "down" }])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// `pkill` returns before keepalived has left: a start in that window is refused ("another
/// process has pid file /run/keepalived.pid locked") and the member would stay without VRRP.
/// Bounded wait, the controller tick must not stall for long.
fn wait_keepalived_gone(max: Duration) {
    let end = Instant::now() + max;
    while Instant::now() < end {
        let running = Command::new("pgrep")
            .args(["-x", "keepalived"])
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !running {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn conf_priority(path: &str) -> Option<u8> {
    std::fs::read_to_string(path)
        .ok()?
        .lines()
        .find_map(|l| l.trim().strip_prefix("priority ")?.trim().parse().ok())
}

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

/// Wall clock in ms: the RTC when there is one (a paused guest's system clock stands still, its
/// RTC does not), else the system clock.
fn wall_ms() -> u64 {
    if let Some(s) =
        read_trim("/sys/class/rtc/rtc0/since_epoch").and_then(|s| s.parse::<u64>().ok())
    {
        return s * 1000;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn log(msg: &str) {
    // stdout is the console/journal; the lab greps these markers
    println!("HAFENCE {msg}");
    let _ = std::io::stdout().flush();
}

/// The member's VRRP role. Fenced members run ungrouped instances; the notify script publishes each
/// instance's state in `ha-inst.<name>` and an aggregate in `ha-state`. The instance files are the
/// ground truth: the aggregate is derived from them here on every tick, so a stale or lost
/// `ha-state` (two notify processes racing) can never hide a member that really is MASTER.
fn vrrp_role() -> Vrrp {
    let conf = read_trim("/run/patronus/ha-keepalived.conf").unwrap_or_default();
    if let Some(v) =
        aggregate_instances(&conf, |n| read_trim(&format!("/run/patronus/ha-inst.{n}")))
    {
        return v;
    }
    read_trim("/run/patronus/ha-state")
        .and_then(|s| s.split_whitespace().next().map(Vrrp::parse))
        .unwrap_or(Vrrp::Unknown)
}

/// MASTER only when every instance of the (ungrouped) keepalived conf is MASTER, FAULT if any is
/// FAULT, else BACKUP. `None` when the conf has a sync group (keepalived aggregates itself, `ha-state`
/// is authoritative), no instances, or no instance has reported yet. Mirrors the notify script.
pub fn aggregate_instances(conf: &str, state_of: impl Fn(&str) -> Option<String>) -> Option<Vrrp> {
    if conf.lines().any(|l| l.starts_with("vrrp_sync_group")) {
        return None;
    }
    let names: Vec<&str> = conf
        .lines()
        .filter_map(|l| l.strip_prefix("vrrp_instance "))
        .filter_map(|r| r.split_whitespace().next())
        .collect();
    let states: Vec<Option<String>> = names.iter().map(|n| state_of(n)).collect();
    if names.is_empty() || states.iter().all(|s| s.is_none()) {
        return None;
    }
    let mut agg = Vrrp::Master;
    for s in &states {
        match s.as_deref() {
            Some("MASTER") => {}
            Some("FAULT") => agg = Vrrp::Fault,
            _ => {
                if agg != Vrrp::Fault {
                    agg = Vrrp::Backup
                }
            }
        }
    }
    Some(agg)
}

fn v4_ready(dev: &str) -> bool {
    Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", dev, "scope", "global"])
        .output()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false)
}

fn persist(path: &str, st: State) {
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, st.render()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Raw AF_PACKET listener on the WAN: reports frames that bear the shared MAC as source and were
/// not sent by us, i.e. the old owner still talking. Non-blocking; drained once per tick.
pub struct Sniffer {
    fd: i32,
    mac: [u8; 6],
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = s
        .split(':')
        .filter_map(|x| u8::from_str_radix(x, 16).ok())
        .collect();
    v.try_into().ok()
}

impl Sniffer {
    pub fn open(dev: &str, mac: &str) -> Option<Self> {
        let mac = parse_mac(mac)?;
        let name = std::ffi::CString::new(dev).ok()?;
        // SAFETY: plain libc socket calls on a descriptor we own; closed in Drop.
        unsafe {
            let idx = libc::if_nametoindex(name.as_ptr());
            if idx == 0 {
                return None;
            }
            let fd = libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                (libc::ETH_P_ALL as u16).to_be() as i32,
            );
            if fd < 0 {
                return None;
            }
            let mut sll: libc::sockaddr_ll = std::mem::zeroed();
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            sll.sll_ifindex = idx as i32;
            if libc::bind(
                fd,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            ) < 0
            {
                libc::close(fd);
                return None;
            }
            Some(Self { fd, mac })
        }
    }

    /// Drain pending frames; true when one from the shared MAC (not ours) was seen.
    pub fn drain(&self) -> bool {
        let mut seen = false;
        let mut buf = [0u8; 2048];
        for _ in 0..512 {
            // SAFETY: recvfrom into a local buffer, sockaddr_ll zeroed and sized.
            let (n, pkttype) = unsafe {
                let mut sll: libc::sockaddr_ll = std::mem::zeroed();
                let mut len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                let n = libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                    &mut sll as *mut _ as *mut libc::sockaddr,
                    &mut len,
                );
                (n, sll.sll_pkttype)
            };
            if n < 0 {
                break;
            }
            if n >= 12 && pkttype != libc::PACKET_OUTGOING && buf[6..12] == self.mac {
                seen = true;
            }
        }
        seen
    }
}

impl Drop for Sniffer {
    fn drop(&mut self) {
        // SAFETY: fd is ours.
        unsafe { libc::close(self.fd) };
    }
}

/// Non-blocking raw packet socket on one device (listen only; nothing is ever sent through it).
pub struct RawListener {
    fd: i32,
}

impl RawListener {
    pub fn open(dev: &str) -> Option<Self> {
        let name = std::ffi::CString::new(dev).ok()?;
        // SAFETY: plain libc socket calls on a descriptor we own; closed in Drop.
        unsafe {
            let idx = libc::if_nametoindex(name.as_ptr());
            if idx == 0 {
                return None;
            }
            let fd = libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                (libc::ETH_P_ALL as u16).to_be() as i32,
            );
            if fd < 0 {
                return None;
            }
            let mut sll: libc::sockaddr_ll = std::mem::zeroed();
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            sll.sll_ifindex = idx as i32;
            if libc::bind(
                fd,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            ) < 0
            {
                libc::close(fd);
                return None;
            }
            Some(Self { fd })
        }
    }

    /// Hand every pending frame to `f(frame, outgoing)`.
    pub fn drain(&self, mut f: impl FnMut(&[u8], bool)) {
        let mut buf = [0u8; 2048];
        for _ in 0..512 {
            // SAFETY: recvfrom into a local buffer, sockaddr_ll zeroed and sized.
            let (n, pkttype) = unsafe {
                let mut sll: libc::sockaddr_ll = std::mem::zeroed();
                let mut len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                let n = libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                    &mut sll as *mut _ as *mut libc::sockaddr,
                    &mut len,
                );
                (n, sll.sll_pkttype)
            };
            if n < 0 {
                break;
            }
            f(&buf[..n as usize], pkttype == libc::PACKET_OUTGOING);
        }
    }
}

impl Drop for RawListener {
    fn drop(&mut self) {
        // SAFETY: fd is ours.
        unsafe { libc::close(self.fd) };
    }
}

/// Run the controller until killed. Returns only on a fatal setup error.
pub fn run(conf: Conf) -> Result<(), String> {
    let _ = std::fs::remove_file(READY);
    let t0 = Instant::now();
    let mono = || t0.elapsed().as_millis() as u64;
    if !wan_link(&conf.wan_dev, false) {
        return Err("cannot set the WAN down".into());
    }
    // egress gates first: nothing leaves the WAN or advertises VRRP until allowed
    for ruleset in [
        f::render_gate(&conf.wan_dev),
        f::render_vrrp_gate(&conf.lan_dev),
    ] {
        let _ = nft(&format!(
            "delete table netdev {}\n",
            ruleset.split_whitespace().nth(2).unwrap_or("x")
        ));
        if !nft(&ruleset) {
            return Err("cannot install the egress gate".into());
        }
    }
    std::fs::create_dir_all("/run/patronus").map_err(|e| e.to_string())?;
    std::fs::write(f::PRIO_FILE, "0\n").map_err(|e| e.to_string())?;
    log("BOOT_WAN_DOWN");
    let persisted = read_trim(&conf.state_file)
        .map(|t| State::parse(&t))
        .unwrap_or_default();
    let mut c = Controller::new(persisted);
    c.maintenance = conf_priority(&conf.keepalived_conf) == Some(crate::ha::MAINTENANCE_PRIORITY);
    persist(&conf.state_file, c.st);
    log(&format!("BOOT_JOURNAL {}", c.st.render().trim()));
    let sock = UdpSocket::bind(format!("{}:{}", conf.listen, PEER_PORT))
        .map_err(|e| format!("bind sync socket: {e}"))?;
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    ensure_hold_script();
    if conf.managed_start {
        let src = std::fs::read_to_string(&conf.keepalived_conf).map_err(|e| e.to_string())?;
        let out = if c.st.phase == Phase::Superseded {
            f::superseded_conf(&src)
        } else {
            src
        };
        std::fs::write("/run/patronus/ha-keepalived.conf", out).map_err(|e| e.to_string())?;
        match std::fs::remove_file(crate::ha::STATE_FILE) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
        // a restart of this service (maintenance on/off, an apply) leaves the old keepalived
        // still exiting: a start now would be refused on its pid file and VRRP would stay off
        wait_keepalived_gone(Duration::from_secs(5));
        if !sh(&conf.keepalived_start) {
            return Err("keepalived start failed".into());
        }
    }
    let dest = format!("{}:{}", conf.peer, PEER_PORT);
    let mut tracker = PeerTracker::new(mono(), conf.fence_timeout_ms);
    tracker.set_own_node(&conf.node);
    let (mut seq, mut last_send) = (0u64, 0u64);
    let mut sniffer: Option<Sniffer> = None;
    let mut quiet = f::PeerQuiet::default();
    use std::sync::atomic::Ordering::SeqCst;
    let probe_running: std::sync::Arc<std::sync::atomic::AtomicBool> = Default::default();
    let probe_ok_at: std::sync::Arc<std::sync::atomic::AtomicU64> = Default::default();
    let mut probe_started = 0u64;
    let mut last_role = Vrrp::Unknown;
    let mut buf = [0u8; 512];
    loop {
        let tick_start = Instant::now();
        let now = mono();
        while let Ok((n, source)) = sock.recv_from(&mut buf) {
            if source.to_string() != dest {
                continue;
            }
            if let Some(m) = std::str::from_utf8(&buf[..n])
                .ok()
                .and_then(|t| PeerMsg::parse(t, &conf.secret))
            {
                if m.node != conf.node {
                    tracker.record(now, m);
                }
            }
        }
        // WAN quiet: rx frames on an up WAN while we are not (yet) the owner's transmitter
        if sniffer.as_ref().is_some_and(|sn| sn.drain()) {
            quiet.saw_frame(now);
        }
        // the optional WAN observer probe (runs off-thread: it may block for seconds). A success
        // counts for PROBE_VALID_MS, a failure clears it at once.
        let silent = if conf.quiet_probe.is_empty() {
            false
        } else {
            if tracker.silent_for_fence(now)
                && c.st.phase != Phase::Owner
                && now.saturating_sub(probe_started) > 500
                && !probe_running.swap(true, SeqCst)
            {
                probe_started = now;
                let (run, ok, cmd, t0) = (
                    probe_running.clone(),
                    probe_ok_at.clone(),
                    conf.quiet_probe.clone(),
                    t0,
                );
                std::thread::spawn(move || {
                    let done = || t0.elapsed().as_millis() as u64 + 1;
                    ok.store(if sh(&cmd) { done() } else { 0 }, SeqCst);
                    run.store(false, SeqCst);
                });
            }
            let at = probe_ok_at.load(SeqCst);
            at != 0 && now.saturating_sub(at) < PROBE_VALID_MS
        };
        let vrrp = vrrp_role();
        tracker.set_master(now, vrrp == Vrrp::Master);
        if vrrp != last_role {
            log(&format!("VRRP {vrrp:?}"));
            last_role = vrrp;
        }
        // WAN down FIRST on a non-master role: do not wait for the step's bookkeeping
        let inp = Inputs {
            now,
            wall: wall_ms(),
            vrrp,
            peer: tracker.view(now, silent),
            carrier: read_trim(&format!("/sys/class/net/{}/carrier", conf.wan_dev))
                .is_some_and(|s| s == "1"),
            ready: Readiness {
                v4_lease: v4_ready(&conf.wan_dev),
                v6_pd_wanted: conf.pd_wanted,
                v6_pd: conf.ready_pd.is_empty() || sh(&conf.ready_pd),
            },
            quiet: quiet.confirmed(now),
        };
        for act in c.step(&inp) {
            match act {
                Action::WanDown => {
                    if !wan_link(&conf.wan_dev, false) {
                        return Err("WAN demotion failed".into());
                    }
                    let _ = std::fs::remove_file(READY);
                    sniffer = None;
                    sh_bg(&conf.wan_down_cmd);
                    log(&format!("WAN_DOWN phase={:?}", c.st.phase));
                }
                Action::WanUp => {
                    if !wan_link(&conf.wan_dev, true) {
                        return Err("WAN promotion failed".into());
                    }
                    log(&format!("WAN_UP gen={}", c.st.generation));
                    probe_ok_at.store(0, SeqCst);
                    // the quiet clock starts at link-up: frames of the old owner can only be heard now
                    quiet.saw_frame(now);
                    sniffer = Sniffer::open(&conf.wan_dev, &conf.wan_mac);
                    sh(&conf.wan_up_cmd);
                }
                Action::Renew { owner, l2, vrrp } => {
                    let mut s = String::new();
                    if owner {
                        s.push_str(&f::render_renew(&conf.wan_mac, conf.window_ms, l2));
                    } else {
                        s.push_str("flush set netdev patronus_ha_fence owners\nflush set netdev patronus_ha_fence l2\n");
                    }
                    s.push_str(&f::render_renew_vrrp(&conf.lan_mac, conf.window_ms, vrrp));
                    if !nft(&s) {
                        // cannot renew: fail closed
                        wan_link(&conf.wan_dev, false);
                        let _ = std::fs::remove_file(READY);
                        return Err("egress gate renewal failed".into());
                    }
                }
                Action::StopKeepalived => {
                    sh(&conf.keepalived_stop);
                    clear_ha_state();
                    log("KEEPALIVED_STOP");
                }
                Action::StartKeepalived { superseded } => {
                    ensure_hold_script();
                    let src = std::fs::read_to_string(&conf.keepalived_conf).unwrap_or_default();
                    let out = if superseded {
                        f::superseded_conf(&src)
                    } else {
                        src
                    };
                    let _ = std::fs::create_dir_all("/run/patronus");
                    let _ = std::fs::write("/run/patronus/ha-keepalived.conf", out);
                    sh(&conf.keepalived_stop);
                    clear_ha_state();
                    // the old daemon needs about a second to leave and a start before that is
                    // refused on its pid file: wait off the tick (a stalled tick would look like
                    // a resume to the watchdog and renew nothing)
                    let start = conf.keepalived_start.clone();
                    std::thread::spawn(move || {
                        wait_keepalived_gone(Duration::from_secs(5));
                        sh(&start);
                    });
                    log(&format!("KEEPALIVED_START superseded={superseded}"));
                }
                Action::SetPriority(p) => {
                    // keepalived re-reads the track_file by itself: no reload (a reload takes
                    // every instance through BACKUP and drops the VIP)
                    let base = conf_priority(&conf.keepalived_conf).unwrap_or(100) as i32;
                    let _ = std::fs::write(f::PRIO_FILE, format!("{}\n", p as i32 - base));
                    log(&format!("VRRP_PRIORITY {p}"));
                }
                Action::ClearPriority => {
                    let _ = std::fs::write(f::PRIO_FILE, "0\n");
                }
                Action::Announce => {
                    for cmd in f::announce_commands(&conf.wan_dev, &conf.v4, &conf.v6_ll) {
                        let _ = Command::new(&cmd[0])
                            .args(&cmd[1..])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn();
                    }
                    log("ANNOUNCE");
                }
                Action::ServicesStart => {
                    std::fs::write(READY, "ready\n").map_err(|e| e.to_string())?;
                    if !conf.services_up.is_empty() && !sh(&conf.services_up) {
                        let _ = std::fs::remove_file(READY);
                        wan_link(&conf.wan_dev, false);
                        return Err("owner service hook failed".into());
                    }
                    log("SERVICES_UP");
                }
                Action::ServicesStop => {
                    let _ = std::fs::remove_file(READY);
                    sh(&conf.services_down);
                    log("SERVICES_DOWN");
                }
                Action::Persist(s) => {
                    persist(&conf.state_file, s);
                    log(&format!("STATE {}", s.render().trim()));
                }
            }
        }
        if now.saturating_sub(last_send) >= SEND_EVERY_MS {
            seq += 1;
            last_send = now;
            let _ = sock.send_to(
                c.msg(&conf.node, seq, vrrp).render(&conf.secret).as_bytes(),
                &dest,
            );
        }
        let spent = tick_start.elapsed();
        if spent < Duration::from_millis(TICK_MS) {
            std::thread::sleep(Duration::from_millis(TICK_MS) - spent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inp(now: u64, vrrp: Vrrp, peer: PeerView) -> Inputs {
        Inputs {
            now,
            wall: now,
            vrrp,
            peer,
            carrier: true,
            ready: Readiness {
                v4_lease: true,
                ..Default::default()
            },
            quiet: true,
        }
    }
    fn released() -> PeerView {
        PeerView {
            generation: Some(0),
            released: true,
            ..Default::default()
        }
    }

    #[test]
    fn message_roundtrip_and_tag() {
        let m = PeerMsg {
            node: "a".into(),
            seq: 7,
            generation: 2,
            phase: Phase::Owner,
            master: true,
            wan_down: false,
        };
        let t = m.render("k");
        assert_eq!(PeerMsg::parse(&t, "k"), Some(m));
        assert!(PeerMsg::parse(&t, "other").is_none());
        assert!(PeerMsg::parse(&t.replace("gen=2", "gen=9"), "k").is_none());
        assert!(PeerMsg::parse("garbage", "k").is_none());
    }

    #[test]
    fn peer_released_needs_a_fresh_wan_down_message() {
        let mut t = PeerTracker::new(0, 1500);
        let m = PeerMsg {
            node: "b".into(),
            seq: 1,
            generation: 4,
            phase: Phase::Backup,
            master: false,
            wan_down: true,
        };
        t.record(100, m.clone());
        assert!(t.view(300, true).released);
        assert!(
            !t.view(100 + FRESH_MS + 1, true).released,
            "stale proves nothing"
        );
        let owner = PeerMsg {
            phase: Phase::Owner,
            wan_down: false,
            master: true,
            ..m
        };
        t.record(400, owner);
        let v = t.view(500, true);
        assert!(!v.released && v.is_master && !v.dead_on_every_path);
    }

    #[test]
    fn simultaneous_claims_are_not_proof_for_either_side() {
        let mut t = PeerTracker::new(0, 1500);
        let backup = PeerMsg {
            node: "b".into(),
            seq: 1,
            generation: 0,
            phase: Phase::Backup,
            master: false,
            wan_down: true,
        };
        // the pre-claim message of a peer that is about to claim as well
        t.record(100, backup.clone());
        t.set_master(120, true);
        assert!(!t.view(130, true).released, "pre-claim message is no proof");
        // the peer claimed too: still no proof
        t.record(
            150,
            PeerMsg {
                master: true,
                ..backup.clone()
            },
        );
        assert!(!t.view(160, true).released);
        // the peer yielded: a message after our claim, master=false, is the proof
        t.record(250, PeerMsg { seq: 3, ..backup });
        assert!(t.view(260, true).released);
        t.set_master(300, false);
        t.set_master(310, true);
        assert!(
            !t.view(320, true).released,
            "a new claim needs a new message"
        );
    }

    #[test]
    fn peer_dead_needs_fence_timeout_and_a_quiet_wan() {
        let t = PeerTracker::new(0, 1500);
        assert!(!t.view(1000, true).dead_on_every_path);
        assert!(
            !t.view(2000, false).dead_on_every_path,
            "peer WAN not quiet"
        );
        assert!(t.view(2000, true).dead_on_every_path);
    }

    #[test]
    fn master_with_proof_brings_wan_up_gate_first_then_services_wait_for_the_lease() {
        let mut c = Controller::new(State::default());
        let a = c.step(&inp(0, Vrrp::Master, released()));
        let up = a.iter().position(|x| *x == Action::WanUp).unwrap();
        assert!(
            matches!(a[up - 1], Action::Renew { owner: true, .. }),
            "allowance before link up"
        );
        assert!(a.contains(&Action::ServicesStart));
        assert!(a.contains(&Action::SetPriority(f::owner_priority(1))));
        // no lease: services do not start
        let mut c = Controller::new(State::default());
        let mut i = inp(0, Vrrp::Master, released());
        i.ready.v4_lease = false;
        let a = c.step(&i);
        assert!(a.contains(&Action::WanUp) && !a.contains(&Action::ServicesStart));
        i.now = 50;
        i.wall = 50;
        i.ready.v4_lease = true;
        assert!(c.step(&i).contains(&Action::ServicesStart));
    }

    #[test]
    fn master_without_proof_keeps_wan_down() {
        let mut c = Controller::new(State::default());
        let a = c.step(&inp(0, Vrrp::Master, PeerView::default()));
        assert!(!a.contains(&Action::WanUp));
    }

    #[test]
    fn demotion_drops_wan_first() {
        let mut c = Controller::new(State::default());
        c.step(&inp(0, Vrrp::Master, released()));
        let a = c.step(&inp(50, Vrrp::Backup, PeerView::default()));
        assert_eq!(a[0], Action::WanDown);
        assert!(a.contains(&Action::ServicesStop));
        assert_eq!(c.st.phase, Phase::Backup);
    }

    #[test]
    fn resume_drops_wan_before_anything_and_restarts_keepalived_superseded() {
        let mut c = Controller::new(State::default());
        c.step(&inp(0, Vrrp::Master, released()));
        c.step(&inp(50, Vrrp::Master, PeerView::default()));
        // 12 s pause: monotonic and wall both jump
        let a = c.step(&inp(12_050, Vrrp::Master, PeerView::default()));
        assert_eq!(a[0], Action::WanDown);
        assert!(a.contains(&Action::StopKeepalived));
        // the stale keepalived must not advertise a HIGHER priority while it is being killed
        assert!(a.contains(&Action::SetPriority(crate::ha::MAINTENANCE_PRIORITY)));
        assert!(!a.contains(&Action::ClearPriority));
        assert!(a.contains(&Action::StartKeepalived { superseded: true }));
        assert!(a.contains(&Action::Renew {
            owner: false,
            l2: false,
            vrrp: false
        }));
        assert_eq!(c.st.phase, Phase::Superseded);
        // still "master" per stale VRRP: must NOT come back up without a resync
        let a = c.step(&inp(12_100, Vrrp::Master, PeerView::default()));
        assert!(!a.contains(&Action::WanUp));
        // peer is master with a newer generation: back to a plain backup
        let peer = PeerView {
            generation: Some(1),
            is_master: true,
            ..Default::default()
        };
        let a = c.step(&inp(12_150, Vrrp::Backup, peer));
        assert!(a.contains(&Action::StartKeepalived { superseded: false }));
        assert_eq!(c.st.phase, Phase::Backup);
    }

    #[test]
    fn master_carrier_loss_hands_over() {
        let mut c = Controller::new(State::default());
        c.step(&inp(0, Vrrp::Master, released()));
        let mut i = inp(CARRIER_GRACE_MS + 100, Vrrp::Master, PeerView::default());
        i.carrier = false;
        let a = c.step(&i);
        assert_eq!(a[0], Action::WanDown);
        assert!(a.contains(&Action::StopKeepalived));
        i.now += 50;
        i.wall += 50;
        assert!(
            !c.step(&i).contains(&Action::WanUp),
            "stays down until keepalived is restarted"
        );
    }

    #[test]
    fn announce_only_after_quiet() {
        let mut c = Controller::new(State::default());
        let mut i = inp(0, Vrrp::Master, released());
        i.quiet = false;
        assert!(!c.step(&i).contains(&Action::Announce));
        i.now = 50;
        i.wall = 50;
        i.quiet = true;
        assert!(c.step(&i).contains(&Action::Announce));
        i.now = 100;
        i.wall = 100;
        assert!(!c.step(&i).contains(&Action::Announce), "once");
    }

    #[test]
    fn booting_after_an_owner_marker_is_superseded() {
        let c = Controller::new(State {
            phase: Phase::Owner,
            generation: 5,
        });
        assert_eq!(c.st.phase, Phase::Superseded);
    }

    fn stalled_peer(superseded: bool, wins: bool) -> PeerView {
        PeerView {
            generation: Some(2),
            superseded,
            peer_wins_tie: wins,
            alive_no_owner: true,
            ..Default::default()
        }
    }

    /// gp5 (Dec 22): alpha Backup, bravo Superseded, both VRRP BACKUP (state files stuck), nobody owned the WAN
    /// until the scripted rollback. The pair must break it by itself within NO_OWNER_MS + one election.
    #[test]
    fn no_owner_stalemate_is_broken_by_the_winner_restarting_vrrp_clean() {
        let mut c = Controller::new(State {
            phase: Phase::Backup,
            generation: 2,
        });
        let peer = stalled_peer(true, false); // bravo superseded, we are alpha (< bravo)
        let mut t = 100;
        // quiet until the bound is reached
        while t < 100 + NO_OWNER_MS {
            let a = c.step(&inp(t, Vrrp::Backup, peer));
            assert!(
                !a.contains(&Action::StartKeepalived { superseded: false }),
                "too early at {t}"
            );
            t += 50;
        }
        let a = c.step(&inp(t, Vrrp::Backup, peer));
        assert!(
            a.contains(&Action::StartKeepalived { superseded: false }),
            "{a:?}"
        );
        assert!(a.contains(&Action::ClearPriority));
        assert!(
            !a.contains(&Action::WanUp),
            "recovery never raises the WAN itself"
        );
        assert_eq!(c.st.phase, Phase::Backup);
        // the clean restart makes us VRRP master; the superseded peer is released: the normal proof path
        let rel = PeerView {
            generation: Some(2),
            released: true,
            superseded: true,
            alive_no_owner: true,
            ..Default::default()
        };
        // (ticks stay 50 ms apart: a longer gap would look like a pause to the resume watchdog)
        let mut t2 = t;
        while t2 < t + 4000 {
            t2 += 50;
            c.step(&inp(t2, Vrrp::Backup, rel));
        }
        let a = c.step(&inp(t2 + 50, Vrrp::Master, rel));
        assert!(a.contains(&Action::WanUp), "{a:?}");
        assert_eq!(c.st.phase, Phase::Owner);
        assert_eq!(c.st.generation, 3);
    }

    fn healthy_backup_peer() -> PeerView {
        PeerView {
            generation: Some(3),
            alive_no_owner: true,
            ..Default::default()
        }
    }

    fn owner_c(maintenance: bool) -> (Controller, u64) {
        let mut c = Controller::new(State::default());
        c.maintenance = maintenance;
        // become the owner: VRRP master with the peer released
        let mut t = 0;
        while !c.wan_up {
            c.step(&inp(t, Vrrp::Master, released()));
            t += 50;
            assert!(t < 5000, "never became owner");
        }
        assert_eq!(c.st.phase, Phase::Owner);
        (c, t) // ticks stay 50 ms apart: a longer gap would look like a pause to the resume watchdog
    }

    /// f-cyc1 cycle 8 (Dec 22 16:55): `maintenance on` restarted the owner while the peer was still in its post-resume
    /// hold; the maintenance member won the tie and owned the WAN again at priority 1, and the released peer
    /// (priority 118, nopreempt) never took over. The owner must hand over by itself within HANDOFF_MS.
    #[test]
    fn maintenance_owner_hands_the_wan_to_a_released_peer_by_itself() {
        let (mut c, mut t) = owner_c(true);
        let peer = healthy_backup_peer();
        let mut a;
        let t0 = t;
        while t <= t0 + HANDOFF_MS - 50 {
            a = c.step(&inp(t, Vrrp::Master, peer));
            assert!(!a.contains(&Action::StopKeepalived), "too early at {t}");
            t += 50;
        }
        assert_eq!(c.st.phase, Phase::Owner);
        a = c.step(&inp(t + 50, Vrrp::Master, peer));
        // WAN down first, then keepalived stops (the peer sees the priority-0 advert)
        let wd = a
            .iter()
            .position(|x| *x == Action::WanDown)
            .expect("WanDown in the actions");
        let sk = a
            .iter()
            .position(|x| *x == Action::StopKeepalived)
            .expect("WanDown in the actions");
        assert!(wd < sk, "{a:?}");
        assert_eq!(c.st.phase, Phase::Backup);
        assert!(!c.wan_up);
        // and it does not come back as VRRP master while the hand-over runs
        let a = c.step(&inp(t + 100, Vrrp::Master, released()));
        assert!(!a.contains(&Action::WanUp), "{a:?}");
    }

    #[test]
    fn maintenance_handoff_waits_for_a_released_peer_and_only_in_maintenance() {
        // not in maintenance: never hands over
        let (mut c, mut t) = owner_c(false);
        let tend = t + 4 * HANDOFF_MS;
        while t < tend {
            let a = c.step(&inp(t, Vrrp::Master, healthy_backup_peer()));
            assert!(!a.contains(&Action::StopKeepalived), "{a:?}");
            t += 50;
        }
        // maintenance, but the peer is still held out (superseded): it cannot take over yet
        let (mut c, mut t) = owner_c(true);
        let held = PeerView {
            superseded: true,
            alive_no_owner: true,
            ..healthy_backup_peer()
        };
        let tend = t + 4 * HANDOFF_MS;
        while t < tend {
            let a = c.step(&inp(t, Vrrp::Master, held));
            assert!(!a.contains(&Action::StopKeepalived), "{a:?}");
            t += 50;
        }
        // the hold ends: the clock starts only then
        let t1 = t;
        while t < t1 + HANDOFF_MS - 50 {
            let a = c.step(&inp(t, Vrrp::Master, healthy_backup_peer()));
            assert!(!a.contains(&Action::StopKeepalived), "{a:?}");
            t += 50;
        }
        let a = c.step(&inp(t + 50, Vrrp::Master, healthy_backup_peer()));
        assert!(a.contains(&Action::StopKeepalived), "{a:?}");
    }

    #[test]
    fn maintenance_member_never_wins_the_no_owner_election() {
        let mut c = Controller::new(State {
            phase: Phase::Backup,
            generation: 2,
        });
        c.maintenance = true;
        let peer = stalled_peer(false, false); // alpha-like name order would let us win: maintenance must not
        let mut t = 0;
        while t <= NO_OWNER_MS + 100 {
            c.step(&inp(t, Vrrp::Backup, peer));
            t += 50;
        }
        assert_eq!(c.st.phase, Phase::Superseded);
    }

    #[test]
    fn no_owner_loser_is_held_out_and_can_never_own() {
        let mut c = Controller::new(State {
            phase: Phase::Backup,
            generation: 2,
        });
        let peer = stalled_peer(false, true); // the peer is a plain backup and wins the name tie
        let mut a = vec![];
        let mut t = 0;
        while t <= NO_OWNER_MS + 100 {
            a = c.step(&inp(t, Vrrp::Backup, peer));
            t += 50;
        }
        let all: Vec<_> = a.clone();
        assert_eq!(c.st.phase, Phase::Superseded, "{all:?}");
        // even as VRRP master a superseded member never raises the WAN
        let a = c.step(&inp(t + 50, Vrrp::Master, released()));
        assert!(!a.contains(&Action::WanUp));
        assert_eq!(c.st.phase, Phase::Superseded);
    }

    #[test]
    fn no_owner_timer_resets_when_somebody_owns_or_the_peer_is_silent() {
        let mut c = Controller::new(State::default());
        let mut t = 0;
        let silent = PeerView::default(); // no fresh message: nothing is known, no recovery
        while t <= 3 * NO_OWNER_MS {
            let a = c.step(&inp(t, Vrrp::Backup, silent));
            assert!(!a.contains(&Action::StartKeepalived { superseded: false }));
            assert!(!a.contains(&Action::StartKeepalived { superseded: true }));
            t += 100;
        }
        // an owner on the peer resets the clock
        let mut c = Controller::new(State::default());
        let mut peer = stalled_peer(false, false);
        for k in 0..(NO_OWNER_MS / 100 - 5) {
            c.step(&inp(k * 100, Vrrp::Backup, peer));
        }
        peer.alive_no_owner = false;
        c.step(&inp(NO_OWNER_MS, Vrrp::Backup, peer));
        peer.alive_no_owner = true;
        let a = c.step(&inp(NO_OWNER_MS + 100, Vrrp::Backup, peer));
        assert!(
            !a.contains(&Action::StartKeepalived { superseded: false }),
            "clock restarted"
        );
    }

    #[test]
    fn no_owner_both_superseded_one_of_them_wins_the_tie() {
        let mut lo = Controller::new(State {
            phase: Phase::Superseded,
            generation: 2,
        });
        let mut hi = Controller::new(State {
            phase: Phase::Superseded,
            generation: 2,
        });
        let (plo, phi) = (stalled_peer(true, false), stalled_peer(true, true));
        let (mut wlo, mut whi) = (false, false);
        let mut t = 0;
        while t <= NO_OWNER_MS + 200 {
            wlo |= lo
                .step(&inp(t, Vrrp::Fault, plo))
                .contains(&Action::StartKeepalived { superseded: false });
            whi |= hi
                .step(&inp(t, Vrrp::Fault, phi))
                .contains(&Action::StartKeepalived { superseded: false });
            t += 50;
        }
        assert!(wlo ^ whi, "exactly one restarts clean (lo={wlo}, hi={whi})");
    }

    #[test]
    fn role_comes_from_the_instance_files_not_a_stale_aggregate() {
        let conf = "vrrp_instance PAT_ens18_51 {\n}\nvrrp_instance PAT_ens18_52_6 {\n}\n";
        let st = |a: &'static str, b: &'static str| {
            move |n: &str| match n {
                "PAT_ens18_51" => Some(a.to_string()),
                "PAT_ens18_52_6" => Some(b.to_string()),
                _ => None,
            }
        };
        // the Dec 22 lab state: both instances MASTER while ha-state said BACKUP
        assert_eq!(
            aggregate_instances(conf, st("MASTER", "MASTER")),
            Some(Vrrp::Master)
        );
        assert_eq!(
            aggregate_instances(conf, st("MASTER", "BACKUP")),
            Some(Vrrp::Backup)
        );
        assert_eq!(
            aggregate_instances(conf, st("MASTER", "FAULT")),
            Some(Vrrp::Fault)
        );
        assert_eq!(
            aggregate_instances(conf, st("BACKUP", "FAULT")),
            Some(Vrrp::Fault)
        );
        assert_eq!(
            aggregate_instances(conf, |_| None),
            None,
            "nothing reported yet: unknown"
        );
        let one = |n: &str| (n == "PAT_ens18_51").then(|| "MASTER".to_string());
        assert_eq!(
            aggregate_instances(conf, one),
            Some(Vrrp::Backup),
            "a missing instance is BACKUP"
        );
        assert_eq!(
            aggregate_instances("vrrp_sync_group G {\n}\n", st("MASTER", "MASTER")),
            None
        );
    }

    #[test]
    fn conf_parse() {
        let c = Conf::parse(
            "node=a\nwan_dev=eth1\nwan_mac=02:00:00:00:00:55\nlan_dev=eth0\nlan_mac=02:00:00:00:01:02\npeer=10.54.0.9\nlisten=10.54.0.2\nsecret=s\n",
        )
        .unwrap();
        assert_eq!(c.fence_timeout_ms, DEFAULT_FENCE_TIMEOUT_MS);
        assert!(Conf::parse("node=a\n").is_err());
    }
}
