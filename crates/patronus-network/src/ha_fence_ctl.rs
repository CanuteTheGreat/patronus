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
/// WAN proof: an owner whose WAN has no IPv4 lease this long after the link came up has a WAN that does not work (a cable,
/// a bridge port, a guard that is still in place, an ISP that does not answer the shared MAC). If a healthy peer waits, the
/// owner hands the WAN back by itself (WAN down, keepalived stopped, restarted as a plain backup later) and tells the peer
/// (`wan_fail`) so the peer does not hand it over again. Without a peer to go to it keeps trying: no flapping.
pub const WAN_PROOF_MS: u64 = 45_000;
/// How long a member that failed its WAN proof keeps telling its peer so (a maintenance hand-off to it is refused meanwhile).
pub const WAN_FAIL_HOLD_MS: u64 = 600_000;
/// The controller writes what it hears from the peer here (about twice a second, only while the peer's message is fresh):
/// `patronus ha-sync maintenance on` reads it, by the file's age, before it hands the WAN to the peer.
pub const PEER_STATUS: &str = "/run/patronus/ha-peer";
/// The failed WAN proof outlives a restart of the controller (`maintenance on|off` on either member re-applies HA and restarts it):
/// a wall-clock expiry in seconds. Without it the restart forgot the failure and the next hand-over went to the dead WAN again.
pub const WAN_FAIL_FILE: &str = "/run/patronus/ha-wan-fail";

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
    /// this member's last WAN proof failed (see [`WAN_PROOF_MS`]); absent in messages of older versions = false
    pub wan_fail: bool,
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
            "HAF1 node={} seq={} gen={} phase={} master={} wan_down={} wan_fail={}",
            self.node,
            self.seq,
            self.generation,
            phase_word(self.phase),
            self.master as u8,
            self.wan_down as u8,
            self.wan_fail as u8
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
            wan_fail: kv.get("wan_fail").is_some_and(|v| *v == "1"),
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
                wan_fail: m.wan_fail,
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

    /// The peer's latest message when it is fresh.
    pub fn fresh_msg(&self, now: u64) -> Option<&PeerMsg> {
        match &self.last {
            Some((t, m)) if now.saturating_sub(*t) < FRESH_MS => Some(m),
            _ => None,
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
    /// a line for the controller log: why a member did something nobody asked it to (r16: a pair that demoted itself 3 s before a
    /// planned switch and left no trace of the reason)
    Log(String),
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
    /// an IPv4 lease was seen since the WAN came up (the WAN works)
    wan_proven: bool,
    /// the last WAN proof failed; told to the peer until this time ([`WAN_FAIL_HOLD_MS`])
    wan_fail_until: Option<u64>,
    /// `wan_fail_until` is in force (what the peer message carries)
    pub wan_failed: bool,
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
            wan_proven: false,
            wan_fail_until: None,
            wan_failed: false,
        }
    }

    /// Milliseconds the failed-proof flag still has to run, `None` without one.
    pub fn wan_fail_remaining(&self, now: u64) -> Option<u64> {
        self.wan_fail_until.map(|t| t.saturating_sub(now))
    }

    /// Take a failed proof over from before a restart of the controller.
    pub fn restore_wan_fail(&mut self, now: u64, remaining_ms: u64) {
        if remaining_ms > 0 {
            self.wan_fail_until = Some(now + remaining_ms);
            self.wan_failed = true;
        }
    }

    /// The WAN proof (see [`WAN_PROOF_MS`]): an owner that has no IPv4 lease [`WAN_PROOF_MS`] after bringing the link up
    /// hands the WAN back to a healthy peer by itself. Same safe order as the carrier-loss hand-over.
    fn wan_proof(&mut self, i: &Inputs, a: &mut Vec<Action>) {
        if let Some(t) = self.wan_fail_until {
            if i.now >= t {
                self.wan_fail_until = None;
                self.wan_failed = false;
            }
        }
        if !(self.st.phase == Phase::Owner && self.wan_up) {
            return;
        }
        if i.ready.v4_lease {
            self.wan_proven = true;
            if self.wan_fail_until.take().is_some() {
                self.wan_failed = false;
            }
            return;
        }
        if self.wan_proven
            || i.now.saturating_sub(self.up_since) < WAN_PROOF_MS
            || !i.peer.alive_no_owner
            || i.peer.superseded
            || i.peer.wan_fail
        {
            return;
        }
        self.st = self.st.on_backup();
        self.wan_up = false;
        self.announced = false;
        self.carrier_fault = true;
        self.fault_since = i.now;
        self.wan_fail_until = Some(i.now + WAN_FAIL_HOLD_MS);
        self.wan_failed = true;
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

    /// The maintenance hand-off (see [`HANDOFF_MS`]). Same safe order as the carrier-loss hand-over:
    /// WAN down first, then keepalived is stopped (the peer sees the priority-0 advert and its own
    /// released proof), and it is restarted as a plain backup later by the carrier-retry path.
    fn maintenance_handoff(&mut self, i: &Inputs, a: &mut Vec<Action>) {
        let waiting = self.maintenance
            && self.st.phase == Phase::Owner
            && self.wan_up
            && i.peer.alive_no_owner
            && !i.peer.superseded
            && !i.peer.wan_fail;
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
        a.push(Action::Log(format!(
            "NO_OWNER_WATCHDOG fired after {} ms without an owner: phase={:?} maintenance={} win={win} peer={:?}",
            i.now.saturating_sub(since),
            self.st.phase,
            self.maintenance,
            i.peer
        )));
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
            let (dm, dw) = self.wd.jump.unwrap_or((0, 0));
            a.push(Action::Log(format!(
                "RESUME_DETECTED tick gap mono={dm} ms wall={dw} ms (limit {} ms): this member was not running, or the clock jumped; it gives the WAN up and restarts keepalived superseded",
                crate::ha_fence::RESUME_GAP_MS
            )));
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
                        self.wan_proven = false;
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
        self.wan_proof(i, &mut a);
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
            wan_fail: self.wan_failed,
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

/// What the peer says, for `patronus ha-sync maintenance on` (which reads the file by its age). No fresh message: no file.
fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_peer_status(m: Option<&PeerMsg>) {
    match m {
        Some(m) => {
            let tmp = format!("{PEER_STATUS}.tmp");
            let body = format!(
                "node={} gen={} phase={} master={} wan_down={} wan_fail={}\n",
                m.node,
                m.generation,
                phase_word(m.phase),
                m.master as u8,
                m.wan_down as u8,
                m.wan_fail as u8
            );
            if std::fs::write(&tmp, body).is_ok() {
                let _ = std::fs::rename(&tmp, PEER_STATUS);
            }
        }
        None => {
            let _ = std::fs::remove_file(PEER_STATUS);
        }
    }
}

/// What a member does the moment it gives the WAN up, in this order. Forwarding goes OFF first: the router that is losing the
/// uplink must not keep routing the clients' packets while its WAN default route is gone and its standby default route (a
/// management gateway behind the LAN, `default via <VIP> dev <lan> metric 300`) takes over. In that half second a client packet
/// was forwarded out of the LAN port and masqueraded to the member's own LAN address by the LAN zone rule; the conntrack entry
/// of that flow ([UNREPLIED], reply to the old member's LAN address) was synced to the new master and kept every long-lived
/// NAT'd flow of that client dead for as long as the client kept sending (r16: a ping flow, 280 s and counting).
#[derive(Debug, PartialEq, Eq)]
pub enum WanDownOp {
    Sysctl(&'static str, &'static str),
    LinkDown,
}

pub fn wan_down_ops() -> Vec<WanDownOp> {
    vec![
        WanDownOp::Sysctl("/proc/sys/net/ipv4/ip_forward", "0"),
        WanDownOp::Sysctl("/proc/sys/net/ipv6/conf/all/forwarding", "0"),
        WanDownOp::LinkDown,
    ]
}

/// Run [`wan_down_ops`]; false when the link could not be taken down.
fn wan_down(dev: &str) -> bool {
    let mut ok = true;
    for op in wan_down_ops() {
        match op {
            WanDownOp::Sysctl(path, v) => {
                let _ = std::fs::write(path, v);
            }
            WanDownOp::LinkDown => ok = wan_link(dev, false),
        }
    }
    ok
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
    // the time at the END of the line: markers are matched at its start. Unix seconds with milliseconds: the members' logs are
    // read side by side after a switch that went wrong
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    println!("HAFENCE {msg} @{}.{:03}", now / 1000, now % 1000);
    let _ = std::io::stdout().flush();
}

/// Is it safe to hand the WAN to the peer now (`patronus ha-sync maintenance on` on the member that owns it)? `own_phase` is the
/// word of `ha-fence status`, `peer` the content of [`PEER_STATUS`] and its age. The peer's physical WAN path cannot be tried
/// while this member owns the shared MAC, so what is checked is what the peer itself reports: it is heard on the sync link
/// right now, it did not fail its last WAN proof, it does not claim the WAN. Whatever it cannot know the controller covers
/// afterwards ([`WAN_PROOF_MS`]: no lease on the peer = the WAN comes back here by itself).
pub fn maintenance_on_check(own_phase: &str, peer: Option<(&str, Duration)>) -> Result<(), String> {
    if own_phase != "owner" {
        return Ok(()); // this member does not hold the WAN: going into maintenance moves nothing
    }
    let Some((body, age)) = peer else {
        return Err("the peer has not been heard on the sync link: handing the WAN over could leave the house offline".into());
    };
    if age > Duration::from_secs(3) {
        return Err(format!(
            "the peer was last heard {} s ago: handing the WAN over could leave the house offline",
            age.as_secs()
        ));
    }
    let kv: HashMap<&str, &str> = body
        .split_whitespace()
        .filter_map(|x| x.split_once('='))
        .collect();
    if kv.get("wan_fail") == Some(&"1") {
        return Err("the peer failed to bring its own WAN up (no lease) and told us so less than 10 minutes ago: not handing the WAN to it".into());
    }
    if kv.get("master") == Some(&"1")
        || kv.get("phase") == Some(&"owner")
        || kv.get("wan_down") == Some(&"0")
    {
        return Err(
            "the peer reports that its WAN is up: two members must not both hold it".into(),
        );
    }
    Ok(())
}

/// `maintenance off` on the member that owns the WAN restarts its controller, and the restart gives the WAN up for a moment: to a peer
/// that told us its own WAN does not work (`wan_fail=1`) that is the household offline. Refuse it, unless forced.
pub fn maintenance_off_check(
    own_phase: &str,
    peer: Option<(&str, Duration)>,
) -> Result<(), String> {
    if own_phase != "owner" {
        return Ok(());
    }
    if let Some((body, age)) = peer {
        if age <= Duration::from_secs(3) && body.split_whitespace().any(|x| x == "wan_fail=1") {
            return Err("this member owns the WAN and the peer's WAN does not work: leaving maintenance restarts the controller here and would hand the WAN to the peer".into());
        }
    }
    Ok(())
}

/// The member's VRRP role. Fenced members run ungrouped instances; the notify script publishes each
/// instance's state in `ha-inst.<name>` and an aggregate in `ha-state`. The instance files are the
/// ground truth: the aggregate is derived from them here on every tick, so a stale or lost
/// `ha-state` (two notify processes racing) can never hide a member that really is MASTER.
fn vrrp_files_role_of(conf: &str) -> Option<Vrrp> {
    aggregate_instances(conf, |n| read_trim(&format!("/run/patronus/ha-inst.{n}"))).or_else(|| {
        read_trim("/run/patronus/ha-state")
            .and_then(|s| s.split_whitespace().next().map(Vrrp::parse))
    })
}

/// What the notify files alone say (Unknown when there is nothing yet).
fn vrrp_files_role() -> Vrrp {
    let conf = read_trim("/run/patronus/ha-keepalived.conf").unwrap_or_default();
    vrrp_files_role_of(&conf).unwrap_or(Vrrp::Unknown)
}

fn vrrp_role() -> Vrrp {
    let conf = read_trim("/run/patronus/ha-keepalived.conf").unwrap_or_default();
    let from_files = vrrp_files_role_of(&conf);
    // the virtual addresses on the LAN are the second witness (keepalived puts them on at MASTER and takes them off when it
    // leaves it, whatever its notify hook did): a hook that cannot run (f-cyc1 cycle 66, 35.5 s without an owner) no longer hides it
    let vips = conf_vips(&conf);
    let present = if vips.is_empty() {
        None
    } else {
        vips_present(&vips)
    };
    reconcile_with_vips(from_files, vips.len(), present)
}

/// One `vrrp_instance` of a keepalived conf and its virtual addresses (`virtual_ipaddress { ADDR/LEN dev DEV }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceVips {
    pub name: String,
    pub vips: Vec<(String, std::net::IpAddr)>,
}

pub fn conf_instances(conf: &str) -> Vec<InstanceVips> {
    let mut out: Vec<InstanceVips> = Vec::new();
    let mut inside = false;
    for l in conf.lines() {
        let t = l.trim();
        if let Some(r) = t.strip_prefix("vrrp_instance ") {
            out.push(InstanceVips {
                name: r.split_whitespace().next().unwrap_or("").to_string(),
                vips: Vec::new(),
            });
        } else if t.starts_with("virtual_ipaddress") && t.ends_with('{') {
            inside = true;
        } else if inside && t == "}" {
            inside = false;
        } else if inside {
            let mut w = t.split_whitespace();
            let addr = w.next().and_then(|a| a.split('/').next()?.parse().ok());
            let dev = w.skip_while(|x| *x != "dev").nth(1);
            if let (Some(addr), Some(dev), Some(cur)) = (addr, dev, out.last_mut()) {
                cur.vips.push((dev.to_string(), addr));
            }
        }
    }
    out
}

/// The virtual addresses of a keepalived conf: (device, address).
pub fn conf_vips(conf: &str) -> Vec<(String, std::net::IpAddr)> {
    conf_instances(conf)
        .into_iter()
        .flat_map(|i| i.vips)
        .collect()
}

/// Every address on every device now; `None` when the list cannot be read.
fn present_addrs() -> Option<std::collections::HashSet<(String, std::net::IpAddr)>> {
    let mut found = std::collections::HashSet::new();
    // SAFETY: getifaddrs/freeifaddrs on a list we own; every pointer read is checked for null first.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut p = head;
        while !p.is_null() {
            let e = &*p;
            if !e.ifa_addr.is_null() {
                let name = std::ffi::CStr::from_ptr(e.ifa_name)
                    .to_string_lossy()
                    .to_string();
                let ip = match (*e.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let a = &*(e.ifa_addr as *const libc::sockaddr_in);
                        Some(std::net::IpAddr::from(a.sin_addr.s_addr.to_ne_bytes()))
                    }
                    libc::AF_INET6 => {
                        let a = &*(e.ifa_addr as *const libc::sockaddr_in6);
                        Some(std::net::IpAddr::from(a.sin6_addr.s6_addr))
                    }
                    _ => None,
                };
                if let Some(ip) = ip {
                    found.insert((name, ip));
                }
            }
            p = e.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    Some(found)
}

/// How many of `vips` are on their devices now; `None` when the address list cannot be read.
fn vips_present(vips: &[(String, std::net::IpAddr)]) -> Option<usize> {
    let found = present_addrs()?;
    Some(
        vips.iter()
            .filter(|(d, a)| found.contains(&(d.clone(), *a)))
            .count(),
    )
}

/// What the virtual addresses say each instance's notify file should be: MASTER when all of the instance's addresses are on their
/// devices, BACKUP when none is and the file says MASTER, FAULT is never touched, anything else stays. Pure.
pub fn plan_instance_repair(
    insts: &[InstanceVips],
    present: &std::collections::HashSet<(String, std::net::IpAddr)>,
    file_of: impl Fn(&str) -> Option<String>,
) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for i in insts {
        if i.vips.is_empty() {
            continue;
        }
        let cur = file_of(&i.name);
        let n = i.vips.iter().filter(|v| present.contains(*v)).count();
        let want = match (n, cur.as_deref()) {
            (_, Some("FAULT")) => None,
            (n, c) if n == i.vips.len() && c != Some("MASTER") => Some("MASTER"),
            (0, Some("MASTER")) => Some("BACKUP"),
            _ => None,
        };
        if let Some(w) = want {
            out.push((i.name.clone(), w));
        }
    }
    out
}

/// Publish what the virtual addresses say when the notify hook did not (it cannot run, or is far behind): the instance files and the
/// aggregate `ha-state`, in the hook's own format and under its lock, so everything that reads them (the HA applier holds the
/// services of a member that is not MASTER) agrees with the controller. Returns true when something was written.
pub fn repair_published_state() -> bool {
    use std::os::unix::io::AsRawFd;
    let conf = read_trim("/run/patronus/ha-keepalived.conf").unwrap_or_default();
    if conf.lines().any(|l| l.starts_with("vrrp_sync_group")) {
        return false;
    }
    let insts = conf_instances(&conf);
    let Some(present) = present_addrs() else {
        return false;
    };
    let file_of = |n: &str| read_trim(&format!("/run/patronus/ha-inst.{n}"));
    let plan = plan_instance_repair(&insts, &present, file_of);
    if plan.is_empty() {
        return false;
    }
    let Ok(lock) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open("/run/patronus/ha-notify.lock")
    else {
        return false;
    };
    // the hook holds this lock for a few milliseconds: wait a little, never stall the tick
    let mut locked = false;
    for _ in 0..20 {
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            locked = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !locked {
        return false;
    }
    for (name, st) in &plan {
        let _ = std::fs::write(format!("/run/patronus/ha-inst.{name}"), format!("{st}\n"));
    }
    let agg = aggregate_instances(&conf, file_of).unwrap_or(Vrrp::Unknown);
    let word = match agg {
        Vrrp::Master => "MASTER",
        Vrrp::Fault => "FAULT",
        _ => "BACKUP",
    };
    let cur = read_trim("/run/patronus/ha-state")
        .and_then(|s| s.split_whitespace().next().map(str::to_string));
    if cur.as_deref() != Some(word) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let tmp = "/run/patronus/ha-state.tmp";
        if std::fs::write(tmp, format!("{word} {now}\n")).is_ok() {
            let _ = std::fs::rename(tmp, "/run/patronus/ha-state");
        }
    }
    // SAFETY: releasing the lock we hold.
    unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    log(&format!(
        "NOTIFY_REPAIR {} (the notify hook had not published what the virtual addresses show)",
        plan.iter()
            .map(|(n, s)| format!("{n}={s}"))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    true
}

/// The notify files say `files`; `present` of `total` virtual addresses are on the LAN. All of them there = this member
/// is MASTER (unless a track script holds it in FAULT); none there cannot be MASTER. Anything in between, or no reading,
/// leaves what the files say.
pub fn reconcile_with_vips(files: Option<Vrrp>, total: usize, present: Option<usize>) -> Vrrp {
    match (present, files) {
        (Some(p), f) if total > 0 && p == total => match f {
            Some(Vrrp::Fault) => Vrrp::Fault,
            _ => Vrrp::Master,
        },
        (Some(0), Some(Vrrp::Master)) if total > 0 => Vrrp::Backup,
        (_, f) => f.unwrap_or(Vrrp::Unknown),
    }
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
    // the start is a WAN demotion: `ha-sync maintenance on` restarts this controller, so this (not Action::WanDown) is the path a
    // planned switch takes. Forwarding stops BEFORE the WAN goes away: with the WAN default route gone and forwarding still on, a client
    // packet leaves by the standby uplink, is masqueraded to this member's own address and the conntrack entry is synced to the new master
    // (a long-lived flow of the client then stays dead for as long as it keeps sending)
    if !wan_down(&conf.wan_dev) {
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
    // the boot is a WAN demotion too: the hook (stop the DHCP client, keep a resolver) ran only for a later Action::WanDown, so a member that starts
    // as the passive one lost its WAN name servers with the carrier and was left with an empty /etc/resolv.conf (house run 2026-12-24, 13 minutes)
    sh_bg(&conf.wan_down_cmd);
    // the LAN clients keep this member's own link-local address as a default router (RA lifetime 1800 s) and a NUD probe of it still
    // succeeds (a standby answers as a host): tell them it is no router now instead of leaving them to find out after 15-35 s
    crate::ha_ndisc::withdraw_repeated(conf.lan_dev.clone());
    let persisted = read_trim(&conf.state_file)
        .map(|t| State::parse(&t))
        .unwrap_or_default();
    let mut c = Controller::new(persisted);
    c.maintenance = conf_priority(&conf.keepalived_conf) == Some(crate::ha::MAINTENANCE_PRIORITY);
    if let Some(rem) = read_trim(WAN_FAIL_FILE)
        .and_then(|t| t.trim().parse::<u64>().ok())
        .map(|exp| exp.saturating_sub(unix_secs()) * 1000)
    {
        c.restore_wan_fail(mono(), rem);
        if c.wan_failed {
            log(&format!("WAN_FAIL_RESTORED {} s left", rem / 1000));
        }
    }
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
    let mut l2_logged: Option<bool> = None;
    use std::sync::atomic::Ordering::SeqCst;
    let probe_running: std::sync::Arc<std::sync::atomic::AtomicBool> = Default::default();
    let probe_ok_at: std::sync::Arc<std::sync::atomic::AtomicU64> = Default::default();
    let mut probe_started = 0u64;
    let mut last_role = Vrrp::Unknown;
    let mut last_peer_file = 0u64;
    let mut wf_file = c.wan_failed;
    let mut mismatch_since: Option<u64> = None;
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
        // the notify hook normally follows a transition within milliseconds; one that has not published what the addresses show
        // for 2 s is blind (see vrrp_role): publish for it
        if vrrp_files_role() != vrrp {
            let since = *mismatch_since.get_or_insert(now);
            if now.saturating_sub(since) >= 2_000 {
                repair_published_state();
                mismatch_since = None;
            }
        } else {
            mismatch_since = None;
        }
        tracker.set_master(now, vrrp == Vrrp::Master);
        if now.saturating_sub(last_peer_file) >= 500 {
            last_peer_file = now;
            write_peer_status(tracker.fresh_msg(now));
            match c.wan_fail_remaining(now) {
                Some(rem) if c.wan_failed => {
                    if !wf_file {
                        let _ = std::fs::write(
                            WAN_FAIL_FILE,
                            format!("{}\n", unix_secs() + rem / 1000),
                        );
                        wf_file = true;
                    }
                }
                _ => {
                    if wf_file {
                        let _ = std::fs::remove_file(WAN_FAIL_FILE);
                        wf_file = false;
                    }
                }
            }
        }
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
                    if !wan_down(&conf.wan_dev) {
                        return Err("WAN demotion failed".into());
                    }
                    let _ = std::fs::remove_file(READY);
                    sniffer = None;
                    // a lease of the previous ownership must not pass for the proof of the next one (the WAN is down: nothing uses it)
                    let _ = Command::new("ip")
                        .args([
                            "-4",
                            "addr",
                            "flush",
                            "dev",
                            &conf.wan_dev,
                            "scope",
                            "global",
                        ])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    sh_bg(&conf.wan_down_cmd);
                    // clients must stop using this member as their router now, not when their neighbour probing fails
                    crate::ha_ndisc::withdraw_repeated(conf.lan_dev.clone());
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
                    // the owner's own link-local address is not a router while the pair is healthy (clients advertise-by-address only the shared one):
                    // withdraw what an RA daemon starting now may announce from it
                    crate::ha_ndisc::withdraw_repeated(conf.lan_dev.clone());
                }
                Action::Renew { owner, l2, vrrp } => {
                    // r16: ARP and neighbour advertisements leave only while `l2` is renewed (the old owner confirmed quiet). Say when it
                    // opens and when it closes again: a member that holds the WAN with a lease but no gateway (ARP/NA gated) was invisible.
                    if owner && l2_logged != Some(l2) {
                        log(if l2 {
                            "L2_OPEN"
                        } else {
                            "L2_CLOSED (a frame of the shared MAC was heard less than QUIET_MS ago)"
                        });
                        l2_logged = Some(l2);
                    } else if !owner {
                        l2_logged = None;
                    }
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
                    // the owner's services are applied from the published member state: it must not still say BACKUP (blind hook)
                    repair_published_state();
                    std::fs::write(READY, "ready\n").map_err(|e| e.to_string())?;
                    if !conf.services_up.is_empty() && !sh(&conf.services_up) {
                        let _ = std::fs::remove_file(READY);
                        wan_link(&conf.wan_dev, false);
                        return Err("owner service hook failed".into());
                    }
                    log("SERVICES_UP");
                }
                Action::Log(msg) => log(&msg),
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
            wan_fail: false,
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
            wan_fail: false,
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
            wan_fail: false,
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

    /// Dec 26 (house run 2): every place a member stops being (or starts as) the router withdraws its own link-local address with a
    /// Router Lifetime 0 RA as well as the NA: the demotion, the controller start (stop, maintenance, enable), and the promotion.
    #[test]
    fn demotion_start_and_promotion_all_withdraw_the_own_link_local_address() {
        let all = include_str!("ha_fence_ctl.rs");
        let src = &all[..all.find("#[cfg(test)]").expect("test module")];
        let calls = src
            .matches("crate::ha_ndisc::withdraw_repeated(conf.lan_dev.clone())")
            .count();
        assert_eq!(calls, 3, "start path, WanDown, WanUp");
        let up = src.find("Action::WanUp => {").expect("WanUp arm");
        let end = src[up..].find("Action::Renew").expect("next arm") + up;
        assert!(
            src[up..end].contains("withdraw_repeated"),
            "promotion withdraws too"
        );
    }

    /// r16 (failback leaves long-lived NAT'd flows dead): forwarding stops BEFORE the WAN link goes down.
    #[test]
    fn giving_up_the_wan_stops_forwarding_first() {
        let ops = wan_down_ops();
        let link = ops.iter().position(|o| *o == WanDownOp::LinkDown).unwrap();
        let v4 = ops
            .iter()
            .position(|o| *o == WanDownOp::Sysctl("/proc/sys/net/ipv4/ip_forward", "0"))
            .unwrap();
        let v6 = ops
            .iter()
            .position(|o| *o == WanDownOp::Sysctl("/proc/sys/net/ipv6/conf/all/forwarding", "0"))
            .unwrap();
        assert!(v4 < link && v6 < link, "{ops:?}");
    }

    /// r16 (the real cause of the long NAT'd flow dying at a planned switch): `maintenance on` restarts this service, and the
    /// service's stop hook took the WAN link down while forwarding was still on. Both the OpenRC script and the systemd unit
    /// must stop forwarding before they touch the link.
    #[test]
    fn service_stop_hooks_stop_forwarding_before_the_wan_link_goes_down() {
        let initd =
            include_str!("../../../gentoo/net-firewall/patronus/files/patronus-ha-fence.initd");
        let unit =
            include_str!("../../../gentoo/net-firewall/patronus/files/patronus-ha-fence.service");
        for (name, text) in [("initd", initd), ("service", unit)] {
            let first_link = text
                .find("link set dev")
                .unwrap_or_else(|| panic!("{name}: no link set"));
            for key in ["ip_forward", "conf/all/forwarding"] {
                let at = text
                    .find(key)
                    .unwrap_or_else(|| panic!("{name}: {key} is never switched off"));
                assert!(
                    at < first_link,
                    "{name}: {key} must be written before the link goes down"
                );
            }
            // Dec 26: a plain stop has no controller left to tell the LAN, so the stop hook sends the Router Lifetime 0 advertisement itself
            assert!(
                text.contains("ha-fence withdraw-ra --once --dev"),
                "{name}: the stop hook withdraws the router advertisement"
            );
        }
    }

    /// r16: a member that demotes itself says why, with the numbers (the failed switch of the first house run left no trace).
    #[test]
    fn a_resume_names_its_reason_and_the_measured_gap() {
        let mut c = Controller::new(State::default());
        c.step(&inp(0, Vrrp::Master, released()));
        c.step(&inp(50, Vrrp::Master, PeerView::default()));
        let a = c.step(&inp(3_050, Vrrp::Master, PeerView::default()));
        let line = a
            .iter()
            .find_map(|x| match x {
                Action::Log(m) => Some(m.clone()),
                _ => None,
            })
            .expect("a resume writes a log line");
        assert!(line.starts_with("RESUME_DETECTED"), "{line}");
        assert!(line.contains("mono=3000 ms"), "{line}");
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

    fn no_lease(now: u64, vrrp: Vrrp, peer: PeerView) -> Inputs {
        let mut i = inp(now, vrrp, peer);
        i.ready.v4_lease = false;
        i
    }

    /// An owner that has just brought its WAN up and has no lease yet.
    fn owner_without_lease() -> (Controller, u64) {
        let mut c = Controller::new(State::default());
        let mut t = 0;
        while !c.wan_up {
            c.step(&no_lease(t, Vrrp::Master, released()));
            t += 50;
            assert!(t < 5000, "never became owner");
        }
        (c, t)
    }

    /// An owner whose WAN never gets a lease (a bridge port, a guard still in place, an ISP that does not answer): after
    /// WAN_PROOF_MS it hands the WAN to the healthy peer (WAN down first, then keepalived stops) and says so.
    #[test]
    fn owner_without_a_lease_hands_the_wan_back_to_a_healthy_peer() {
        let (mut c, mut t) = owner_without_lease();
        let t0 = c.up_since;
        let peer = healthy_backup_peer();
        while t < t0 + WAN_PROOF_MS {
            let a = c.step(&no_lease(t, Vrrp::Master, peer));
            assert!(!a.contains(&Action::StopKeepalived), "too early at {t}");
            t += 50;
        }
        let a = c.step(&no_lease(t, Vrrp::Master, peer));
        let wd = a
            .iter()
            .position(|x| *x == Action::WanDown)
            .expect("WanDown");
        let sk = a
            .iter()
            .position(|x| *x == Action::StopKeepalived)
            .expect("StopKeepalived");
        assert!(wd < sk, "{a:?}");
        assert!(c.wan_failed && !c.wan_up && c.st.phase == Phase::Backup);
        assert!(c.msg("n", 1, Vrrp::Backup).wan_fail, "the peer is told");
        // it does not come back as master while the hand-over runs, and the flag expires
        let a = c.step(&no_lease(t + 50, Vrrp::Master, released()));
        assert!(!a.contains(&Action::WanUp), "{a:?}");
        let mut u = t + 100;
        while u < t + WAN_FAIL_HOLD_MS + 100 {
            c.step(&no_lease(u, Vrrp::Backup, peer)); // 50 ms ticks: a longer gap would look like a pause
            u += 50;
        }
        assert!(!c.wan_failed, "the flag expires");
    }

    #[test]
    fn owner_without_a_lease_stays_when_there_is_nobody_better() {
        // no peer, a peer held out, a peer that failed its own proof, a lease that arrived: never hand over
        let cases: Vec<(&str, PeerView, bool)> = vec![
            ("no peer", PeerView::default(), false),
            (
                "peer superseded",
                PeerView {
                    superseded: true,
                    ..healthy_backup_peer()
                },
                false,
            ),
            (
                "peer wan_fail",
                PeerView {
                    wan_fail: true,
                    ..healthy_backup_peer()
                },
                false,
            ),
            ("lease seen", healthy_backup_peer(), true),
        ];
        for (name, peer, lease) in cases {
            let (mut c, mut t) = owner_without_lease();
            let tend = c.up_since + 3 * WAN_PROOF_MS;
            while t < tend {
                // the lease shows up once, early, and goes away again later (a renewal in progress): proven stays proven
                let i = if lease && t < c.up_since + 1000 {
                    inp(t, Vrrp::Master, peer)
                } else {
                    no_lease(t, Vrrp::Master, peer)
                };
                let a = c.step(&i);
                assert!(
                    !a.contains(&Action::StopKeepalived),
                    "{name}: handed over at {t}"
                );
                t += 50;
            }
            assert!(c.wan_up && !c.wan_failed, "{name}");
        }
    }

    /// The maintenance hand-off never goes to a peer that failed its own WAN proof (it would hand the WAN back and forth).
    #[test]
    fn maintenance_off_on_an_owner_is_refused_while_the_peer_wan_is_dead() {
        let fresh = Duration::from_secs(1);
        let bad = "node=bravo gen=3 phase=backup master=0 wan_down=1 wan_fail=1";
        let ok = "node=bravo gen=3 phase=backup master=0 wan_down=1 wan_fail=0";
        assert!(maintenance_off_check("owner", Some((bad, fresh))).is_err());
        assert!(maintenance_off_check("owner", Some((ok, fresh))).is_ok());
        assert!(maintenance_off_check("backup", Some((bad, fresh))).is_ok());
        assert!(maintenance_off_check("owner", None).is_ok());
    }

    #[test]
    fn a_failed_proof_survives_a_restart_of_the_controller() {
        let mut c = Controller::new(State::default());
        assert!(!c.wan_failed && c.wan_fail_remaining(0).is_none());
        c.restore_wan_fail(1_000, 0);
        assert!(!c.wan_failed, "an expired flag is not restored");
        c.restore_wan_fail(1_000, 120_000);
        assert!(c.wan_failed);
        assert_eq!(c.wan_fail_remaining(21_000), Some(100_000));
    }

    #[test]
    fn maintenance_handoff_skips_a_peer_whose_wan_failed() {
        let (mut c, mut t) = owner_c(true);
        let bad = PeerView {
            wan_fail: true,
            ..healthy_backup_peer()
        };
        let tend = t + 4 * HANDOFF_MS;
        while t < tend {
            let a = c.step(&inp(t, Vrrp::Master, bad));
            assert!(!a.contains(&Action::StopKeepalived), "{a:?}");
            t += 50;
        }
    }

    #[test]
    fn wan_fail_survives_the_wire_and_older_peers_read_as_false() {
        let m = PeerMsg {
            node: "a".into(),
            seq: 1,
            generation: 1,
            phase: Phase::Backup,
            master: false,
            wan_down: true,
            wan_fail: true,
        };
        assert_eq!(PeerMsg::parse(&m.render("k"), "k"), Some(m.clone()));
        // a message of an older version has no wan_fail key (and is signed over its own body)
        let body = "HAF1 node=a seq=1 gen=1 phase=backup master=0 wan_down=1";
        let old = format!("{body} tag={}", tag("k", body));
        assert_eq!(PeerMsg::parse(&old, "k").map(|x| x.wan_fail), Some(false));
        let mut t = PeerTracker::new(0, 1500);
        t.record(100, m);
        assert!(t.view(200, true).wan_fail);
    }

    /// f-cyc1 cycle 66 (Dec 22 ~02:42 PST): alpha's notify hook could not run for 18-30 s around the failback, the notify files
    /// kept saying BACKUP while keepalived was MASTER with both virtual addresses on the LAN: 35.5 s without an owner. The
    /// addresses are the second witness.
    #[test]
    fn virtual_addresses_outrank_a_blind_notify_hook() {
        use Vrrp::*;
        assert_eq!(
            reconcile_with_vips(Some(Backup), 2, Some(2)),
            Master,
            "hook blind, VIPs here"
        );
        assert_eq!(
            reconcile_with_vips(None, 2, Some(2)),
            Master,
            "no file at all, VIPs here"
        );
        assert_eq!(
            reconcile_with_vips(Some(Master), 2, Some(0)),
            Backup,
            "stale MASTER, VIPs gone"
        );
        assert_eq!(
            reconcile_with_vips(Some(Fault), 2, Some(2)),
            Fault,
            "a track script holds it in FAULT"
        );
        assert_eq!(
            reconcile_with_vips(Some(Backup), 2, Some(1)),
            Backup,
            "half of them: not master"
        );
        assert_eq!(
            reconcile_with_vips(Some(Master), 2, Some(1)),
            Master,
            "mid-transition: the files decide"
        );
        assert_eq!(
            reconcile_with_vips(Some(Backup), 2, None),
            Backup,
            "unreadable: the files decide"
        );
        assert_eq!(reconcile_with_vips(None, 0, None), Unknown);
        assert_eq!(
            reconcile_with_vips(Some(Master), 0, Some(0)),
            Master,
            "no VIPs configured: the files decide"
        );
    }

    #[test]
    fn maintenance_on_is_refused_without_a_healthy_peer() {
        let ok = "node=b gen=3 phase=backup master=0 wan_down=1 wan_fail=0\n";
        let fresh = Duration::from_millis(400);
        assert!(maintenance_on_check("owner", Some((ok, fresh))).is_ok());
        assert!(
            maintenance_on_check("backup", None).is_ok(),
            "not the owner: nothing to hand over"
        );
        assert!(maintenance_on_check("owner", None)
            .unwrap_err()
            .contains("not been heard"));
        assert!(
            maintenance_on_check("owner", Some((ok, Duration::from_secs(9))))
                .unwrap_err()
                .contains("9 s ago")
        );
        let bad = "node=b gen=3 phase=backup master=0 wan_down=1 wan_fail=1\n";
        assert!(maintenance_on_check("owner", Some((bad, fresh)))
            .unwrap_err()
            .contains("failed to bring its own WAN up"));
        let both = "node=b gen=3 phase=owner master=1 wan_down=0 wan_fail=0\n";
        assert!(maintenance_on_check("owner", Some((both, fresh)))
            .unwrap_err()
            .contains("two members"));
        let held = "node=b gen=3 phase=superseded master=0 wan_down=1 wan_fail=0\n";
        assert!(
            maintenance_on_check("owner", Some((held, fresh))).is_ok(),
            "the hand-off waits for the hold to end by itself"
        );
    }

    #[test]
    fn a_blind_hook_is_repaired_from_the_virtual_addresses() {
        let conf = "vrrp_instance v4 {\n    virtual_ipaddress {\n        192.0.2.1/24 dev ens18\n    }\n}\nvrrp_instance v6 {\n    virtual_ipaddress {\n        fd00:db8::1/64 dev ens18\n    }\n}\n";
        let insts = conf_instances(conf);
        assert_eq!(insts.len(), 2);
        let v4 = ("ens18".to_string(), "192.0.2.1".parse().unwrap());
        let v6 = ("ens18".to_string(), "fd00:db8::1".parse().unwrap());
        let both: std::collections::HashSet<_> = [v4.clone(), v6.clone()].into_iter().collect();
        let none = std::collections::HashSet::new();
        let f = |m: &'static str| move |_: &str| Some(m.to_string());
        // VIPs here, files say BACKUP: both instances are published as MASTER
        assert_eq!(
            plan_instance_repair(&insts, &both, f("BACKUP")),
            vec![("v4".to_string(), "MASTER"), ("v6".to_string(), "MASTER")]
        );
        // nothing to do when the files agree, when no file exists and no address, or when a track script holds FAULT
        assert!(plan_instance_repair(&insts, &both, f("MASTER")).is_empty());
        assert!(plan_instance_repair(&insts, &none, f("BACKUP")).is_empty());
        assert!(plan_instance_repair(&insts, &both, f("FAULT")).is_empty());
        // files say MASTER but the addresses are gone: BACKUP; half the addresses: unchanged
        assert_eq!(plan_instance_repair(&insts, &none, f("MASTER")).len(), 2);
        let one: std::collections::HashSet<_> = [v4].into_iter().collect();
        assert_eq!(
            plan_instance_repair(&insts, &one, f("BACKUP")),
            vec![("v4".to_string(), "MASTER")]
        );
        // no file at all and the addresses there: MASTER
        assert_eq!(plan_instance_repair(&insts, &both, |_: &str| None).len(), 2);
    }

    #[test]
    fn vips_are_read_from_the_keepalived_conf() {
        let conf = "vrrp_instance v4 {\n    state BACKUP\n    virtual_ipaddress {\n        192.0.2.1/24 dev ens18\n    }\n    notify /x\n}\n\nvrrp_instance v6 {\n    virtual_ipaddress {\n        fd00:db8:1::1/64 dev ens18\n    }\n}\n";
        let v = conf_vips(conf);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], ("ens18".to_string(), "192.0.2.1".parse().unwrap()));
        assert_eq!(v[1].1, "fd00:db8:1::1".parse::<std::net::IpAddr>().unwrap());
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
