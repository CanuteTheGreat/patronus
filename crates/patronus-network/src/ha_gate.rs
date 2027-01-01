//! HA WAN gate: the small decision core that says which member may own the internet line.
//! Design 2.2.E / 2.2.F / 6.3 step 7 (docs/HA-GATE.md). Pure (no I/O, no clock of its own), so the
//! property tests in `ha_gate_sim` can drive two of them through every order of events.
//!
//! # Why this is not `ha_fence_ctl`
//!
//! The old controller opens the WAN on a peer MESSAGE ("released", "dead on every path"). A message
//! can be late, duplicated or from a previous life of the peer, so no rule on messages alone is safe.
//! Here safety never depends on a message. It depends on the WAN medium itself, which both members
//! share (they hang on the same modem bridge), and on one kernel fact:
//!
//! * **Lease.** The owner's egress is an nft set element with a timeout (`window_ms`) that the
//!   100 ms refresher renews. Hung or dead user space = the kernel stops the egress by itself.
//! * **Beacons.** While its gate is open the owner sends an authenticated beacon (own source MAC,
//!   not the shared one, so the modem bridge never relearns the shared MAC) at every refresh.
//!   Its data frames carry the shared MAC. Either is "foreign activity" to the other member.
//! * **Open rule.** A member opens only after (1) `listen_need` ms without any foreign activity
//!   (rank-staggered: the lower node name waits less), then (2) `probe_ms` more ms during which it
//!   sends probe beacons itself and still hears nothing, and (3) it heard the modem recently (its
//!   own listener demonstrably works). Any foreign activity while listening or probing aborts.
//!
//! Proof sketch for "never two open gates", with medium delay <= tau, probes/beacons at most one
//! refresh apart and `probe_ms >= window + 2 tau + refresh + exec_lag` (checked by [`Config::validate`]):
//! take two members that both complete their probe windows, M1 opening at x, M0 at m > x.
//! M1 emits continuously (probes, then beacons, never a gap above one refresh) from the start of
//! its window. Either M0's window starts after x - tau: then M1's beacons land inside it and M0
//! aborts. Or M0 emitted a probe before x - tau, inside M1's window or just before it, which M1
//! hears and aborts on. A vanished owner (hang, crash, pause) has a live lease for at most
//! `window_ms` after its last renewal, shorter than any probe window, so its last frame is
//! always followed by a full quiet window before anybody opens. Ranks and staggers only decide
//! WHO wins a collision (liveness), never whether two can win. Messages carry hints (is the peer
//! healthy enough to take over when I have a local fault) and nothing else.
//!
//! Assumptions (stated again in docs/HA-GATE.md): the two WAN ports and the modem are one L2
//! segment (no port isolation), delivery delay <= `tau_ms` and no run of lost beacons longer than
//! the probe window holds; the kernel clock advances while a guest is paused (nft timeouts are
//! jiffies based and catch up on resume); the monotonic clock never runs backwards.
//!
//! Reuses the pure core of `ha_fence`: [`State`]/[`Phase`] (persisted phase and ownership
//! generation, "an owner marker found at boot is a previous life"), [`Watchdog`] (pause/jump
//! detection) and the ruleset/renewal shape of `render_gate`.

use crate::ha_fence::{Phase, State, Watchdog};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

pub const BEACON_ETHERTYPE: u16 = 0x88b5;
/// locally administered multicast: flooded by every bridge, never learned as a source
pub const BEACON_DST: [u8; 6] = [0x03, 0x00, 0x00, 0x48, 0x47, 0x01];
pub const GATE_TABLE: &str = "patronus_ha_gate";
pub const STATE_FILE: &str = "/var/lib/patronus-ha/ha-gate";
pub const STATUS_FILE: &str = "/run/patronus-ha/ha-gate.status";

/// The gate's beat: how often the owner renews its permission and sends a beacon (`refresh_ms`, and `probe_period_ms` with it).
/// A frozen member that wakes up (host pause) stops sending when it hears the first beacon of the new owner, so the shorter the
/// beat the shorter the moment of two owners. Set per pair (`ha.gate_beat_ms`, web page and `patronus ha-sync gate-beat`).
pub const BEAT_DEFAULT_MS: u64 = 100;
pub const BEAT_MIN_MS: u64 = 20;
pub const BEAT_MAX_MS: u64 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub node: String,
    pub secret: String,
    /// 0 = lower node name = wins a collision
    pub rank: u8,
    /// kernel dead-man: egress lives this long after the last renewal
    pub window_ms: u64,
    pub refresh_ms: u64,
    pub probe_ms: u64,
    pub probe_period_ms: u64,
    /// assumed upper bound of medium delay plus listener scheduling
    pub tau_ms: u64,
    /// extra listen time of rank 1 over rank 0 (must exceed a probe window)
    pub stagger_ms: u64,
    /// apply the rank stagger only after a collision (a foreign Probe heard while we were
    /// probing ourselves). Ranks only decide liveness, never safety (see the proof sketch), so a
    /// lone claimant (the peer died) need not wait for a stagger that exists for a tie it is not in.
    pub collision_stagger: bool,
    /// the modem must have been heard within this long before a member opens
    pub modem_silence_ms: u64,
    pub peer_fresh_ms: u64,
    pub damp_base_ms: u64,
    pub damp_cap_ms: u64,
    pub damp_decay_ms: u64,
    /// a local fault must be gone this long before the member may open again
    pub fault_clear_ms: u64,
    /// A member that was frozen (double owner heard while open, or a time gap) waits at most this long for the connection-table
    /// resync (`table-ready` flag in the control directory) before it takes the WAN back.
    pub table_wait_ms: u64,
}

impl Config {
    pub fn new(node: &str, secret: &str, rank: u8) -> Self {
        Self {
            node: node.into(),
            secret: secret.into(),
            rank,
            window_ms: 400,
            refresh_ms: BEAT_DEFAULT_MS,
            probe_ms: 750,
            probe_period_ms: BEAT_DEFAULT_MS,
            tau_ms: 50,
            stagger_ms: 1000,
            collision_stagger: false,
            modem_silence_ms: 5000,
            peer_fresh_ms: 1500,
            damp_base_ms: 60_000,
            damp_cap_ms: 900_000,
            damp_decay_ms: 600_000,
            fault_clear_ms: 5000,
            table_wait_ms: 6000,
        }
    }

    /// How old a decision may be when the kernel sees it. A renewal (or the opening) executed later than
    /// this was decided before a stall and is dropped: the member then closes and starts from silence.
    pub fn exec_lag_ms(&self) -> u64 {
        2 * self.tau_ms
    }

    /// Quiet needed before probing starts: longer than one beacon gap, so a live owner always
    /// keeps a standby out of the probe phase (no probe noise next to a healthy owner).
    pub fn listen_base_ms(&self) -> u64 {
        self.refresh_ms + 2 * self.tau_ms
    }

    pub fn listen_need(&self, after_bye: bool) -> u64 {
        self.listen_need_for(after_bye, true)
    }

    /// `collided`: a foreign Probe was heard during our own probe since we last opened.
    pub fn listen_need_for(&self, after_bye: bool, collided: bool) -> u64 {
        if after_bye {
            0
        } else if self.collision_stagger && !collided {
            self.listen_base_ms()
        } else {
            self.listen_base_ms() + self.rank as u64 * self.stagger_ms
        }
    }

    /// The timing relations the safety argument needs (5 % clock-rate margin included).
    pub fn validate(&self) -> Result<(), String> {
        let need =
            (self.window_ms + 2 * self.tau_ms + self.refresh_ms + self.exec_lag_ms()) * 105 / 100;
        if self.probe_ms < need {
            return Err(format!(
                "probe_ms {} < {} (window + 2 tau + refresh + exec lag, +5%)",
                self.probe_ms, need
            ));
        }
        if self.probe_period_ms == 0 || self.probe_period_ms > self.refresh_ms {
            return Err(
                "probe_period_ms must be 1..=refresh_ms (no gap in a claimant's emission)".into(),
            );
        }
        if self.refresh_ms * 3 > self.window_ms {
            return Err("window_ms must hold at least three refreshes".into());
        }
        if self.stagger_ms < self.probe_ms + self.refresh_ms + 2 * self.tau_ms {
            return Err("stagger_ms must exceed a probe window plus a beacon gap".into());
        }
        if self.node.is_empty() || self.node.len() > 15 || self.secret.is_empty() {
            return Err("node name 1..=15 bytes and a secret are required".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// wire formats
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// a claimant listening-and-announcing before it opens
    Probe,
    /// an owner (gate open) at every refresh
    Own,
    /// the owner closed its gate on purpose (sent after the flush)
    Bye,
}

impl Kind {
    fn byte(self) -> u8 {
        match self {
            Kind::Probe => 1,
            Kind::Own => 2,
            Kind::Bye => 3,
        }
    }
    fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            1 => Kind::Probe,
            2 => Kind::Own,
            3 => Kind::Bye,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beacon {
    pub kind: Kind,
    pub node: String,
    pub epoch: u64,
    pub seq: u64,
}

pub(crate) fn tag12(secret: &str, body: &[u8]) -> [u8; 12] {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    h.update(b"\n");
    h.update(body);
    let d = h.finalize();
    let mut t = [0u8; 12];
    t.copy_from_slice(&d[..12]);
    t
}

impl Beacon {
    /// A complete Ethernet frame, source = the member's own MAC.
    pub fn frame(&self, src: [u8; 6], secret: &str) -> Vec<u8> {
        let mut p = Vec::with_capacity(48);
        p.extend_from_slice(b"HGB1");
        p.push(self.kind.byte());
        p.extend_from_slice(&self.epoch.to_be_bytes());
        p.extend_from_slice(&self.seq.to_be_bytes());
        let n = self.node.as_bytes();
        p.push(n.len().min(15) as u8);
        p.extend_from_slice(&n[..n.len().min(15)]);
        let t = tag12(secret, &p);
        p.extend_from_slice(&t);
        let mut f = Vec::with_capacity(14 + p.len().max(46));
        f.extend_from_slice(&BEACON_DST);
        f.extend_from_slice(&src);
        f.extend_from_slice(&BEACON_ETHERTYPE.to_be_bytes());
        f.extend_from_slice(&p);
        while f.len() < 60 {
            f.push(0);
        }
        f
    }

    /// `None` for anything that is not a correctly signed beacon.
    pub fn parse(frame: &[u8], secret: &str) -> Option<Beacon> {
        if frame.len() < 14 + 4 + 1 + 16 + 1 + 12
            || frame[0..6] != BEACON_DST
            || frame[12..14] != BEACON_ETHERTYPE.to_be_bytes()
        {
            return None;
        }
        let p = &frame[14..];
        if &p[..4] != b"HGB1" {
            return None;
        }
        let kind = Kind::from_byte(p[4])?;
        let epoch = u64::from_be_bytes(p[5..13].try_into().ok()?);
        let seq = u64::from_be_bytes(p[13..21].try_into().ok()?);
        let nl = p[21] as usize;
        if nl > 15 || p.len() < 22 + nl + 12 {
            return None;
        }
        let node = String::from_utf8(p[22..22 + nl].to_vec()).ok()?;
        let body = &p[..22 + nl];
        if p[22 + nl..22 + nl + 12] != tag12(secret, body) {
            return None;
        }
        Some(Beacon {
            kind,
            node,
            epoch,
            seq,
        })
    }
}

/// What a member tells its peer over the sync link and the LAN (hints only, see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerMsg {
    pub node: String,
    pub boot: u64,
    pub seq: u64,
    pub epoch: u64,
    pub owner: bool,
    pub healthy: bool,
    pub carrier: bool,
    /// entries in this member's conntrackd internal cache: the peer that resyncs from us knows when our bulk is complete
    pub ctn: Option<u32>,
}

impl PeerMsg {
    pub fn render(&self, secret: &str) -> String {
        let body = format!(
            "HGT1 node={} boot={} seq={} epoch={} owner={} healthy={} carrier={}",
            self.node,
            self.boot,
            self.seq,
            self.epoch,
            self.owner as u8,
            self.healthy as u8,
            self.carrier as u8
        ) + &self.ctn.map(|n| format!(" ctn={n}")).unwrap_or_default();
        let t: String = tag12(secret, body.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{body} tag={t}")
    }

    pub fn parse(line: &str, secret: &str) -> Option<Self> {
        let (body, t) = line.trim().rsplit_once(" tag=")?;
        let want: String = tag12(secret, body.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if t != want {
            return None;
        }
        let mut it = body.split_whitespace();
        if it.next()? != "HGT1" {
            return None;
        }
        let kv: HashMap<&str, &str> = it.filter_map(|x| x.split_once('=')).collect();
        let b = |k: &str| kv.get(k).map(|v| *v == "1");
        Some(Self {
            node: kv.get("node")?.to_string(),
            boot: kv.get("boot")?.parse().ok()?,
            seq: kv.get("seq")?.parse().ok()?,
            epoch: kv.get("epoch")?.parse().ok()?,
            owner: b("owner")?,
            healthy: b("healthy")?,
            carrier: b("carrier")?,
            ctn: kv.get("ctn").and_then(|v| v.parse().ok()),
        })
    }
}

/// Latest accepted message of the peer. Stale (lower sequence of the same boot), duplicated and
/// reordered messages are dropped; a new boot id is always accepted.
#[derive(Debug, Default, Clone)]
pub struct PeerTrack {
    last: Option<(u64, PeerMsg)>,
}

impl PeerTrack {
    pub fn record(&mut self, now: u64, own_node: &str, m: PeerMsg) -> bool {
        if m.node == own_node {
            return false;
        }
        if let Some((_, l)) = &self.last {
            if l.node == m.node && l.boot == m.boot && m.seq <= l.seq {
                return false;
            }
        }
        self.last = Some((now, m));
        true
    }
    pub fn fresh(&self, now: u64, fresh_ms: u64) -> Option<&PeerMsg> {
        match &self.last {
            Some((t, m)) if now.saturating_sub(*t) < fresh_ms => Some(m),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// flap damping
// ---------------------------------------------------------------------------

/// At most one TAKEOVER (an open while the peer was the last owner) per hold time; each takeover
/// inside the decay window doubles the hold. Resuming one's own ownership after a blink is never damped.
#[derive(Debug, Default, Clone)]
pub struct Damper {
    takeovers: VecDeque<u64>,
    hold_until: u64,
}

impl Damper {
    pub fn allows(&self, now: u64) -> bool {
        now >= self.hold_until
    }
    pub fn hold_until(&self) -> u64 {
        self.hold_until
    }
    pub fn record_takeover(&mut self, now: u64, base: u64, cap: u64, decay: u64) {
        while self
            .takeovers
            .front()
            .is_some_and(|t| now.saturating_sub(*t) > decay)
        {
            self.takeovers.pop_front();
        }
        self.takeovers.push_back(now);
        let n = (self.takeovers.len() as u32 - 1).min(16);
        self.hold_until = now + base.saturating_mul(1u64 << n).min(cap);
    }
}

// ---------------------------------------------------------------------------
// the gate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// gate closed, no carrier, not wanted, damped or faulty
    Closed,
    /// wanted: waiting for quiet
    Listen,
    /// wanted: announcing probes
    Probe { start: u64, last_probe: Option<u64> },
    /// gate open: the refresher renews the lease
    Open,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Inputs {
    /// keepalived says this member should own (MASTER)
    pub want: bool,
    /// WAN carrier
    pub carrier: bool,
    /// local health (disk full, store read-only ...)
    pub local_fault: bool,
    /// upstream (provider) reachability. Deliberately never a reason to switch: logged only.
    pub provider_up: bool,
    /// planned hand-off by an operator: skips flap damping
    pub force: bool,
    /// the control file `table-ready` says `0`: the connection-table resync of a member that came back is not committed yet
    pub table_pending: bool,
    /// entries of our conntrackd internal cache (None: no state sync or not readable)
    pub ctn: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    Beacon(Beacon),
    /// a frame whose source is the shared MAC that this member did not send
    SharedData,
    /// any other frame (the modem, other hosts): proves the listener and the medium work
    Modem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// add the owner element with timeout `window_ms` (replace) and send an `Own` beacon
    Renew,
    /// remove the owner element now
    Flush,
    /// write `0` to the control file `table-ready` (the resync of the notify script writes `1` when it has committed)
    TableWait,
    Beacon(Kind),
    Persist(State),
    Log(String),
}

#[derive(Debug)]
pub struct Gate {
    pub cfg: Config,
    pub mode: Mode,
    pub st: State,
    last_tick: Option<u64>,
    anchor: u64,
    anchor_bye: bool,
    /// a foreign Probe overlapped our own probe (tie): rank stagger applies (collision_stagger)
    collided: bool,
    last_modem: Option<u64>,
    wd: Watchdog,
    last_renew: u64,
    last_carrier: bool,
    peer: PeerTrack,
    pub damp: Damper,
    /// the peer was the last owner we know of (a takeover from it is damped)
    peer_owned_last: bool,
    fault_seen: bool,
    fault_since_clear: Option<u64>,
    fault_logged: bool,
    /// since when this member waits for its connection table (it was frozen or had a double owner)
    hold_since: Option<u64>,
    hold_logged: bool,
    pub seq: u64,
    pub opens: u64,
    pub takeovers: u64,
    pub conflicts: u64,
}

impl Gate {
    /// `persisted`: the state file content; an owner marker found at boot is a previous life.
    pub fn new(cfg: Config, persisted: State, now: u64) -> Self {
        Self {
            cfg,
            mode: Mode::Closed,
            st: persisted.after_boot(),
            last_tick: None,
            anchor: now,
            anchor_bye: false,
            collided: false,
            last_modem: None,
            wd: Watchdog::default(),
            last_renew: 0,
            last_carrier: false,
            peer: PeerTrack::default(),
            damp: Damper::default(),
            peer_owned_last: false,
            fault_seen: false,
            fault_since_clear: None,
            fault_logged: false,
            hold_since: None,
            hold_logged: false,
            seq: 0,
            opens: 0,
            takeovers: 0,
            conflicts: 0,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.st.generation
    }

    pub fn is_open(&self) -> bool {
        self.mode == Mode::Open
    }

    pub fn peer_msg(&mut self, now: u64, m: PeerMsg) -> bool {
        let n = self.cfg.node.clone();
        self.peer.record(now, &n, m)
    }

    /// The peer's gate spoke within 500 ms (`peer_fresh_ms` at most) and said it does not own the WAN.
    pub fn peer_proven_closed(&self, now: u64) -> bool {
        self.peer
            .fresh(now, self.cfg.peer_fresh_ms.min(500))
            .is_some_and(|m| !m.owner)
    }

    /// The peer could take the WAN over right now, as far as its last fresh message says.
    pub fn peer_eligible(&self, now: u64) -> bool {
        self.peer
            .fresh(now, self.cfg.peer_fresh_ms)
            .is_some_and(|m| m.healthy && m.carrier && !m.owner)
    }

    pub fn my_msg(&mut self, boot: u64, inp: &Inputs) -> PeerMsg {
        self.seq += 1;
        PeerMsg {
            node: self.cfg.node.clone(),
            boot,
            seq: self.seq,
            epoch: self.epoch(),
            owner: self.is_open(),
            healthy: !inp.local_fault,
            carrier: inp.carrier,
            ctn: inp.ctn,
        }
    }

    fn requalify(&mut self, now: u64) {
        self.mode = Mode::Closed;
        self.anchor = now;
        self.anchor_bye = false;
    }

    fn close(&mut self, now: u64, acts: &mut Vec<Act>, why: &str, bye: bool) {
        if self.mode == Mode::Open {
            acts.push(Act::Flush);
            if bye {
                acts.push(Act::Beacon(Kind::Bye));
            }
            self.st = self.st.on_backup();
            acts.push(Act::Persist(self.st));
            acts.push(Act::Log(format!("gate closed: {why}")));
        } else if !matches!(self.mode, Mode::Closed) {
            acts.push(Act::Log(format!("claim dropped: {why}")));
        }
        self.mode = Mode::Closed;
        self.anchor = now;
        self.anchor_bye = false;
    }

    /// A frame of the medium (listener thread).
    pub fn frame(&mut self, now: u64, seen: Seen) -> Vec<Act> {
        let mut acts = Vec::new();
        match seen {
            Seen::Modem => {
                self.last_modem = Some(now);
            }
            Seen::Beacon(b) => {
                if b.node == self.cfg.node {
                    return acts; // a reflection of our own beacon
                }
                self.foreign(
                    now,
                    b.kind == Kind::Bye,
                    b.kind == Kind::Own,
                    b.epoch,
                    &mut acts,
                );
            }
            Seen::SharedData => {
                // A frame with the shared MAC as source that no beacon explains. While we are open and the peer's gate says, fresh
                // over the sync link, that it is NOT open (its egress table is closed: it cannot be forwarding), the frame is
                // noise of the peer's kernel (a member that came back: DAD, MLD) and must not take the WAN away from the owner.
                // No fresh peer message, or a peer that says it owns: the old rule, both close.
                if self.mode == Mode::Open && self.peer_proven_closed(now) {
                    acts.push(Act::Log(
                        "shared-MAC frame ignored: the peer's gate reports itself closed".into(),
                    ));
                } else {
                    self.foreign(now, false, true, 0, &mut acts);
                }
            }
        }
        acts
    }

    fn foreign(
        &mut self,
        now: u64,
        bye: bool,
        owner_activity: bool,
        epoch: u64,
        acts: &mut Vec<Act>,
    ) {
        if owner_activity && epoch > 0 {
            self.st.generation = self.st.generation.max(epoch);
        }
        if owner_activity {
            self.peer_owned_last = true;
        }
        match self.mode {
            Mode::Open => {
                // somebody else is on the line with us: both sides close, the stagger sorts it out
                if owner_activity {
                    self.conflicts += 1;
                    self.st = self.st.on_resume();
                    acts.push(Act::Persist(self.st));
                    self.hold_table(now, acts);
                    self.close(
                        now,
                        acts,
                        "foreign owner frames while open (double owner)",
                        false,
                    );
                    self.anchor_bye = false;
                }
                // a probe or bye while we are the owner: the claimant will hear our beacon and give up
            }
            _ => {
                if !matches!(self.mode, Mode::Closed) {
                    acts.push(Act::Log("probe aborted: foreign activity".into()));
                }
                if matches!(self.mode, Mode::Probe { .. }) && !bye && !owner_activity {
                    self.collided = true;
                }
                self.anchor = now;
                self.anchor_bye = bye;
                if self.mode != Mode::Closed {
                    self.mode = Mode::Listen;
                }
            }
        }
    }

    /// The periodic step (the refresher, every `refresh_ms` or sooner).
    pub fn tick(&mut self, now: u64, wall: u64, inp: &Inputs) -> Vec<Act> {
        let mut acts = Vec::new();
        let gap = self.last_tick.map(|t| now.saturating_sub(t));
        self.last_tick = Some(now);
        let resumed = self.wd.tick(now, wall) || gap.is_some_and(|g| g > self.cfg.window_ms);
        if resumed {
            // time passed that we did not see: the lease is gone (or about to be) and the peer
            // may have taken over. Whatever we were, we start again from silence.
            acts.push(Act::Flush);
            if self.mode == Mode::Open {
                self.st = self.st.on_resume();
                acts.push(Act::Persist(self.st));
                self.hold_table(now, &mut acts);
            }
            acts.push(Act::Log(format!(
                "time jump or pause (gap {gap:?} ms): requalifying"
            )));
            self.requalify(now);
        }
        // `inp.provider_up` is deliberately not read: an upstream outage is never a reason to
        // switch (both members would ping-pong between two equally dead lines).

        // carrier: the line is dead for us, nothing we send leaves. After it returns the peer may
        // have taken over, so we listen again from scratch (no timer-based grace on the gate).
        if !inp.carrier {
            if self.last_carrier || self.mode != Mode::Closed {
                self.close(now, &mut acts, "no carrier", false);
                self.st = self.st.on_backup();
            }
            self.last_carrier = false;
            self.anchor = now;
            return acts;
        }
        if !self.last_carrier {
            self.last_carrier = true;
            self.requalify(now);
        }

        // local fault bookkeeping
        if inp.local_fault {
            self.fault_seen = true;
            self.fault_since_clear = None;
        } else if self.fault_seen && self.fault_since_clear.is_none() {
            self.fault_since_clear = Some(now);
        }
        let fault_ok = !inp.local_fault
            && (!self.fault_seen
                || self
                    .fault_since_clear
                    .is_some_and(|t| now.saturating_sub(t) >= self.cfg.fault_clear_ms));

        match self.mode {
            Mode::Open => {
                if now.saturating_sub(self.last_renew) > self.cfg.window_ms {
                    // Structural guard: the lease has lapsed in the kernel (whatever the reason). A lapsed
                    // lease is never revived: the peer may already own the line. Start again from silence.
                    acts.push(Act::Flush);
                    self.st = self.st.on_resume();
                    acts.push(Act::Persist(self.st));
                    acts.push(Act::Log(
                        "lease lapsed without a renewal: requalifying".into(),
                    ));
                    self.requalify(now);
                    return acts;
                }
                if !inp.want {
                    self.close(now, &mut acts, "no longer wanted (hand-off)", true);
                } else if inp.local_fault && self.peer_eligible(now) {
                    self.close(now, &mut acts, "local fault and the peer is healthy", true);
                } else {
                    if inp.local_fault && !self.fault_logged {
                        self.fault_logged = true;
                        acts.push(Act::Log(
                            "local fault, but the peer cannot take over: staying owner".into(),
                        ));
                    } else if !inp.local_fault {
                        self.fault_logged = false;
                    }
                    if now.saturating_sub(self.last_renew) >= self.cfg.refresh_ms {
                        self.last_renew = now;
                        acts.push(Act::Renew);
                    }
                }
            }
            _ => {
                // Flap damping stops two LIVE members from trading the line: it holds a TAKEOVER FROM AN OWNER. A peer that has been silent
                // on the sync link for longer than `peer_fresh_ms` (paused, crashed, powered off), or that says it does not own the line
                // (it yielded to VRRP), is not being robbed: waiting for the damper's hold would leave the line dead for minutes (bench
                // idx 17: 209 s without an owner after a 90 s pause, the returning member was damped while the peer had stepped down).
                // The listen and probe window still guards the WAN.
                let may_try = inp.want
                    && fault_ok
                    && (inp.force
                        || self.damp.allows(now)
                        || self
                            .peer
                            .fresh(now, self.cfg.peer_fresh_ms)
                            .is_none_or(|m| !m.owner));
                if !may_try {
                    if self.mode != Mode::Closed {
                        acts.push(Act::Log(
                            "claim dropped: not wanted, faulty or damped".into(),
                        ));
                    }
                    self.mode = Mode::Closed;
                    // keep the anchor current while we only listen
                    return acts;
                }
                let modem_ok = self
                    .last_modem
                    .is_some_and(|t| now.saturating_sub(t) <= self.cfg.modem_silence_ms);
                if self.mode == Mode::Closed {
                    self.mode = Mode::Listen;
                }
                if self.mode == Mode::Listen
                    && modem_ok
                    && now.saturating_sub(self.anchor)
                        >= self.cfg.listen_need_for(self.anchor_bye, self.collided)
                {
                    self.mode = Mode::Probe {
                        start: now,
                        last_probe: None,
                    };
                }
                if let Mode::Probe { start, last_probe } = self.mode {
                    if !modem_ok {
                        // deaf: our listener proves nothing
                        self.mode = Mode::Listen;
                        self.anchor = now;
                        acts.push(Act::Log("probe aborted: the modem was not heard".into()));
                    } else if now.saturating_sub(start) >= self.cfg.probe_ms {
                        // quiet for the whole window and we announced ourselves throughout
                        if self.table_must_wait(now, inp) {
                            if !self.hold_logged {
                                self.hold_logged = true;
                                acts.push(Act::Log(
                                    "gate stays closed: waiting for the connection-table resync"
                                        .into(),
                                ));
                            }
                        } else {
                            self.open(now, inp, &mut acts);
                        }
                    } else if last_probe
                        .is_none_or(|t| now.saturating_sub(t) >= self.cfg.probe_period_ms)
                    {
                        self.mode = Mode::Probe {
                            start,
                            last_probe: Some(now),
                        };
                        acts.push(Act::Beacon(Kind::Probe));
                    }
                }
            }
        }
        acts
    }

    /// This member was the owner and has been away (double owner heard while open, or a pause): its connection table is
    /// older than the peer's. Forwarding with it makes entries of its own (tcp_loose) that the peer's correct ones cannot
    /// replace, so the WAN stays closed until the resync says it is committed (bounded by `table_wait_ms`).
    fn hold_table(&mut self, now: u64, acts: &mut Vec<Act>) {
        self.hold_since = Some(now);
        self.hold_logged = false;
        acts.push(Act::TableWait);
    }

    fn table_must_wait(&self, now: u64, inp: &Inputs) -> bool {
        self.hold_since
            .is_some_and(|t| inp.table_pending && now.saturating_sub(t) < self.cfg.table_wait_ms)
    }

    fn open(&mut self, now: u64, inp: &Inputs, acts: &mut Vec<Act>) {
        self.hold_since = None;
        self.hold_logged = false;
        let takeover = self.peer_owned_last;
        if takeover {
            self.damp.record_takeover(
                now,
                self.cfg.damp_base_ms,
                self.cfg.damp_cap_ms,
                self.cfg.damp_decay_ms,
            );
            self.takeovers += 1;
        }
        let _ = inp;
        self.collided = false;
        self.peer_owned_last = false;
        self.opens += 1;
        self.st = State {
            phase: Phase::Owner,
            generation: self.st.generation + 1,
        };
        self.mode = Mode::Open;
        self.last_renew = now;
        acts.push(Act::Persist(self.st));
        acts.push(Act::Renew);
        acts.push(Act::Log(format!(
            "gate OPEN epoch {} ({})",
            self.st.generation,
            if takeover { "takeover" } else { "own" }
        )));
    }

    /// The `nft` or beacon send failed in the runtime: fail safe, we do not know our lease.
    pub fn io_error(&mut self, now: u64) -> Vec<Act> {
        let mut a = vec![Act::Flush];
        if self.mode == Mode::Open {
            self.st = self.st.on_resume();
            a.push(Act::Persist(self.st));
        }
        self.requalify(now);
        a.push(Act::Log("I/O error: gate closed".into()));
        a
    }
}

// ---------------------------------------------------------------------------
// kernel side
// ---------------------------------------------------------------------------

/// The nft ruleset of the WAN egress gate. Beacons always pass; everything else only while the
/// timed `owner` element lives. Nothing else on the device may transmit.
pub fn render_ruleset(wan_dev: &str) -> String {
    let d = BEACON_DST
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    format!(
        "table netdev {GATE_TABLE} {{\n\
         \x20set owner {{ type ether_addr; flags timeout; }}\n\
         \x20chain tx {{\n\
         \x20\x20type filter hook egress device \"{wan_dev}\" priority 0; policy drop;\n\
         \x20\x20ether type {BEACON_ETHERTYPE:#06x} ether daddr {d} counter accept\n\
         \x20\x20ether saddr @owner counter accept\n\
         \x20}}\n}}\n"
    )
}

/// One atomic transaction: the element is replaced by a fresh one with the full timeout.
pub fn render_renew(shared_mac: &str, window_ms: u64) -> String {
    format!(
        "flush set netdev {GATE_TABLE} owner\n\
         add element netdev {GATE_TABLE} owner {{ {shared_mac} timeout {window_ms}ms }}\n"
    )
}

pub fn render_flush() -> String {
    format!("flush set netdev {GATE_TABLE} owner\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(rank: u8) -> Config {
        Config::new(if rank == 0 { "alpha" } else { "bravo" }, "s3cret", rank)
    }

    #[test]
    fn default_config_is_valid() {
        cfg(0).validate().unwrap();
        cfg(1).validate().unwrap();
    }

    #[test]
    fn validate_rejects_short_probe_window() {
        let mut c = cfg(0);
        c.probe_ms = c.window_ms; // a hung owner's lease could outlive the probe
        assert!(c.validate().is_err());
        let mut c = cfg(0);
        c.probe_period_ms = c.refresh_ms + 1;
        assert!(c.validate().is_err());
        let mut c = cfg(0);
        c.stagger_ms = 10;
        assert!(c.validate().is_err());
    }

    #[test]
    fn beacon_roundtrip_and_tamper() {
        let b = Beacon {
            kind: Kind::Own,
            node: "alpha".into(),
            epoch: 7,
            seq: 99,
        };
        let f = b.frame([2, 0, 0, 0, 0, 1], "k");
        assert_eq!(Beacon::parse(&f, "k"), Some(b.clone()));
        assert_eq!(Beacon::parse(&f, "other"), None);
        let mut g = f.clone();
        g[22] ^= 1;
        assert_eq!(Beacon::parse(&g, "k"), None);
        assert_eq!(Beacon::parse(&f[..30], "k"), None);
        assert!(f.len() >= 60);
    }

    #[test]
    fn peer_msg_roundtrip_stale_dup_and_reboot() {
        let m = PeerMsg {
            node: "bravo".into(),
            boot: 5,
            seq: 3,
            epoch: 2,
            owner: false,
            healthy: true,
            carrier: true,
            ctn: None,
        };
        let line = m.render("k");
        assert_eq!(PeerMsg::parse(&line, "k"), Some(m.clone()));
        assert_eq!(PeerMsg::parse(&line, "x"), None);
        let mut t = PeerTrack::default();
        assert!(t.record(10, "alpha", m.clone()));
        assert!(!t.record(11, "alpha", m.clone()), "duplicate");
        let mut old = m.clone();
        old.seq = 2;
        assert!(!t.record(12, "alpha", old), "reordered");
        let mut reboot = m.clone();
        reboot.boot = 6;
        reboot.seq = 1;
        assert!(
            t.record(13, "alpha", reboot),
            "a new boot starts a new sequence"
        );
        let mut own = m;
        own.node = "alpha".into();
        assert!(!t.record(14, "alpha", own), "our own message looped back");
        assert!(t.fresh(14, 1500).is_some());
        assert!(t.fresh(2000, 1500).is_none());
    }

    #[test]
    fn ruleset_and_renewal_render() {
        let r = render_ruleset("wan0");
        assert!(r.contains("hook egress device \"wan0\""));
        assert!(r.contains("policy drop"));
        assert!(r.contains("ether type 0x88b5 ether daddr 03:00:00:48:47:01"));
        let n = render_renew("02:00:00:aa:bb:cc", 400);
        assert!(n.starts_with("flush set netdev patronus_ha_gate owner\n"));
        assert!(n.contains("02:00:00:aa:bb:cc timeout 400ms"));
    }

    fn inputs(want: bool) -> Inputs {
        Inputs {
            want,
            carrier: true,
            local_fault: false,
            provider_up: true,
            force: false,
            table_pending: false,
            ctn: None,
        }
    }

    /// Drive one gate alone on a silent medium that has a modem.
    fn run_alone(g: &mut Gate, from: u64, to: u64, inp: &Inputs) -> Vec<(u64, Act)> {
        let mut out = vec![];
        let mut t = from;
        while t < to {
            for a in g.frame(t, Seen::Modem) {
                out.push((t, a));
            }
            for a in g.tick(t, t, inp) {
                out.push((t, a));
            }
            t += 10;
        }
        out
    }

    #[test]
    fn lone_member_opens_only_after_listen_and_probe() {
        let c = cfg(0);
        let mut g = Gate::new(c.clone(), State::default(), 0);
        let acts = run_alone(&mut g, 0, 3000, &inputs(true));
        let open_at = acts
            .iter()
            .find(|(_, a)| *a == Act::Renew)
            .map(|(t, _)| *t)
            .unwrap();
        let first_probe = acts
            .iter()
            .find(|(_, a)| *a == Act::Beacon(Kind::Probe))
            .map(|(t, _)| *t)
            .unwrap();
        assert!(first_probe >= c.listen_base_ms());
        assert!(
            open_at >= first_probe + c.probe_ms,
            "open at {open_at}, probing began {first_probe}"
        );
        assert!(g.is_open());
        assert_eq!(g.epoch(), 1);
        // from then on: a renewal at least every refresh
        let renews: Vec<u64> = acts
            .iter()
            .filter(|(_, a)| *a == Act::Renew)
            .map(|(t, _)| *t)
            .collect();
        assert!(renews.windows(2).all(|w| w[1] - w[0] <= c.refresh_ms + 10));
    }

    #[test]
    fn deaf_member_never_opens() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        let mut t = 0;
        while t < 20_000 {
            assert!(g.tick(t, t, &inputs(true)).iter().all(|a| *a != Act::Renew));
            t += 10;
        }
        assert!(!g.is_open());
    }

    #[test]
    fn no_carrier_or_no_want_never_opens() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        let mut i = inputs(true);
        i.carrier = false;
        run_alone(&mut g, 0, 5000, &i);
        assert!(!g.is_open());
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 5000, &inputs(false));
        assert!(!g.is_open());
    }

    #[test]
    fn foreign_owner_beacons_keep_a_standby_silent() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        let b = Beacon {
            kind: Kind::Own,
            node: "bravo".into(),
            epoch: 4,
            seq: 1,
        };
        let mut t = 0;
        let mut probes = 0;
        while t < 10_000 {
            if t % 100 == 0 {
                g.frame(t, Seen::Beacon(b.clone()));
            }
            g.frame(t, Seen::Modem);
            probes += g
                .tick(t, t, &inputs(true))
                .iter()
                .filter(|a| **a == Act::Beacon(Kind::Probe))
                .count();
            t += 10;
        }
        assert!(!g.is_open());
        assert_eq!(
            probes, 0,
            "a healthy owner's beacons keep the standby out of the probe phase"
        );
        assert_eq!(g.epoch(), 4, "it learned the owner's epoch");
    }

    #[test]
    fn own_reflection_is_ignored() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        let b = Beacon {
            kind: Kind::Own,
            node: "alpha".into(),
            epoch: 1,
            seq: 1,
        };
        assert!(g.frame(5, Seen::Beacon(b)).is_empty());
    }

    #[test]
    fn open_gate_closes_on_foreign_owner_frames() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        assert!(g.is_open());
        let acts = g.frame(3000, Seen::SharedData);
        assert!(acts.contains(&Act::Flush));
        assert!(!g.is_open());
        assert_eq!(g.conflicts, 1);
    }

    #[test]
    fn an_unattributed_frame_does_not_close_an_open_gate_while_the_peer_says_it_is_closed() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        assert!(g.is_open());
        let msg = |owner: bool, seq: u64| PeerMsg {
            node: "bravo".into(),
            boot: 1,
            seq,
            epoch: 1,
            owner,
            healthy: true,
            carrier: true,
            ctn: None,
        };
        // a peer that is silent: the old rule
        let mut quiet = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut quiet, 0, 3000, &inputs(true));
        let acts = quiet.frame(3000, Seen::SharedData);
        assert!(acts.contains(&Act::Flush));
        // a fresh "I am closed": ignored
        assert!(g.peer_msg(2990, msg(false, 1)));
        let acts = g.frame(3000, Seen::SharedData);
        assert!(!acts.contains(&Act::Flush) && g.is_open());
        assert_eq!(g.conflicts, 0);
        // the same peer says it owns: both close
        assert!(g.peer_msg(3001, msg(true, 2)));
        let acts = g.frame(3002, Seen::SharedData);
        assert!(acts.contains(&Act::Flush) && !g.is_open());
        // an old "closed" no longer proves anything
        let mut old = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut old, 0, 3000, &inputs(true));
        assert!(old.peer_msg(1000, msg(false, 1)));
        let acts = old.frame(3000, Seen::SharedData);
        assert!(acts.contains(&Act::Flush));
    }

    #[test]
    fn a_member_that_heard_a_double_owner_stays_closed_until_its_table_is_committed() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        assert!(g.is_open());
        let acts = g.frame(3000, Seen::SharedData);
        assert!(
            acts.contains(&Act::TableWait),
            "the resync flag is reset when the gate closes"
        );
        let mut pending = inputs(true);
        pending.table_pending = true;
        // silent medium with a modem, the resync is not committed: far longer than listen + probe, still closed
        let acts = run_alone(&mut g, 3010, 3000 + 5000, &pending);
        assert!(
            !g.is_open(),
            "forwarding before the table is right is what loses the flow"
        );
        assert!(acts.iter().all(|(_, a)| *a != Act::Renew));
        // the resync commits: the flag turns to 1, the gate opens at the end of its probe window
        let acts = run_alone(&mut g, 8010, 9500, &inputs(true));
        assert!(g.is_open());
        assert!(acts.iter().any(|(_, a)| *a == Act::Renew));
    }

    #[test]
    fn a_resync_that_never_reports_back_delays_the_gate_only_by_table_wait_ms() {
        let c = cfg(0);
        let mut g = Gate::new(c.clone(), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        g.frame(3000, Seen::SharedData);
        let mut pending = inputs(true);
        pending.table_pending = true;
        run_alone(&mut g, 3010, 3000 + c.table_wait_ms + 3000, &pending);
        assert!(
            g.is_open(),
            "no conntrackd, a lost notify: the member must not stay off the WAN"
        );
    }

    #[test]
    fn a_paused_backup_never_opens_and_needs_no_table() {
        let c = cfg(0);
        let mut g = Gate::new(c.clone(), State::default(), 0);
        let acts = run_alone(&mut g, 0, 3000, &inputs(false));
        assert!(!g.is_open() && acts.iter().all(|(_, a)| *a != Act::Renew));
        // SIGSTOP / VM pause of the standby: a long gap, then the medium is silent again
        let t = 3000 + 5 * c.window_ms;
        let acts = g.tick(t, t, &inputs(false));
        assert!(
            !acts.contains(&Act::Renew),
            "a standby wakes up and stays closed"
        );
        assert!(!g.is_open());
        let after = run_alone(&mut g, t + 10, t + 6000, &inputs(false));
        assert!(
            after.iter().all(|(_, a)| *a != Act::Renew),
            "want=0: still closed"
        );
    }

    #[test]
    fn a_pause_of_an_open_gate_also_waits_for_the_table() {
        let c = cfg(0);
        let mut g = Gate::new(c.clone(), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        let acts = g.tick(
            3000 + 5 * c.window_ms,
            3000 + 5 * c.window_ms,
            &inputs(true),
        );
        assert!(acts.contains(&Act::TableWait));
    }

    #[test]
    fn a_first_open_never_waits_for_a_table() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        let mut pending = inputs(true);
        pending.table_pending = true; // a stale flag of an earlier life
        run_alone(&mut g, 0, 3000, &pending);
        assert!(g.is_open());
    }

    #[test]
    fn resume_flushes_and_requalifies() {
        let c = cfg(0);
        let mut g = Gate::new(c.clone(), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        assert!(g.is_open());
        // SIGSTOP-like gap: the next tick comes much later
        let acts = g.tick(
            3000 + 5 * c.window_ms,
            3000 + 5 * c.window_ms,
            &inputs(true),
        );
        assert_eq!(
            acts.first(),
            Some(&Act::Flush),
            "flush is the first thing a resumed member does"
        );
        assert!(!acts.contains(&Act::Renew));
        assert!(!g.is_open());
        assert_eq!(g.st.phase, Phase::Superseded);
    }

    #[test]
    fn wall_clock_jump_closes_but_never_opens() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        let acts = g.tick(3010, 3010 + 3_600_000, &inputs(true));
        assert!(acts.contains(&Act::Flush));
        assert!(!acts.contains(&Act::Renew));
    }

    #[test]
    fn owner_marker_at_boot_is_a_previous_life() {
        let g = Gate::new(
            cfg(0),
            State {
                phase: Phase::Owner,
                generation: 9,
            },
            0,
        );
        assert_eq!(g.st.phase, Phase::Superseded);
        assert_eq!(g.epoch(), 9);
        assert!(!g.is_open());
    }

    #[test]
    fn hand_off_on_lost_want_sends_bye_after_flush_and_peer_skips_stagger() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        let acts = g.tick(3010, 3010, &inputs(false));
        let f = acts.iter().position(|a| *a == Act::Flush).unwrap();
        let b = acts
            .iter()
            .position(|a| *a == Act::Beacon(Kind::Bye))
            .unwrap();
        assert!(f < b, "the gate closes before it says goodbye");
        // a rank 1 member that hears the Bye needs no stagger
        let c1 = cfg(1);
        let mut h = Gate::new(c1.clone(), State::default(), 0);
        let mut t = 0;
        while t < 3000 {
            h.frame(t, Seen::Modem);
            h.frame(
                t,
                Seen::Beacon(Beacon {
                    kind: Kind::Own,
                    node: "alpha".into(),
                    epoch: 1,
                    seq: t,
                }),
            );
            h.tick(t, t, &inputs(true));
            t += 10;
        }
        h.frame(
            3000,
            Seen::Beacon(Beacon {
                kind: Kind::Bye,
                node: "alpha".into(),
                epoch: 1,
                seq: 9,
            }),
        );
        let mut t = 3010;
        let mut probe_at = None;
        while t < 6000 && probe_at.is_none() {
            h.frame(t, Seen::Modem);
            if h.tick(t, t, &inputs(true))
                .contains(&Act::Beacon(Kind::Probe))
            {
                probe_at = Some(t);
            }
            t += 10;
        }
        assert!(
            probe_at.unwrap() < 3000 + c1.stagger_ms,
            "no stagger after a bye"
        );
    }

    /// first tick at which a rank 1 gate (fed the modem all the time) sends a Probe, silence from `from`
    fn first_probe(c: Config, from: u64, pre: impl Fn(&mut Gate, u64)) -> Option<u64> {
        let mut h = Gate::new(c, State::default(), 0);
        let mut t = from;
        while t < from + 6000 {
            h.frame(t, Seen::Modem);
            pre(&mut h, t);
            if h.tick(t, t, &inputs(true))
                .contains(&Act::Beacon(Kind::Probe))
            {
                return Some(t);
            }
            t += 10;
        }
        None
    }

    #[test]
    fn lone_claimant_skips_the_stagger_only_when_asked() {
        let old = first_probe(cfg(1), 0, |_, _| {}).unwrap();
        assert!(old >= cfg(1).stagger_ms, "default keeps the stagger: {old}");
        let mut c = cfg(1);
        c.collision_stagger = true;
        c.validate().unwrap();
        let new = first_probe(c, 0, |_, _| {}).unwrap();
        assert!(
            new <= 300,
            "a lone claimant probes after the base listen: {new}"
        );
    }

    #[test]
    fn collision_brings_the_stagger_back() {
        let mut c = cfg(1);
        c.collision_stagger = true;
        let mut h = Gate::new(c.clone(), State::default(), 0);
        let mut t = 0;
        // run into our own probe window, then hear the peer's Probe
        let mut collided_at = None;
        while t < 3000 && collided_at.is_none() {
            h.frame(t, Seen::Modem);
            h.tick(t, t, &inputs(true));
            if matches!(h.mode, Mode::Probe { .. }) && t > 400 {
                h.frame(
                    t,
                    Seen::Beacon(Beacon {
                        kind: Kind::Probe,
                        node: "alpha".into(),
                        epoch: 0,
                        seq: t,
                    }),
                );
                collided_at = Some(t);
            }
            t += 10;
        }
        let at = collided_at.expect("reached the probe phase");
        let mut t = at + 10;
        let mut next = None;
        while t < at + 4000 && next.is_none() {
            h.frame(t, Seen::Modem);
            if h.tick(t, t, &inputs(true))
                .contains(&Act::Beacon(Kind::Probe))
            {
                next = Some(t);
            }
            t += 10;
        }
        assert!(
            next.unwrap() - at >= c.stagger_ms,
            "after a collision rank 1 waits the stagger: {:?}",
            next.map(|n| n - at)
        );
    }

    #[test]
    fn local_fault_releases_only_when_the_peer_can_take_over() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        let mut sick = inputs(true);
        sick.local_fault = true;
        // peer unknown: stay owner
        let acts = g.tick(3010, 3010, &sick);
        assert!(!acts.contains(&Act::Flush));
        assert!(g.is_open());
        // peer reports itself healthy and not owner: release
        let m = PeerMsg {
            node: "bravo".into(),
            boot: 1,
            seq: 1,
            epoch: 1,
            owner: false,
            healthy: true,
            carrier: true,
            ctn: None,
        };
        assert!(g.peer_msg(3020, m));
        let acts = g.tick(3030, 3030, &sick);
        assert!(acts.contains(&Act::Flush));
        assert!(!g.is_open());
        // and does not come back while the fault lasts
        run_alone(&mut g, 3040, 12_000, &sick);
        assert!(!g.is_open());
    }

    #[test]
    fn a_sick_owner_with_no_healthy_peer_keeps_renewing() {
        // regression (sim seed 1000261): the "staying owner" branch used to skip the renewal, the kernel
        // lease lapsed, the peer opened, and the next renewal revived the dead lease: two owners.
        let c = cfg(0);
        let mut g = Gate::new(c.clone(), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        let mut sick = inputs(true);
        sick.local_fault = true;
        let acts = run_alone(&mut g, 3010, 8000, &sick);
        assert!(g.is_open());
        let renews: Vec<u64> = acts
            .iter()
            .filter(|(_, a)| *a == Act::Renew)
            .map(|(t, _)| *t)
            .collect();
        assert!(
            renews.windows(2).all(|w| w[1] - w[0] <= c.refresh_ms + 10),
            "renewals {renews:?}"
        );
    }

    #[test]
    fn a_lapsed_lease_is_never_revived() {
        let c = cfg(0);
        let mut g = Gate::new(c.clone(), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        // simulate a core that missed ticks without the time-gap detector noticing (ticks keep coming
        // every 100 ms but renewals were suppressed): force the lapse
        let last = g.last_renew;
        g.last_tick = Some(last + c.window_ms + 90);
        let t = last + c.window_ms + 100;
        let acts = g.tick(t, t, &inputs(true));
        assert!(acts.contains(&Act::Flush));
        assert!(!acts.contains(&Act::Renew));
        assert!(!g.is_open());
    }

    #[test]
    fn provider_outage_changes_nothing() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        run_alone(&mut g, 0, 3000, &inputs(true));
        let mut out = inputs(true);
        out.provider_up = false;
        let acts = run_alone(&mut g, 3010, 120_000, &out);
        assert!(g.is_open());
        assert!(
            acts.iter().all(|(_, a)| !matches!(a, Act::Flush)),
            "the owner keeps the line during an outage"
        );
    }

    #[test]
    fn a_damped_member_still_takes_over_from_a_peer_that_went_silent_or_stepped_down() {
        let mut g = Gate::new(cfg(0), State::default(), 0);
        g.damp.record_takeover(0, 60_000, 900_000, 600_000);
        g.damp.record_takeover(1, 60_000, 900_000, 600_000);
        assert!(!g.damp.allows(5_000));
        // no sync-link message from a peer at all: the damper does not hold the line dead
        run_alone(&mut g, 5_000, 9_000, &inputs(true));
        assert!(g.is_open(), "silent peer: not a flap");
        // a live peer that keeps saying it is the owner: still damped
        let mut g = Gate::new(cfg(0), State::default(), 0);
        g.damp.record_takeover(0, 60_000, 900_000, 600_000);
        g.damp.record_takeover(1, 60_000, 900_000, 600_000);
        let mut t = 5_000;
        while t < 9_000 {
            if t % 500 == 0 {
                g.peer_msg(
                    t,
                    PeerMsg {
                        node: "other".into(),
                        boot: 1,
                        seq: t,
                        epoch: 1,
                        owner: true,
                        healthy: true,
                        carrier: true,
                        ctn: None,
                    },
                );
            }
            g.frame(t, Seen::Modem);
            g.tick(t, t, &inputs(true));
            t += 10;
        }
        assert!(!g.is_open(), "live OWNER inside the hold: damped");
        // the same live peer says it does not own the line (it stepped down for us): nobody is robbed, the hold does not apply
        let mut g = Gate::new(cfg(0), State::default(), 0);
        g.damp.record_takeover(0, 60_000, 900_000, 600_000);
        g.damp.record_takeover(1, 60_000, 900_000, 600_000);
        let mut t = 5_000;
        while t < 9_000 {
            if t % 500 == 0 {
                g.peer_msg(
                    t,
                    PeerMsg {
                        node: "other".into(),
                        boot: 1,
                        seq: t,
                        epoch: 1,
                        owner: false,
                        healthy: true,
                        carrier: true,
                        ctn: None,
                    },
                );
            }
            g.frame(t, Seen::Modem);
            g.tick(t, t, &inputs(true));
            t += 10;
        }
        assert!(g.is_open(), "live peer that stepped down: not damped");
    }

    #[test]
    fn damper_limits_takeovers_and_doubles() {
        let mut d = Damper::default();
        assert!(d.allows(0));
        d.record_takeover(0, 60_000, 900_000, 600_000);
        assert!(!d.allows(59_999));
        assert!(d.allows(60_000));
        d.record_takeover(60_000, 60_000, 900_000, 600_000);
        assert_eq!(d.hold_until(), 60_000 + 120_000);
        d.record_takeover(180_000, 60_000, 900_000, 600_000);
        assert_eq!(d.hold_until(), 180_000 + 240_000);
        // decay: old ones fall out of the window
        d.record_takeover(2_000_000, 60_000, 900_000, 600_000);
        assert_eq!(d.hold_until(), 2_000_000 + 60_000);
    }
}
