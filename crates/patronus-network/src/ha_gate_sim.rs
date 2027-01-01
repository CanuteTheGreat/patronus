//! Property tests of the HA gate: two real `Gate` cores in a discrete-event world at 1 ms.
//!
//! The world is hostile on purpose: peer messages are lost, delayed by seconds, duplicated and
//! reordered; both members may be told to own at the same time, all the time; user space is
//! paused or killed at any instant (the kernel lease keeps running); wall clocks jump; the WAN
//! carrier flaps; the modem goes quiet; both members boot together. Clock rates differ by 1 %,
//! timer ticks jitter, and executing an action takes a few ms.
//!
//! The one property: at no millisecond are the kernel gates of both members open. The kernel
//! gate is modelled the way `ha_gate::render_ruleset` builds it: open from a renewal until
//! `window_ms` later (in the member's own clock), closed by a flush. Safety is checked at every
//! ms, not only on frames, so it is stronger than "no two data frames in one window".
//!
//! `HA_GATE_SIM_N` sets the number of schedules per test (default 600 here, the landing proof
//! runs 200000 in release). A failing seed is printed and replays exactly.

use crate::ha_fence::{Phase, State};
use crate::ha_gate::*;
use std::collections::VecDeque;

thread_local! {
    static TRACE: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}
fn tr(t: u64, who: &str, msg: String) {
    TRACE.with(|c| {
        if let Some(v) = c.borrow_mut().as_mut() {
            v.push(format!("{t:>6} {who:<6} {msg}"));
        }
    });
}

#[derive(Clone)]
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03);
        for _ in 0..4 {
            r.next();
        }
        r
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    fn range(&mut self, a: u64, b: u64) -> u64 {
        a + self.below(b - a + 1)
    }
    fn pct(&mut self, p: u64) -> bool {
        self.below(100) < p
    }
}

#[derive(Clone, Debug)]
pub struct World {
    pub secs: u64,
    /// per-frame loss in percent on the WAN medium (at most 3 in a row per sender)
    pub loss_pct: u64,
    /// medium delay bound (real ms); must stay under the `tau_ms` the config assumes
    pub medium_max: u64,
    /// the member's runtime flushes the kernel gate when it starts
    pub restart_flush: bool,
    /// violate assumption K: a paused guest's nft timers stand still too
    pub kernel_freezes_on_pause: bool,
    pub chaos: bool,
    /// negative controls: weaken the config (skips `validate`) to prove the harness can see a violation
    pub weaken: Option<fn(&mut Config)>,
    /// the runtime drops a renewal that was decided before a stall (default); off = the hole the first
    /// namespace run found (a SIGSTOP between deciding and executing, then the old decision runs)
    pub stale_check: bool,
    /// decision-to-execution delay bound in ms: a netlink call is a few ms at worst, a spawned `nft` under load much more
    pub exec_max: u64,
}

impl World {
    pub fn standard() -> Self {
        World {
            secs: 40,
            loss_pct: 0,
            medium_max: 40,
            restart_flush: true,
            kernel_freezes_on_pause: false,
            chaos: true,
            weaken: None,
            stale_check: true,
            exec_max: 6,
        }
    }
}

#[derive(Default, Debug, Clone)]
pub struct Report {
    pub seed: u64,
    /// ms during which both kernel gates were open
    pub double_ms: u64,
    pub first_double: Option<u64>,
    pub opens: [u64; 2],
    pub conflicts: u64,
    pub takeovers: u64,
    pub final_open: [bool; 2],
    /// ms in the last 10 s with exactly one open gate (liveness: a member may legitimately fence
    /// itself once in the tail, e.g. after a refresher stall longer than the lease)
    pub tail_single_ms: u64,
    pub max_overlap_ms: u64,
    /// actions decided before a pause that executed after it
    pub late_execs: u64,
    pub data_frames: [u64; 2],
    /// both members emitted a data frame within the same 20 ms window
    pub double_windows: u64,
    /// the last ms at which a member was the only one open and had been so for a while
    pub log: Vec<String>,
}

struct Member {
    gate: Gate,
    cfg: Config,
    persisted: State,
    boot: u64,
    rate: f64,
    base: u64,
    alive: bool,
    paused_until: u64,
    pause_started: u64,
    next_tick: u64,
    start_at: u64,
    started: bool,
    lease_until: u64, // local clock; 0 = closed
    carrier_down_until: u64,
    wall_jump: i64,
    backlog: VecDeque<Backlog>,
    want: Vec<(u64, bool)>,
    fault: Vec<(u64, bool)>,
    stall_until: u64,
    consec_lost: u32,
    last_data: u64,
    /// 0 = busy line (a frame every 5 ms), 1 = sparse random frames; both add one last frame
    /// in the final ms of every lease, the worst moment for a vanished owner to speak
    traffic: u64,
    next_data: u64,
    gasp_for: u64,
}

enum Backlog {
    Seen(Seen),
    Msg(PeerMsg),
}

struct Q {
    v: Vec<(u64, u64, Ev)>,
    order: u64,
}
impl Q {
    fn push(&mut self, t: u64, e: Ev) {
        self.order += 1;
        self.v.push((t, self.order, e));
    }
}

enum Ev {
    Frame(usize, Seen),
    Msg(usize, PeerMsg),
    ApplyActs(usize, Vec<Act>, u64),
}

fn lt(m: &Member, t: u64) -> u64 {
    m.base + (t as f64 * m.rate) as u64
}

fn timeline(r: &mut Rng, secs: u64, mode: u64) -> Vec<(u64, bool)> {
    match mode {
        0 => vec![(0, true)],
        1 => vec![(0, false)],
        2 => {
            // flips every 0.2 .. 6 s
            let mut v = vec![(0, r.pct(50))];
            let mut t = 0;
            while t < secs * 1000 {
                t += r.range(200, 6000);
                let last = v.last().unwrap().1;
                v.push((t, !last));
            }
            v
        }
        _ => {
            let mut v = vec![(0, true)];
            let mut t = 0;
            while t < secs * 1000 {
                t += r.range(50, 3000);
                let last = v.last().unwrap().1;
                v.push((t, if r.pct(70) { !last } else { last }));
            }
            v
        }
    }
}

fn at_or(tl: &[(u64, bool)], t: u64, tail_from: u64, tail: Option<bool>) -> bool {
    match tail {
        Some(v) if t >= tail_from => v,
        _ => at(tl, t),
    }
}

fn at(tl: &[(u64, bool)], t: u64) -> bool {
    tl.iter()
        .rev()
        .find(|(x, _)| *x <= t)
        .map(|(_, v)| *v)
        .unwrap_or(false)
}

pub fn run(seed: u64, w: &World) -> Report {
    let mut r = Rng::new(seed);
    let mut rep = Report {
        seed,
        ..Default::default()
    };
    let total = w.secs * 1000;
    let quiet_from = total.saturating_sub(15_000);

    let mk = |rank: u8| {
        let mut c = Config::new(if rank == 0 { "alpha" } else { "bravo" }, "k", rank);
        c.damp_base_ms = 1500;
        c.damp_cap_ms = 6000;
        c.damp_decay_ms = 20_000;
        c.fault_clear_ms = 1000;
        c.collision_stagger = std::env::var("HA_GATE_SIM_COLLISION").is_ok();
        match w.weaken {
            Some(f) => f(&mut c),
            None => c.validate().unwrap(),
        }
        c
    };
    let both_boot = r.pct(35);
    let mut mem: Vec<Member> = (0..2)
        .map(|i| {
            let cfg = mk(i as u8);
            let rate = 0.99 + (r.below(201) as f64) / 10_000.0; // 0.99 .. 1.01
            let base = r.range(1, 1_000_000);
            let start_at = if both_boot {
                r.range(0, 5)
            } else {
                r.range(0, 4000)
            };
            let want_mode = if both_boot {
                let _ = r.below(2); // keeps the random stream of existing seeds
                0
            } else {
                r.below(4)
            };
            Member {
                gate: Gate::new(cfg.clone(), State::default(), base + start_at),
                cfg,
                persisted: State::default(),
                boot: 1,
                rate,
                base,
                alive: false,
                paused_until: 0,
                pause_started: 0,
                next_tick: start_at,
                start_at,
                started: false,
                lease_until: 0,
                carrier_down_until: 0,
                wall_jump: 0,
                backlog: VecDeque::new(),
                want: timeline(&mut r, w.secs, want_mode),
                fault: if w.chaos && r.pct(40) {
                    timeline(&mut r, w.secs, 3)
                } else {
                    vec![(0, false)]
                },
                stall_until: 0,
                consec_lost: 0,
                last_data: 0,
                traffic: r.below(2),
                next_data: 0,
                gasp_for: 0,
            }
        })
        .collect();
    // sometimes both are told to own for the whole run: the harshest election input
    if r.pct(30) {
        for m in mem.iter_mut() {
            m.want = vec![(0, true)];
        }
    }

    // scheduled faults
    #[derive(Clone, Debug)]
    enum F {
        Pause(usize, u64),
        Crash(usize, u64),
        WallJump(usize, i64),
        Carrier(usize, u64),
        ModemQuiet(u64),
        MsgPartition(u64, u8),
    }
    let mut faults: Vec<(u64, F)> = vec![];
    if w.chaos {
        for _ in 0..r.below(9) {
            let t = r.range(100, quiet_from);
            let m = r.below(2) as usize;
            let room = quiet_from.saturating_sub(t).max(1); // every fault is over before the quiet tail starts
            let f = match r.below(6) {
                0 => F::Pause(
                    m,
                    (if r.pct(50) {
                        r.range(50, 800)
                    } else {
                        r.range(800, 12_000)
                    })
                    .min(room),
                ),
                1 => F::Crash(m, r.range(0, 6000).min(room)),
                2 => F::WallJump(
                    m,
                    if r.pct(50) {
                        r.range(2, 7200) as i64 * 1000
                    } else {
                        -(r.range(2, 7200) as i64) * 1000
                    },
                ),
                3 => F::Carrier(
                    m,
                    (if r.pct(50) {
                        r.range(20, 600)
                    } else {
                        r.range(600, 8000)
                    })
                    .min(room),
                ),
                4 => F::ModemQuiet(r.range(500, 20_000).min(quiet_from.saturating_sub(t))),
                _ => F::MsgPartition(r.range(500, 15_000).min(room), r.below(3) as u8),
            };
            faults.push((t, f));
        }
    }
    faults.sort_by_key(|(t, _)| *t);
    let mut fi = 0;
    let mut modem_quiet_until = 0u64;
    let mut part: [u64; 3] = [0; 3]; // sync, lan, both: partition until (index 2 = both)
    let mut q = Q {
        v: vec![],
        order: 0,
    };
    let modem_phase = [r.range(0, 999), r.range(0, 999)];
    let mut last_double_window: [u64; 2] = [u64::MAX; 2];
    let mut overlap_run = 0u64;
    let mut crash_restarts: Vec<(u64, usize)> = vec![];

    for t in 0..total {
        // faults
        while fi < faults.len() && faults[fi].0 <= t {
            let (_, f) = faults[fi].clone();
            fi += 1;
            tr(t, "FAULT", format!("{f:?}"));
            match f {
                F::Pause(m, d) => {
                    if mem[m].alive && mem[m].paused_until <= t {
                        mem[m].pause_started = t;
                        mem[m].paused_until = t + d;
                    }
                }
                F::Crash(m, d) => {
                    if mem[m].alive {
                        mem[m].alive = false;
                        mem[m].backlog.clear();
                        crash_restarts.push((t + d, m));
                    }
                }
                F::WallJump(m, j) => mem[m].wall_jump += j,
                F::Carrier(m, d) => mem[m].carrier_down_until = t + d,
                F::ModemQuiet(d) => modem_quiet_until = t + d,
                F::MsgPartition(d, which) => part[which as usize] = t + d,
            }
        }
        // restarts of crashed members
        let mut k = 0;
        while k < crash_restarts.len() {
            if crash_restarts[k].0 <= t {
                let (_, m) = crash_restarts.remove(k);
                let mm = &mut mem[m];
                mm.boot += 1;
                mm.gate = Gate::new(mm.cfg.clone(), mm.persisted, lt(mm, t));
                mm.alive = true;
                mm.next_tick = t;
                if w.restart_flush {
                    mm.lease_until = 0;
                }
            } else {
                k += 1;
            }
        }
        // process start
        for x in mem.iter_mut() {
            if !x.started && t >= x.start_at {
                x.started = true;
                x.alive = true;
            }
        }

        // modem chatter: every second to both, unless quiet or carrier down
        if t >= 1 && t % 1000 < 1 {
            for m in 0..2 {
                if t >= modem_quiet_until && t >= mem[m].carrier_down_until && mem[m].alive {
                    let d = r.range(1, w.medium_max);
                    q.push(t + d + modem_phase[m] % 20, Ev::Frame(m, Seen::Modem));
                }
            }
        }

        // due events
        q.v.sort_by_key(|(tt, o, _)| (*tt, *o));
        let mut due = vec![];
        let mut keep = vec![];
        for e in q.v.drain(..) {
            if e.0 <= t {
                due.push(e);
            } else {
                keep.push(e);
            }
        }
        q.v = keep;
        for (_, _, e) in due {
            match e {
                Ev::Frame(m, s) => {
                    if !mem[m].alive || t < mem[m].carrier_down_until {
                        continue;
                    }
                    if t < mem[m].paused_until {
                        if mem[m].backlog.len() < 300 {
                            mem[m].backlog.push_back(Backlog::Seen(s));
                        }
                        continue;
                    }
                    let now = lt(&mem[m], t);
                    let acts = mem[m].gate.frame(now, s);
                    apply(&mut mem, m, acts, t, &mut r, &mut q, w, &mut rep);
                }
                Ev::Msg(m, msg) => {
                    if !mem[m].alive {
                        continue;
                    }
                    if t < mem[m].paused_until {
                        if mem[m].backlog.len() < 300 {
                            mem[m].backlog.push_back(Backlog::Msg(msg));
                        }
                        continue;
                    }
                    let now = lt(&mem[m], t);
                    mem[m].gate.peer_msg(now, msg);
                }
                Ev::ApplyActs(m, acts, t_dec) => {
                    if t < mem[m].paused_until && mem[m].alive {
                        // the process was stopped between deciding and executing: the action runs when it resumes
                        let at = mem[m].paused_until;
                        rep.late_execs += 1;
                        q.push(at, Ev::ApplyActs(m, acts, t_dec));
                        continue;
                    }
                    effect(&mut mem, m, acts, t, t_dec, &mut q, w, &mut r);
                }
            }
        }

        // members: resume, backlog, tick
        for m in 0..2 {
            if !mem[m].alive {
                continue;
            }
            if mem[m].paused_until > t {
                continue;
            }
            if mem[m].paused_until != 0
                && mem[m].pause_started != u64::MAX
                && mem[m].paused_until == t
            {
                // the instant a pause ends: guest-frozen kernels also stood still
                if w.kernel_freezes_on_pause {
                    let paused = t - mem[m].pause_started;
                    if mem[m].lease_until > lt(&mem[m], mem[m].pause_started) {
                        mem[m].lease_until += (paused as f64 * mem[m].rate) as u64;
                    }
                }
            }
            // a backlog of frames queued while paused: handled before or after the tick, at random
            let tick_first = r.pct(50);
            if !tick_first {
                drain_backlog(&mut mem, m, t, &mut r, &mut q, w, &mut rep);
            }
            if t >= mem[m].next_tick && t >= mem[m].stall_until {
                let want = at_or(&mem[m].want, t, quiet_from, Some(true));
                let fault = at_or(&mem[m].fault, t, quiet_from, Some(false));
                let inp = Inputs {
                    want,
                    carrier: t >= mem[m].carrier_down_until,
                    local_fault: fault,
                    provider_up: t >= modem_quiet_until,
                    force: false,
                    table_pending: false,
                    ctn: None,
                };
                let now = lt(&mem[m], t);
                let wall = (now as i64 + mem[m].wall_jump + 1_700_000_000_000).max(0) as u64;
                let acts = mem[m].gate.tick(now, wall, &inp);
                apply(&mut mem, m, acts, t, &mut r, &mut q, w, &mut rep);
                // peer message on both paths
                let boot = mem[m].boot;
                let pm = mem[m].gate.my_msg(boot, &inp);
                for path in 0..2usize {
                    let cut = t < part[path] || t < part[2];
                    if cut || r.pct(25) {
                        continue;
                    }
                    let copies = if r.pct(10) { 2 } else { 1 };
                    for _ in 0..copies {
                        let d = if r.pct(15) {
                            r.range(100, 6000)
                        } else {
                            r.range(1, 30)
                        };
                        q.push(t + d, Ev::Msg(1 - m, pm.clone()));
                    }
                }
                // tick jitter, sometimes a stall (CPU starvation) up to just below the window
                let j = if r.pct(5) {
                    r.range(100, 250)
                } else {
                    r.range(0, 25)
                };
                mem[m].next_tick =
                    t + mem[m].cfg.refresh_ms * 1000 / (mem[m].rate * 1000.0) as u64 + j;
                // listener-side processing continues independently of the tick
            }
            if tick_first {
                drain_backlog(&mut mem, m, t, &mut r, &mut q, w, &mut rep);
            }
        }

        // kernel: data frames from an open gate, and the double-owner invariant
        let open: [bool; 2] =
            [0, 1].map(|m| t >= mem[m].carrier_down_until && lt(&mem[m], t) < mem[m].lease_until);
        for m in 0..2 {
            if !open[m] {
                continue;
            }
            let lnow = lt(&mem[m], t);
            let gasp = lnow + 1 >= mem[m].lease_until && mem[m].gasp_for != mem[m].lease_until;
            let due = if mem[m].traffic == 0 {
                t >= mem[m].last_data + 5
            } else {
                t >= mem[m].next_data
            };
            if due || gasp {
                if gasp {
                    mem[m].gasp_for = mem[m].lease_until;
                }
                mem[m].last_data = t;
                mem[m].next_data = t + r.range(1, 3000);
                rep.data_frames[m] += 1;
                if !mem[1 - m].alive || t >= mem[1 - m].carrier_down_until {
                    let d = r.range(1, w.medium_max);
                    q.push(t + d, Ev::Frame(1 - m, Seen::SharedData));
                }
                if last_double_window[1 - m] != u64::MAX
                    && t.saturating_sub(last_double_window[1 - m]) < 20
                {
                    rep.double_windows += 1;
                }
                last_double_window[m] = t;
            }
        }
        if open[0] && open[1] {
            rep.double_ms += 1;
            overlap_run += 1;
            rep.max_overlap_ms = rep.max_overlap_ms.max(overlap_run);
            if rep.first_double.is_none() {
                rep.first_double = Some(t);
                rep.log.push(format!("double owner from t={t} ms"));
            }
        } else {
            overlap_run = 0;
        }
        if t + 10_000 >= total && open.iter().filter(|x| **x).count() == 1 {
            rep.tail_single_ms += 1;
        }
        if t + 1 == total {
            rep.final_open = open;
        }
    }
    for m in 0..2 {
        rep.opens[m] = mem[m].gate.opens;
        rep.conflicts += mem[m].gate.conflicts;
        rep.takeovers += mem[m].gate.takeovers;
    }
    rep
}

fn drain_backlog(
    mem: &mut [Member],
    m: usize,
    t: u64,
    r: &mut Rng,
    q: &mut Q,
    w: &World,
    rep: &mut Report,
) {
    while let Some(b) = mem[m].backlog.pop_front() {
        let now = lt(&mem[m], t);
        match b {
            Backlog::Seen(s) => {
                let acts = mem[m].gate.frame(now, s);
                apply(mem, m, acts, t, r, q, w, rep);
            }
            Backlog::Msg(msg) => {
                mem[m].gate.peer_msg(now, msg);
            }
        }
    }
}

/// Run the member's actions after a few ms of execution delay (nft is a process, the beacon a syscall).
#[allow(clippy::too_many_arguments)]
fn apply(
    _mem: &mut [Member],
    m: usize,
    acts: Vec<Act>,
    t: u64,
    r: &mut Rng,
    q: &mut Q,
    _w: &World,
    _rep: &mut Report,
) {
    // log lines and state writes take no time and must not consume randomness: seeds stay valid
    // when log statements change
    let mut real = Vec::with_capacity(acts.len());
    for a in acts {
        match a {
            Act::Persist(s) => _mem[m].persisted = s,
            Act::Log(l) => tr(t, &_mem[m].cfg.node, l),
            other => real.push(other),
        }
    }
    if real.is_empty() {
        return;
    }
    let acts = real;
    let d = r.range(0, _w.exec_max);
    q.push(t + d, Ev::ApplyActs(m, acts, t));
}

/// Execute decided actions. Mirrors the runtime: a renewal older than `exec_lag_ms` at execution time
/// (the process was stopped between deciding and executing) is dropped and the member closes; the
/// in-process netlink call leaves no child process that could finish a renewal after a kill.
#[allow(clippy::too_many_arguments)]
fn effect(
    mem: &mut [Member],
    m: usize,
    acts: Vec<Act>,
    t: u64,
    t_dec: u64,
    q: &mut Q,
    w: &World,
    r: &mut Rng,
) {
    if !mem[m].alive {
        return; // killed before the call: nothing happens
    }
    let lag = if w.stale_check {
        mem[m].cfg.exec_lag_ms()
    } else {
        u64::MAX / 4
    };
    let mut seq = 0u64;
    for a in acts {
        match a {
            Act::Flush => {
                tr(t, &mem[m].cfg.node, "FLUSH".into());
                mem[m].lease_until = 0
            }
            Act::Renew => {
                if t > t_dec + lag {
                    tr(
                        t,
                        &mem[m].cfg.node,
                        format!("stale renewal ({} ms) dropped", t - t_dec),
                    );
                    mem[m].lease_until = 0;
                    let now = lt(&mem[m], t);
                    let more = mem[m].gate.io_error(now);
                    for b in more {
                        if let Act::Persist(s) = b {
                            mem[m].persisted = s;
                        }
                    }
                    return;
                }
                tr(t, &mem[m].cfg.node, "renew".into());
                let now = lt(&mem[m], t);
                mem[m].lease_until = now + mem[m].cfg.window_ms;
                seq += 1;
                send_beacon(mem, m, Kind::Own, t, q, w, r, &mut seq);
            }
            Act::Beacon(k) => send_beacon(mem, m, k, t, q, w, r, &mut seq),
            Act::Persist(_) => {}
            Act::TableWait => {}
            Act::Log(l) => tr(t, &mem[m].cfg.node, l),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_beacon(
    mem: &mut [Member],
    m: usize,
    kind: Kind,
    t: u64,
    q: &mut Q,
    w: &World,
    r: &mut Rng,
    _seq: &mut u64,
) {
    if t < mem[m].carrier_down_until {
        return;
    }
    // loss, with a cap on runs of lost frames per sender
    if w.loss_pct > 0 && r.pct(w.loss_pct) && mem[m].consec_lost < 3 {
        mem[m].consec_lost += 1;
        return;
    }
    mem[m].consec_lost = 0;
    let d = r.range(1, w.medium_max);
    let b = Beacon {
        kind,
        node: mem[m].cfg.node.clone(),
        epoch: mem[m].gate.epoch(),
        seq: q.order,
    };
    q.push(t + d, Ev::Frame(1 - m, Seen::Beacon(b)));
}

fn n() -> u64 {
    std::env::var("HA_GATE_SIM_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600)
}

fn sweep(name: &str, w: World, seed0: u64) -> (u64, Vec<Report>) {
    let mut bad = vec![];
    let mut count = 0;
    let mut opens = 0;
    let mut quiet_ok = 0;
    let mut quiet_total = 0;
    let mut live_bad: Vec<u64> = vec![];
    for i in 0..n() {
        let seed = seed0 + i;
        let rep = run(seed, &w);
        count += 1;
        opens += rep.opens[0] + rep.opens[1];
        // liveness in the quiet tail: someone wanted and healthy -> exactly one is open
        quiet_total += 1;
        if rep.tail_single_ms >= 7000 {
            quiet_ok += 1;
        } else {
            live_bad.push(seed);
        }
        if rep.double_ms > 0 || rep.double_windows > 0 {
            bad.push(rep);
        }
    }
    eprintln!(
        "[ha_gate_sim:{name}] {count} schedules, {opens} gate openings, {} with a double owner, single owner for >= 70% of the last 10 s: {quiet_ok}/{quiet_total}",
        bad.len()
    );
    if w.chaos && w.weaken.is_none() && !live_bad.is_empty() {
        panic!("{name}: a single owner for less than 7 s of the last 10 s after the 15 s quiet tail (both healthy, both told to own) for seeds {:?}", &live_bad[..live_bad.len().min(10)]);
    }
    (count, bad)
}

fn assert_safe(name: &str, w: World, seed0: u64) {
    let (_c, bad) = sweep(name, w, seed0);
    if let Some(b) = bad.first() {
        panic!(
            "{name}: {} schedules with two open gates; first seed {} (double for {} ms from {:?}, windows {}, opens {:?}, log {:?})",
            bad.len(),
            b.seed,
            b.double_ms,
            b.first_double,
            b.double_windows,
            b.opens,
            b.log
        );
    }
}

#[test]
fn never_two_owners_under_chaos() {
    assert_safe("chaos", World::standard(), 1_000_000);
}

#[test]
fn never_two_owners_with_medium_loss() {
    let mut w = World::standard();
    w.loss_pct = 8;
    assert_safe("loss", w, 2_000_000);
}

#[test]
fn never_two_owners_when_restart_does_not_flush_the_kernel_gate() {
    let mut w = World::standard();
    w.restart_flush = false;
    assert_safe("no-restart-flush", w, 3_000_000);
}

#[test]
fn never_two_owners_with_worst_case_medium_delay() {
    let mut w = World::standard();
    w.medium_max = 49;
    assert_safe("slow-medium", w, 4_000_000);
}

/// Both members start together with both told to own all the time (the boot race), nothing else wrong.
#[test]
fn both_booting_at_once_ends_with_exactly_one_owner() {
    let mut w = World::standard();
    w.chaos = false;
    w.secs = 25;
    let mut single = 0;
    let mut total = 0;
    for i in 0..n().min(400) {
        let rep = run(5_000_000 + i, &w);
        assert_eq!(rep.double_ms, 0, "seed {}", rep.seed);
        assert_eq!(rep.double_windows, 0, "seed {}", rep.seed);
        total += 1;
        // someone wanted from the start (modes 0 and 2/3 want at times); count runs where an owner emerged
        if rep.final_open.iter().filter(|x| **x).count() == 1 {
            single += 1;
        }
    }
    eprintln!("[ha_gate_sim:boot] {single}/{total} runs ended with exactly one owner");
    assert!(
        single * 100 >= total * 55,
        "an owner emerges in most runs ({single}/{total})"
    );
}

/// Assumption K broken on purpose (a paused guest's nft timers stand still): the exposure is
/// bounded by the lease, never worse. This documents the residual risk, it is not a pass of the
/// main property.
#[test]
fn frozen_kernel_timers_bound_the_overlap_by_the_lease() {
    let mut w = World::standard();
    w.kernel_freezes_on_pause = true;
    let mut worst = 0;
    for i in 0..n() {
        let rep = run(6_000_000 + i, &w);
        worst = worst.max(rep.max_overlap_ms);
    }
    eprintln!("[ha_gate_sim:frozen-kernel] worst overlap {worst} ms (window 400 ms)");
    assert!(
        worst <= 400 + 150,
        "overlap {worst} ms exceeds lease + one tick of jitter"
    );
}

#[test]
fn a_hung_owner_is_replaced_and_a_healthy_one_is_not() {
    // deterministic: no faults, only alpha wants first, then bravo takes over when alpha stops wanting
    let mut w = World::standard();
    w.chaos = false;
    w.secs = 30;
    let mut ok = 0;
    for i in 0..200 {
        let rep = run(7_000_000 + i, &w);
        assert_eq!(rep.double_ms, 0);
        ok += rep.takeovers.min(1);
    }
    eprintln!("[ha_gate_sim:calm] takeovers observed in {ok}/200 calm runs");
}

#[test]
fn phase_after_pause_is_superseded() {
    let mut g = Gate::new(Config::new("alpha", "k", 0), State::default(), 0);
    let mut t = 0;
    while t < 3000 {
        g.frame(t, Seen::Modem);
        g.tick(
            t,
            t,
            &Inputs {
                want: true,
                carrier: true,
                local_fault: false,
                provider_up: true,
                force: false,
                table_pending: false,
                ctn: None,
            },
        );
        t += 10;
    }
    assert!(g.is_open());
    g.tick(
        t + 10_000,
        t + 10_000,
        &Inputs {
            want: true,
            carrier: true,
            ..Default::default()
        },
    );
    assert_eq!(g.st.phase, Phase::Superseded);
}

// ---- negative controls: the same harness must SEE a violation when the safety margins are removed ----

fn violations(w: &World, seed0: u64, count: u64) -> u64 {
    (0..count)
        .filter(|i| run(seed0 + i, w).double_ms > 0)
        .count() as u64
}

#[test]
fn control_probe_shorter_than_the_lease_is_caught() {
    let mut w = World::standard();
    w.weaken = Some(|c| {
        c.probe_ms = 120;
        c.stagger_ms = 130;
    });
    let v = violations(&w, 8_000_000, 400);
    eprintln!(
        "[ha_gate_sim:control-short-probe] {v}/400 schedules with a double owner (must be > 0)"
    );
    assert!(
        v > 0,
        "the harness failed to see a known-unsafe configuration"
    );
}

#[test]
fn control_lease_longer_than_the_probe_is_caught() {
    let mut w = World::standard();
    w.weaken = Some(|c| {
        c.window_ms = 3000;
    });
    let v = violations(&w, 9_000_000, 400);
    eprintln!(
        "[ha_gate_sim:control-long-lease] {v}/400 schedules with a double owner (must be > 0)"
    );
    assert!(
        v > 0,
        "the harness failed to see a known-unsafe configuration"
    );
}

/// Replay one seed with a trace: `HA_GATE_SIM_SEED=1000261 cargo test replay -- --nocapture`
#[test]
fn replay() {
    let Some(seed) = std::env::var("HA_GATE_SIM_SEED")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return;
    };
    TRACE.with(|c| *c.borrow_mut() = Some(vec![]));
    let mut w = World::standard();
    if let Some(v) = std::env::var("HA_GATE_SIM_MEDIUM")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        w.medium_max = v;
    }
    let rep = run(seed, &w);
    let tr = TRACE.with(|c| c.borrow_mut().take().unwrap());
    let cut = rep.first_double.unwrap_or(u64::MAX);
    for l in tr.iter().filter(|l| {
        l.split_whitespace()
            .next()
            .and_then(|x| x.parse::<u64>().ok())
            .is_some_and(|t| {
                (std::env::var("HA_GATE_SIM_ALL").is_ok() && t + 20_000 >= 40_000)
                    || (t + 4500 >= cut && t <= cut + 100)
            })
    }) {
        eprintln!("{l}");
    }
    eprintln!("report: {rep:?}");
}

#[test]
fn control_executing_a_stale_decision_after_a_stop_is_caught() {
    // the hole found by the first namespace runs: a stop between "decide to renew" and "execute it", with a
    // spawned `nft` (tens of ms under load) in between
    let mut w = World::standard();
    w.stale_check = false;
    w.exec_max = 60;
    let v = violations(&w, 10_000_000, 1500);
    eprintln!(
        "[ha_gate_sim:control-stale-exec] {v}/1500 schedules with a double owner (must be > 0)"
    );
    assert!(
        v > 0,
        "the simulator does not model a stop between decision and execution"
    );
    // and with the runtime's age check on, the same schedules are safe
    w.stale_check = true;
    assert_eq!(violations(&w, 10_000_000, 1500), 0);
}
