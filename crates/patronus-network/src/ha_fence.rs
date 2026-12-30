//! HA WAN self-fencing: a superseded member must never take the shared WAN back.
//!
//! The v1 controller that used this module is removed (brief item 4); the types and the decision core stay because the v2 WAN gate
//! (`ha_gate`, `ha_gate_run`) is built on them: [`Phase`], [`State`], [`Watchdog`].
//!
//! The pair shares one WAN MAC and one DHCP lease, so exactly one member may have the uplink up.
//! This module is the decision core (pure, unit tested) plus the nftables egress gate it renders:
//!
//! * **Phases.** `Backup` (WAN down), `Owner` (VRRP master with proof the peer released the WAN)
//!   and `Superseded` (a frozen/paused/suspended owner that woke up and found the clock jumped:
//!   it lost ownership while it could not run). A superseded member drops WAN at once and comes
//!   back as a plain backup: it advertises the lowest VRRP priority (a resumed higher-priority
//!   advert otherwise demotes the real master even with `nopreempt`) and never preempts until it
//!   has re-synced with the peer's generation.
//! * **Silent L2.** While not owner the WAN link is down, so no ARP reply / neighbor advertisement
//!   can leave with the shared MAC. The egress gate drops ARP and NA unless the `l2` allowance is
//!   set, which the controller only does once the old owner is confirmed quiet. The new master
//!   then announces itself with a gratuitous ARP and unsolicited NA ([`announce_commands`]).
//! * **Lease readiness.** WAN-dependent services and probes start only when the lease is ready
//!   ([`services_allowed`]); nothing is sent out of a WAN that has no address yet.
//!
//! The in-kernel gate is a timed allowance: if user space stops (frozen guest) the allowance
//! expires within `window_ms`, so only frames already queued can still leave. See
//! docs/HA-HOUSE-ROUTER.md for the measured overlap windows.

use crate::ha::{Settings, MAINTENANCE_PRIORITY};

pub const FENCE_FILE: &str = "/var/lib/patronus/ha-fence";
/// keepalived `track_file`: priority delta the controller writes (owner priority - configured)
pub const PRIO_FILE: &str = "/run/patronus/ha-prio";
/// Egress allowance lifetime. The controller renews it well inside this.
pub const DEFAULT_WINDOW_MS: u32 = 450;
/// A tick gap this long (or a wall-clock jump) means the member was not running.
pub const RESUME_GAP_MS: u64 = 1000;
/// The old owner must be silent on the WAN this long before the new one announces.
pub const QUIET_MS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Backup,
    Owner,
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    pub phase: Phase,
    /// Ownership generation: raised by every takeover, so a stale owner is recognisable.
    pub generation: u64,
}

impl Default for State {
    fn default() -> Self {
        // a booting member is a backup with the WAN down
        Self {
            phase: Phase::Backup,
            generation: 0,
        }
    }
}

/// What the peer told us over the sync link (or nothing, when it is unreachable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerView {
    pub generation: Option<u64>,
    pub is_master: bool,
    /// the peer confirmed over the sync link that its WAN is down
    pub released: bool,
    /// no sync/LAN/WAN contact for the fence timeout, with its WAN carrier and ARP gone
    pub dead_on_every_path: bool,
    /// the peer is alive (fresh message) and itself superseded: neither of us owns the WAN
    pub superseded: bool,
    /// ... and the peer wins the tie between two superseded members (higher generation, then
    /// the lower node name)
    pub peer_wins_tie: bool,
    /// the peer is alive (fresh message) and does NOT hold the WAN: its WAN is down and it is not
    /// owner. While this and our own "not owner" hold together, nobody owns the WAN.
    pub alive_no_owner: bool,
    /// ... and its last attempt to bring its own WAN up failed (no lease in time): it is no place to hand the WAN to
    pub wan_fail: bool,
}

impl State {
    pub fn parse(text: &str) -> Self {
        let mut it = text.split_whitespace();
        let phase = match it.next() {
            Some("owner") => Phase::Owner,
            Some("superseded") => Phase::Superseded,
            _ => Phase::Backup,
        };
        let generation = it.next().and_then(|g| g.parse().ok()).unwrap_or(0);
        // an owner marker found at boot is a previous life: a booting member is never owner
        Self { phase, generation }
    }

    pub fn render(&self) -> String {
        let p = match self.phase {
            Phase::Backup => "backup",
            Phase::Owner => "owner",
            Phase::Superseded => "superseded",
        };
        format!("{p} {}\n", self.generation)
    }

    /// State after a reboot: what was owner is not owner any more (the peer may have taken over).
    pub fn after_boot(self) -> Self {
        match self.phase {
            Phase::Owner => Self {
                phase: Phase::Superseded,
                ..self
            },
            _ => self,
        }
    }

    /// We are VRRP master. Return the new state and whether the WAN may go up.
    pub fn on_master(self, peer: PeerView) -> (Self, bool) {
        match self.phase {
            Phase::Owner => (self, true),
            // a superseded member must resync as backup first, never promote by itself
            Phase::Superseded => (self, false),
            Phase::Backup => {
                if peer.released || peer.dead_on_every_path {
                    let generation = self.generation.max(peer.generation.unwrap_or(0)) + 1;
                    (
                        Self {
                            phase: Phase::Owner,
                            generation,
                        },
                        true,
                    )
                } else {
                    (self, false)
                }
            }
        }
    }

    /// VRRP backup/fault: demotion drops the WAN first.
    pub fn on_backup(self) -> Self {
        match self.phase {
            Phase::Owner => Self {
                phase: Phase::Backup,
                ..self
            },
            _ => self,
        }
    }

    /// The watchdog saw a pause/resume. Whatever we were, we are superseded and the WAN goes down.
    pub fn on_resume(self) -> Self {
        Self {
            phase: Phase::Superseded,
            ..self
        }
    }

    /// Re-sync: the peer is master with a generation at least ours. We come back as plain backup.
    pub fn on_resync(self, peer: PeerView) -> Self {
        match (self.phase, peer.generation) {
            (Phase::Superseded, Some(g)) if peer.is_master && g >= self.generation => Self {
                phase: Phase::Backup,
                generation: g,
            },
            // both members came back superseded (a power cut after a hand-over, two restarts):
            // nobody holds the WAN and nobody can re-sync with a master. The one that wins the
            // tie returns as a plain backup (its WAN is down, so nothing can overlap) and the
            // normal VRRP election and release proof take over.
            (Phase::Superseded, Some(g))
                if peer.superseded
                    && !peer.is_master
                    && (self.generation > g || (self.generation == g && !peer.peer_wins_tie)) =>
            {
                Self {
                    phase: Phase::Backup,
                    ..self
                }
            }
            // the peer is gone on every path: nobody is left to have superseded us
            (Phase::Superseded, _) if peer.dead_on_every_path => Self {
                phase: Phase::Backup,
                ..self
            },
            _ => self,
        }
    }

    /// May this member's configured (high) priority be advertised?
    pub fn may_advertise_full_priority(&self) -> bool {
        self.phase != Phase::Superseded
    }
}

/// Settings as keepalived must see them. A superseded member advertises the lowest priority and
/// never preempts; everybody else is unchanged.
pub fn effective_settings(s: &Settings, st: &State) -> Settings {
    let mut e = s.clone();
    if !st.may_advertise_full_priority() {
        e.priority = MAINTENANCE_PRIORITY;
        e.preempt = false;
    }
    e
}

/// Resume detector: feed it monotonic and wall milliseconds on every renewal tick.
#[derive(Debug, Default)]
pub struct Watchdog {
    last: Option<(u64, u64)>,
    /// (monotonic ms, wall ms) elapsed between the two ticks of the last jump: what the log says when a member demotes itself
    pub jump: Option<(u64, u64)>,
}

impl Watchdog {
    /// True when the member was not running between two ticks (pause, freeze, suspend) or the
    /// wall clock jumped relative to the monotonic one (the RTC advances through a pause).
    pub fn tick(&mut self, mono_ms: u64, wall_ms: u64) -> bool {
        let jumped = match self.last {
            Some((m, w)) => {
                let dm = mono_ms.saturating_sub(m);
                let dw = wall_ms.saturating_sub(w);
                dm > RESUME_GAP_MS
                    || dw > RESUME_GAP_MS
                    || wall_ms < w
                    || dw.abs_diff(dm) > RESUME_GAP_MS
            }
            None => false,
        };
        if jumped {
            if let Some((m, w)) = self.last {
                self.jump = Some((mono_ms.saturating_sub(m), wall_ms.saturating_sub(w)));
            }
        }
        self.last = Some((mono_ms, wall_ms));
        jumped
    }
}

/// Tracks how long the old owner has been silent on the WAN.
#[derive(Debug, Default)]
pub struct PeerQuiet {
    last_frame: Option<u64>,
}

impl PeerQuiet {
    pub fn saw_frame(&mut self, now_ms: u64) {
        self.last_frame = Some(now_ms);
    }
    /// Quiet for `QUIET_MS` (or never heard) as of `now_ms`.
    pub fn confirmed(&self, now_ms: u64) -> bool {
        self.last_frame
            .is_none_or(|t| now_ms.saturating_sub(t) >= QUIET_MS)
    }
}

/// WAN-dependent readiness.
#[derive(Debug, Clone, Copy, Default)]
pub struct Readiness {
    pub v4_lease: bool,
    /// the site requests a delegated prefix
    pub v6_pd_wanted: bool,
    pub v6_pd: bool,
}

impl Readiness {
    pub fn ready(&self) -> bool {
        self.v4_lease && (!self.v6_pd_wanted || self.v6_pd)
    }
}

/// DHCP/DNS/WireGuard/probes that need the WAN may run only as an owner whose lease is ready.
pub fn services_allowed(st: &State, wan_up: bool, r: Readiness) -> bool {
    st.phase == Phase::Owner && wan_up && r.ready()
}

/// Is the WAN allowed to be administratively up right now?
pub fn wan_allowed(st: &State, vrrp_master: bool, peer: PeerView) -> bool {
    vrrp_master && st.on_master(peer).1
}

/// nftables ruleset for the WAN uplink's egress gate (netdev family, hook egress).
/// `owners` allows everything from the shared MAC while its timeout runs; `l2` additionally
/// allows ARP and neighbor advertisements, set only once the old owner is confirmed quiet.
pub fn render_gate(wan_dev: &str) -> String {
    format!(
        "table netdev patronus_ha_fence {{\n\
         \x20set owners {{ type ether_addr; flags timeout; }}\n\
         \x20set l2 {{ type ether_addr; flags timeout; }}\n\
         \x20chain tx {{\n\
         \x20\x20type filter hook egress device \"{wan_dev}\" priority 0; policy drop;\n\
         \x20\x20ether type arp ether saddr @l2 counter accept\n\
         \x20\x20icmpv6 type nd-neighbor-advert ether saddr @l2 counter accept\n\
         \x20\x20ether type arp counter drop\n\
         \x20\x20icmpv6 type nd-neighbor-advert counter drop\n\
         \x20\x20ether saddr @owners counter accept\n\
         \x20}}\n}}\n"
    )
}

/// Egress gate for the VRRP device: VRRP adverts leave only while the controller keeps renewing
/// the `vrrp` allowance. A resumed member whose keepalived still believes it is MASTER cannot
/// advertise (and demote the real master) before the controller has run.
pub fn render_vrrp_gate(lan_dev: &str) -> String {
    format!(
        "table netdev patronus_ha_vrrp {{\n\
         \x20set vrrp {{ type ether_addr; flags timeout; }}\n\
         \x20chain tx {{\n\
         \x20\x20type filter hook egress device \"{lan_dev}\" priority 0; policy accept;\n\
         \x20\x20ip protocol 112 ether saddr != @vrrp drop\n\
         \x20\x20ip6 nexthdr 112 ether saddr != @vrrp drop\n\
         \x20}}\n}}\n"
    )
}

/// VRRP priority an OWNER advertises: it tracks the ownership generation, so the newer owner
/// always outranks a stale one that wakes up still believing it is master (a master yields to a
/// higher advertised priority; nopreempt does not help there). Configured priorities only decide
/// the first election. Saturates below the "address owner" value 255.
pub fn owner_priority(generation: u64) -> u8 {
    100u64.saturating_add(generation).min(254) as u8
}

/// The same keepalived.conf with every `priority` line set to `prio`.
pub fn with_priority(conf: &str, prio: u8) -> String {
    let mut o = String::new();
    for l in conf.lines() {
        if l.trim().starts_with("priority ") {
            let ind = &l[..l.len() - l.trim_start().len()];
            o.push_str(&format!("{ind}priority {prio}\n"));
        } else {
            o.push_str(l);
            o.push('\n');
        }
    }
    o
}

/// The always-failing check that keeps a superseded member's instances in FAULT. A script of its own
/// under /run/patronus, written by the controller before keepalived starts: keepalived (2.3.x, with
/// `enable_script_security`) silently DISABLES a track script whose path crosses a symlink, and on a
/// merged-/usr system `/bin/false` is `/usr/bin/false` behind the `/bin` symlink ("Disabling track
/// script ... due to insecure"): the FAULT hold never worked there (kingscross lab, Dec 22).
pub const HOLD_SCRIPT: &str = "/run/patronus/ha-superseded-check.sh";
pub const HOLD_SCRIPT_BODY: &str = "#!/bin/sh\nexit 1\n";

/// keepalived.conf of a superseded member: lowest priority, no preempt, and held in FAULT.
///
/// Priority 1 alone is not enough: with no live master a superseded member still wins an instance
/// election at priority 1 (cold boot of both members, the other instance already led by the peer),
/// and the peer, running `nopreempt`, can never take that instance back. The split (one instance
/// per member) leaves nobody with the whole VIP set and no owner. A failing track script keeps every
/// instance of a superseded member in FAULT: it advertises nothing, never becomes master, and the
/// peer wins every election. The controller replaces this file (restart) when the member re-syncs.
pub fn superseded_conf(conf: &str) -> String {
    let mut o = String::new();
    let mut have_np = false;
    let mut script_done = false;
    for l in conf.lines() {
        let t = l.trim();
        // after global_defs (script_user / enable_script_security must be known when the script is
        // parsed, or keepalived silently disables it), before the first instance
        if !script_done && l.starts_with("vrrp_instance") {
            o.push_str(&format!("vrrp_script patronus_superseded {{\n    script \"{HOLD_SCRIPT}\"\n    interval 1\n    fall 1\n    init_fail\n}}\n\n"));
            script_done = true;
        }
        if t == "nopreempt" {
            have_np = true;
        }
        if t.starts_with("priority ") {
            let ind = &l[..l.len() - l.trim_start().len()];
            o.push_str(&format!("{ind}priority {MAINTENANCE_PRIORITY}\n"));
            if !have_np && !conf.lines().any(|x| x.trim() == "nopreempt") {
                o.push_str(&format!("{ind}nopreempt\n"));
                have_np = true;
            }
            o.push_str(&format!(
                "{ind}track_script {{\n{ind}    patronus_superseded\n{ind}}}\n"
            ));
            continue;
        }
        o.push_str(l);
        o.push('\n');
    }
    o
}

/// Renewal script run every ~50 ms by the controller while it is owner.
pub fn render_renew(mac: &str, window_ms: u32, l2: bool) -> String {
    let mut o = format!(
        "flush set netdev patronus_ha_fence owners\n\
         add element netdev patronus_ha_fence owners {{ {mac} timeout {window_ms}ms }}\n"
    );
    if l2 {
        o.push_str(&format!(
            "add element netdev patronus_ha_fence l2 {{ {mac} timeout {window_ms}ms }}\n"
        ));
    }
    o
}

/// Commands that make the new master announce itself once the old owner is quiet.
pub fn announce_commands(wan_dev: &str, v4: &str, v6_ll: &str) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        s(&["arping", "-U", "-c", "2", "-I", wan_dev, v4]),
        s(&["ndisc6", "--unsolicited", "-c", "2", v6_ll, wan_dev]),
    ]
}

/// Renewal of the VRRP allowance (the LAN device's MAC).
pub fn render_renew_vrrp(lan_mac: &str, window_ms: u32, open: bool) -> String {
    let mut o = "flush set netdev patronus_ha_vrrp vrrp\n".to_string();
    if open {
        o.push_str(&format!(
            "add element netdev patronus_ha_vrrp vrrp {{ {lan_mac} timeout {window_ms}ms }}\n"
        ));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn released() -> PeerView {
        PeerView {
            released: true,
            generation: Some(1),
            ..Default::default()
        }
    }

    /// r8 fail run: a resumed higher-priority alpha demoted bravo despite nopreempt.
    #[test]
    fn resumed_member_advertises_lowest_priority_and_no_preempt() {
        let s = Settings {
            priority: 160,
            preempt: true,
            ..Default::default()
        };
        let owner = State {
            phase: Phase::Owner,
            generation: 1,
        };
        assert_eq!(effective_settings(&s, &owner).priority, 160);
        let resumed = owner.on_resume();
        assert_eq!(resumed.phase, Phase::Superseded);
        let e = effective_settings(&s, &resumed);
        assert_eq!(e.priority, MAINTENANCE_PRIORITY);
        assert!(!e.preempt);
        // and the rendered keepalived config carries it
        let vips = vec![crate::ha::ResolvedVip {
            name: "lan".into(),
            dev: "eth0".into(),
            net: "192.0.2.1/24".parse().unwrap(),
            vrid: 51,
        }];
        let ka = crate::ha::render_keepalived(&e, &vips, "alpha", &[], &|_, _| {
            Some("192.0.2.2".parse().unwrap())
        })
        .unwrap();
        assert!(ka.contains("priority 1\n"));
        assert!(ka.contains("nopreempt"));
    }

    #[test]
    fn superseded_never_promotes_until_resynced() {
        let st = State::default().on_resume();
        let (n, up) = st.on_master(released());
        assert!(!up);
        assert_eq!(n.phase, Phase::Superseded);
        // the peer is master at a higher generation: re-sync returns a plain backup
        let peer = PeerView {
            generation: Some(2),
            is_master: true,
            ..Default::default()
        };
        let back = st.on_resync(peer);
        assert_eq!(back.phase, Phase::Backup);
        assert_eq!(back.generation, 2);
        assert!(back.may_advertise_full_priority());
        // a peer that is not master does not resync us
        assert_eq!(st.on_resync(PeerView::default()).phase, Phase::Superseded);
    }

    #[test]
    fn promotion_needs_proof_and_raises_generation() {
        let st = State::default();
        assert!(!st.on_master(PeerView::default()).1);
        let (o, up) = st.on_master(released());
        assert!(up);
        assert_eq!(o.phase, Phase::Owner);
        assert_eq!(o.generation, 2);
        let dead = PeerView {
            dead_on_every_path: true,
            ..Default::default()
        };
        assert!(st.on_master(dead).1);
        assert!(!wan_allowed(&st, false, released()));
        assert!(wan_allowed(&st, true, released()));
    }

    #[test]
    fn reboot_never_comes_back_as_owner() {
        let owner = State {
            phase: Phase::Owner,
            generation: 5,
        };
        let text = owner.render();
        assert_eq!(State::parse(&text), owner);
        let b = State::parse(&text).after_boot();
        assert_eq!(b.phase, Phase::Superseded);
        assert_eq!(State::parse("garbage").phase, Phase::Backup);
        assert_eq!(owner.on_backup().phase, Phase::Backup);
    }

    /// r8 fdb run: stale ARP replies moved the shared MAC.
    #[test]
    fn gate_blocks_arp_and_na_without_the_l2_allowance() {
        let g = render_gate("eth1");
        let arp_drop = g.find("ether type arp counter drop").unwrap();
        let na_drop = g.find("nd-neighbor-advert counter drop").unwrap();
        let owners = g.find("ether saddr @owners counter accept").unwrap();
        // the drops come before the blanket owner accept, so an owner without l2 stays silent
        assert!(arp_drop < owners && na_drop < owners);
        assert!(g.contains("policy drop"));
        let r = render_renew("02:00:00:00:00:55", 450, false);
        assert!(r.contains("owners") && !r.contains(" l2 "));
        assert!(render_renew("02:00:00:00:00:55", 450, true).contains(" l2 "));
        let a = announce_commands("eth1", "198.51.100.10", "fe80::1");
        assert_eq!(a[0][0], "arping");
    }

    #[test]
    fn announce_waits_for_the_old_owner_to_go_quiet() {
        let mut q = PeerQuiet::default();
        assert!(q.confirmed(0));
        q.saw_frame(1000);
        assert!(!q.confirmed(1200));
        assert!(q.confirmed(1000 + QUIET_MS));
    }

    #[test]
    fn watchdog_detects_pause_and_wall_jump() {
        let mut w = Watchdog::default();
        assert!(!w.tick(0, 1_000_000));
        assert!(!w.tick(50, 1_000_050));
        // paused for 12 s: the RTC advanced, the monotonic clock may not have
        assert!(w.tick(100, 1_012_000));
        assert!(!w.tick(150, 1_012_050));
        // wall clock stepped back
        assert!(w.tick(200, 1_000_000));
    }

    /// r8 ping run: outbound probes before DHCP was ready lost 82%.
    #[test]
    fn services_wait_for_lease_readiness() {
        let owner = State {
            phase: Phase::Owner,
            generation: 1,
        };
        let none = Readiness::default();
        assert!(!services_allowed(&owner, true, none));
        let v4 = Readiness {
            v4_lease: true,
            v6_pd_wanted: true,
            v6_pd: false,
        };
        assert!(!services_allowed(&owner, true, v4));
        let both = Readiness { v6_pd: true, ..v4 };
        assert!(services_allowed(&owner, true, both));
        assert!(!services_allowed(&owner, false, both));
        assert!(!services_allowed(&State::default(), true, both));
        assert!(services_allowed(
            &owner,
            true,
            Readiness {
                v4_lease: true,
                ..Default::default()
            }
        ));
    }

    #[test]
    fn superseded_member_with_a_dead_peer_recovers_as_backup() {
        let st = State {
            phase: Phase::Superseded,
            generation: 3,
        }
        .on_resync(PeerView {
            dead_on_every_path: true,
            ..Default::default()
        });
        assert_eq!(st.phase, Phase::Backup);
    }

    #[test]
    fn superseded_conf_lowers_priority_and_forces_nopreempt() {
        let c = "vrrp_instance X {\n    priority 160\n    advert_int 1\n}\n";
        let o = superseded_conf(c);
        assert!(o.contains("priority 1\n") && o.contains("nopreempt"));
        assert!(!o.contains("160"));
        assert!(o.find("vrrp_script").unwrap() < o.find("vrrp_instance").unwrap());
        // held in FAULT: the failing script is defined once and tracked by the instance
        assert_eq!(o.matches("vrrp_script patronus_superseded").count(), 1);
        assert!(o.contains("track_script {\n") && o.contains("init_fail"));
        assert!(
            o.contains(&format!("script \"{HOLD_SCRIPT}\"")),
            "own script, not a path through the /bin symlink: {o}"
        );
        assert!(!o.contains("/bin/false"));
        let c2 = "vrrp_instance X {\n priority 160\n nopreempt\n}\n";
        assert_eq!(superseded_conf(c2).matches("nopreempt").count(), 1);
    }

    #[test]
    fn vrrp_gate_drops_adverts_without_the_allowance() {
        let g = render_vrrp_gate("eth0");
        assert!(g.contains("ip protocol 112 ether saddr != @vrrp drop"));
        assert!(
            render_renew_vrrp("02:00:00:00:01:02", 450, false)
                .lines()
                .count()
                == 1
        );
        assert!(render_renew_vrrp("02:00:00:00:01:02", 450, true).contains("timeout 450ms"));
    }

    #[test]
    fn newer_owner_outranks_a_stale_one() {
        assert!(owner_priority(2) > owner_priority(1));
        assert_eq!(owner_priority(10_000), 254);
        let c = with_priority("a {\n  priority 160\n  nopreempt\n}\n", owner_priority(2));
        assert!(c.contains("priority 102\n") && c.contains("nopreempt"));
    }

    #[test]
    fn two_superseded_members_do_not_wait_for_each_other_forever() {
        let peer = |g: u64, wins: bool| PeerView {
            generation: Some(g),
            superseded: true,
            peer_wins_tie: wins,
            ..Default::default()
        };
        let me = State {
            phase: Phase::Superseded,
            generation: 5,
        };
        // higher generation wins whatever the names say
        assert_eq!(me.on_resync(peer(4, true)).phase, Phase::Backup);
        assert_eq!(me.on_resync(peer(6, false)).phase, Phase::Superseded);
        // equal generations: the peer wins when its name sorts first, so only one of the two comes back
        assert_eq!(me.on_resync(peer(5, false)).phase, Phase::Backup);
        assert_eq!(me.on_resync(peer(5, true)).phase, Phase::Superseded);
        // a peer that is not superseded changes nothing here (the master/dead rules apply)
        let calm = PeerView {
            generation: Some(1),
            ..Default::default()
        };
        assert_eq!(me.on_resync(calm).phase, Phase::Superseded);
    }
}
