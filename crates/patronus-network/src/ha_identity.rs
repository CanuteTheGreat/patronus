//! HA v2, the shared LAN identity (design-v2.md R1 to R4, R7, R8). Off by default: nothing in a running
//! Patronus calls this until `ha.v2` is switched on (a later slice).
//!
//! The pair wears ONE router identity on the LAN: the v4 gateway address on a v4 virtual MAC
//! (`00:00:5e:00:01:VRID`), `fe80::1` and the v6 gateway addresses on a v6 virtual MAC (`00:00:5e:00:02:VRID`).
//! keepalived 2.2.8 runs two instances (it cannot mix families) with `use_vmac` + `vmac_xmit_base`, so adverts leave from
//! the member's own MAC on the base NIC and the standby never sends a frame from a virtual MAC.
//!
//! Everything here is a pure renderer or decision (unit tested) plus thin installers:
//!
//! * [`render_keepalived`]: version 3, advert_int in ms, `vrrp_min_garp`, one garp burst, unicast v4 peer, sync group.
//! * [`tc_commands`] (R1): keepalived announces `fe80::1` with neighbour advertisements whose ROUTER FLAG IS CLEAR; a
//!   kernel with `accept_ra=1` deletes its RA-learned default route on such an advertisement (E1: 25 of 25 runs, 12 s
//!   v6 gap, TCP broken). The advertisement cannot be switched off in keepalived.conf and nft cannot see it (packet
//!   socket), so a `clsact` egress u32 filter on the base NIC drops it; [`crate::ha_ndisc::announce_router`] sends the
//!   correct one (R=1, O=1) from the notify script.
//! * [`member_sysctls`] (R4): a member's own link-local must never look like a router.
//! * [`guard_nft`] (R8): until the member is MASTER nothing that arrives on a virtual-MAC interface is processed
//!   (prerouting drop: the kernel sends an ICMPv6 redirect BEFORE the forward hook, so a forward rule would not do).
//! * [`Supervisor`] (R7): keepalived dying alone leaves the vMAC and the addresses on the member; the supervisor
//!   removes the virtual interfaces as soon as either keepalived process is gone.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// nft table of the standby guard.
pub const GUARD_TABLE: &str = "patronus_ha_guard";
/// Written by `ha-identity prepare`, read by the supervisor and the notify script.
pub const IDENTITY_FILE: &str = "/run/patronus/ha-identity.conf";
pub const KEEPALIVED_PID: &str = "/run/keepalived.pid";
pub const KEEPALIVED_VRRP_PID: &str = "/run/keepalived_vrrp.pid";
/// Read by `ha-identity run` (the unit): `base=DEV` and `vrid=N`.
pub const CONF_FILE: &str = "/etc/patronus-ha/identity.conf";
/// keepalived's notify script of v2.
pub const NOTIFY_PATH: &str = "/usr/libexec/patronus/ha-v2-notify";
/// Control directory of the WAN gate (`ha_gate_run`): the notify script writes `want` (1 = VRRP MASTER) there.
pub const GATE_CTL: &str = "/run/patronus-ha/gate";
/// Written (epoch seconds) by the applier right before it reloads a RUNNING keepalived that is MASTER. keepalived re-initialises an
/// instance whose config changed in a way it cannot patch (a unicast peer added or removed: every pairing and every switch-off):
/// the instance is BACKUP for a moment and MASTER again. The notify script must not treat that as a role change (the WAN MAC went
/// to the member's own MAC and back, the WAN client was restarted on the old lease: the owner lost its lease about 1 run in 3).
pub const RELOAD_MARK: &str = "/run/patronus/ha-reload";
/// How long after the mark a BACKUP of a MASTER member counts as a reload artefact, and how long the notify waits for MASTER again.
pub const RELOAD_FRESH_S: u32 = 10;
pub const RELOAD_WAIT_S: u32 = 4;

/// The shared router link-local address (design-v2.md: `fe80::1`).
pub const ROUTER_LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// `00:00:5e:00:01:VRID` (v4) or `00:00:5e:00:02:VRID` (v6), RFC 9568 7.3.
pub fn vmac(vrid: u8, v6: bool) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, if v6 { 2 } else { 1 }, vrid]
}

pub fn mac_str(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Name of the virtual interface keepalived creates (`use_vmac NAME`). <= 15 characters.
pub fn vmac_ifname(vrid: u8, v6: bool) -> String {
    format!("hav{}_{}", if v6 { 6 } else { 4 }, vrid)
}

/// Election guard. keepalived ignores a WEIGHTED tracked file for an instance of a sync group (measured: "ignoring tracked file ... due to
/// SYNC group"), so a priority bonus cannot work here; a tracked file with weight 0 puts the instance in FAULT while it holds a non-zero value.
/// `HOLD_FILE` is that file: the supervisor writes `1` while a BACKUP that woke from a pause has not settled. A FAULT member releases the
/// address at once and advertises priority 0, so a BACKUP that promoted itself on an expired timer (the live owner's adverts were not read
/// yet) gives the role back, and the live owner, which stepped down for its advert, takes it again within its skew time.
pub const HOLD_FILE: &str = "/run/patronus/ha-hold";
/// `1` while this member is a confirmed owner (written by the notify script with the role). A paused member that was an owner is the
/// business of the gate and the announcer (its peer may really have taken over); only a paused BACKUP is held.
pub const OWNER_FILE: &str = "/run/patronus/ha-owner";
/// A supervisor tick (50 ms) that comes this much later than planned means the member was frozen or starved (a VM pause, SIGSTOP, a stall).
/// It must catch every freeze after which keepalived's master-down timer can fire: the last advert it read is up to one advert interval
/// old (100 ms), the timer is 3 adverts + skew (0.36 s at priority 100), and the receive path stays blocked a few ms after the wake-up,
/// so a freeze of about 0.2 s is enough (a lane run with a 0.2 s freeze stole the address while the old 250 ms margin, a 0.3 s gap,
/// did not hold it). A false alarm only holds a BACKUP in FAULT for [`AWAKE_SETTLE_MS`].
pub const PAUSE_GAP_MS: u64 = 60;
/// After a pause a BACKUP is held (FAULT) and unconfirmed for this long: longer than a master-down interval at the default 100 ms advert (0.35 s),
/// so the live owner's adverts are heard before the member may speak again.
pub const AWAKE_SETTLE_MS: u64 = 600;

/// keepalived `preempt_delay`: seconds after its start before a preempting member takes the master role back.
pub const PREEMPT_DELAY_S: u32 = 30;

#[derive(Debug, Clone, PartialEq)]
pub struct Params {
    /// the real LAN NIC (adverts leave from it with the member's own MAC)
    pub base_dev: String,
    pub vrid: u8,
    pub priority: u8,
    /// keepalived accepts 0.01 s steps (VRRPv3); `design-v2.md` section 3 picks the value
    pub advert_ms: u32,
    pub preempt: bool,
    /// this member's own v4 address on `base_dev` and the peer's (unicast VRRP), both or none
    pub unicast: Option<(Ipv4Addr, Ipv4Addr)>,
    /// the v4 gateway address with its prefix length, e.g. 10.0.0.1/24
    pub v4: Vec<(Ipv4Addr, u8)>,
    /// v6 gateway addresses besides fe80::1 (ULA, delegated /64s), with prefix length
    pub v6: Vec<(Ipv6Addr, u8)>,
    /// links whose loss demotes the member
    pub track: Vec<String>,
    pub router_id: String,
    pub notify_script: String,
}

fn ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// `0.150` from 150 ms (keepalived wants seconds with a decimal point).
fn secs(ms: u32) -> String {
    format!("{}.{:03}", ms / 1000, ms % 1000)
}

pub fn instance_name(p: &Params, v6: bool) -> String {
    format!(
        "PAT2_{}_{}{}",
        ident(&p.base_dev),
        p.vrid,
        if v6 { "_6" } else { "" }
    )
}

/// keepalived.conf of one member. Both instances are in one sync group, so v4 and v6 move together and `notify_master` runs once.
pub fn render_keepalived(p: &Params) -> Result<String, String> {
    if p.advert_ms < 10 || p.advert_ms > 40_950 {
        return Err(format!(
            "advert_int {} ms outside 10..40950 (VRRPv3, 0.01 s steps)",
            p.advert_ms
        ));
    }
    if p.v4.is_empty() && p.v6.is_empty() {
        return Err("no virtual address".into());
    }
    let mut o = String::new();
    o.push_str("# Managed by Patronus (HA v2). Do not edit.\n");
    o.push_str(&format!(
        "global_defs {{\n    router_id {}\n    enable_script_security\n    script_user root\n    vrrp_min_garp on\n    vrrp_garp_master_repeat 1\n    vrrp_garp_master_refresh 0\n}}\n\n",
        ident(&p.router_id)
    ));
    o.push_str(&format!(
        "track_file patronus_hold {{\n    file {HOLD_FILE}\n    weight 0\n}}\n\n"
    ));
    let mut names = vec![];
    for v6 in [false, true] {
        if !v6 && p.v4.is_empty() {
            continue;
        }
        let name = instance_name(p, v6);
        names.push(name.clone());
        o.push_str(&format!("vrrp_instance {name} {{\n"));
        o.push_str("    state BACKUP\n");
        o.push_str(&format!("    interface {}\n", p.base_dev));
        o.push_str(&format!(
            "    use_vmac {}\n    vmac_xmit_base\n",
            vmac_ifname(p.vrid, v6)
        ));
        o.push_str(&format!(
            "    virtual_router_id {}\n    priority {}\n",
            p.vrid, p.priority
        ));
        o.push_str(&format!(
            "    advert_int {}\n    version 3\n",
            secs(p.advert_ms)
        ));
        if !p.preempt {
            o.push_str("    nopreempt\n");
        } else {
            // a member that comes back (restart, respawn after a kill) waits before it takes the role back from a master that
            // took over meanwhile: no second hand-over in the middle of the first one (bench s13 idx 28)
            o.push_str(&format!("    preempt_delay {PREEMPT_DELAY_S}\n"));
        }
        // A MASTER that hears an advert of a LOWER priority is a member that was frozen as a whole (a VM pause, a stall) while its peer took
        // over: it never changed state itself, so no MASTER notify runs for it, but its connection table is old. This hook resyncs it.
        o.push_str(&format!(
            "    notify_master_rx_lower_pri \"{} rxlower\"\n",
            p.notify_script
        ));
        if v6 {
            o.push_str("    native_ipv6\n");
        } else if let Some((src, peer)) = p.unicast {
            o.push_str(&format!(
                "    unicast_src_ip {src}\n    unicast_peer {{\n        {peer}\n    }}\n"
            ));
        }
        o.push_str("    track_file {\n        patronus_hold\n    }\n");
        if !p.track.is_empty() {
            o.push_str("    track_interface {\n");
            for t in &p.track {
                o.push_str(&format!("        {t}\n"));
            }
            o.push_str("    }\n");
        }
        o.push_str("    virtual_ipaddress {\n");
        // no `dev`: with use_vmac the addresses go on the virtual interface, which does not exist when the file is read
        // (keepalived 2.2.8: "interface hav4_51 for ip address ... doesn't exist", permanent CONFIG error; found by lane-g-ha-routerflag)
        if v6 {
            // an explicit /64: a bare IPv6 address is added /128 and "deprecated", and radvd does not choose a deprecated source
            o.push_str(&format!("        {ROUTER_LL}/64\n"));
            for (a, l) in &p.v6 {
                o.push_str(&format!("        {a}/{l}\n"));
            }
        } else {
            for (a, l) in &p.v4 {
                o.push_str(&format!("        {a}/{l}\n"));
            }
        }
        o.push_str("    }\n}\n\n");
    }
    o.push_str("vrrp_sync_group PATRONUS2 {\n    group {\n");
    for n in &names {
        o.push_str(&format!("        {n}\n"));
    }
    o.push_str(&format!(
        "    }}\n    notify_master \"{s} master\"\n    notify_backup \"{s} backup\"\n    notify_fault \"{s} fault\"\n    notify_stop \"{s} stop\"\n}}\n",
        s = p.notify_script
    ));
    Ok(o)
}

/// tc commands (argv lists) that install the egress filter of R1 on `base_dev`. Idempotent (`replace`).
pub fn tc_commands(base_dev: &str, vrid: u8) -> Vec<Vec<String>> {
    let m = vmac(vrid, true);
    let w = |i: usize| format!("0x{:02x}{:02x}", m[i], m[i + 1]);
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut f = s(&[
        "tc", "filter", "replace", "dev", base_dev, "egress", "protocol", "ipv6", "prio", "1",
        "u32",
    ]);
    // network header is at 14: the frame's source MAC is at -8..-2; ICMPv6 type at 40, its flags octet at 44 (R is 0x80)
    for (val, at) in [(w(0), "-8"), (w(2), "-6"), (w(4), "-4")] {
        f.extend(s(&["match", "u16", &val, "0xffff", "at", at]));
    }
    f.extend(s(&[
        "match", "u8", "136", "0xff", "at", "40", "match", "u8", "0x00", "0x80", "at", "44",
        "action", "drop",
    ]));
    vec![s(&["tc", "qdisc", "replace", "dev", base_dev, "clsact"]), f]
}

/// The sysctls of a member, IN THIS ORDER (R4). Writing `all.forwarding` resets every per-interface value, so the base NIC
/// is written after it.
pub fn member_sysctls(base_dev: &str) -> Vec<(String, String)> {
    let b = base_dev;
    let k = |s: String, v: &str| (s, v.to_string());
    // paths under /proc/sys: an interface name may contain dots (VLANs), so the keys are not dotted
    vec![
        k("net/ipv4/ip_forward".into(), "1"),
        k("net/ipv6/conf/all/forwarding".into(), "1"),
        k(format!("net/ipv6/conf/{b}/forwarding"), "0"),
        k(format!("net/ipv6/conf/{b}/accept_ra"), "0"),
        k("net/ipv4/conf/all/arp_ignore".into(), "1"),
        k(format!("net/ipv4/conf/{b}/arp_ignore"), "1"),
        k("net/ipv4/conf/all/arp_announce".into(), "2"),
        k(format!("net/ipv4/conf/{b}/arp_announce"), "2"),
        // a fresh link-local is otherwise unusable for 0.6 to 2 s (E2): the vmac interface must answer at once
        k("net/ipv6/conf/default/accept_dad".into(), "0"),
        k(format!("net/ipv6/conf/{b}/accept_dad"), "0"),
    ]
}

/// nft ruleset of the standby guard (R8). `master` is the set the notify script fills on MASTER and flushes otherwise.
///
/// Also the second line against ICMPv6 redirects (item 7, Dec 26): a member of a pair never sends a redirect (type 137) on the
/// shared LAN. A redirect tells a host "send this to that other router": it names a next hop (a member's own link-local address)
/// that is not the shared identity, and it is wrong for a pair whichever member sends it. The kernel sends one when it forwards a
/// packet out of the interface it came in on to an on-link next hop; the chain `out` drops it on the base NIC and on both
/// virtual-MAC interfaces. The first line is the ordering (no address before it is the owner's) and the guard above.
pub fn guard_nft(vrid: u8, base: &str) -> String {
    let (a, b) = (vmac_ifname(vrid, false), vmac_ifname(vrid, true));
    format!(
        "table inet {t}\ndelete table inet {t}\n\
table inet {t} {{\n\
  set master {{ type ifname; }}\n\
  chain pre {{\n\
    type filter hook prerouting priority -310; policy accept;\n\
    iifname @master return\n\
    iifname {{ \"{a}\", \"{b}\" }} counter drop\n\
  }}\n\
  chain out {{\n\
    type filter hook output priority -310; policy accept;\n\
    oifname {{ \"{base}\", \"{a}\", \"{b}\" }} icmpv6 type nd-redirect counter drop\n\
  }}\n\
}}\n",
        t = GUARD_TABLE
    )
}

/// What the notify script does for `state` (the pure half; the script runs these argv lists).
pub fn notify_actions(p: &Params, state: &str) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let (a, b) = (vmac_ifname(p.vrid, false), vmac_ifname(p.vrid, true));
    match state {
        "master" => vec![
            // open the guard first (the addresses are already there), then say who the router is
            s(&[
                "nft",
                "add",
                "element",
                "inet",
                GUARD_TABLE,
                "master",
                &format!("{{ \"{a}\", \"{b}\" }}"),
            ]),
            s(&[
                "patronus",
                "ha-identity",
                "announce",
                &b,
                &ROUTER_LL.to_string(),
            ]),
            // radvd (warm, bound to the virtual interface) sends a router advertisement now instead of at its next
            // interval: SIGUSR1 reinitialises its interfaces and advertises at once. Matters for the one-time move of a
            // router that used to advertise from the NIC's own link-local address (clients otherwise wait up to MaxRtrAdvInterval).
            s(&["patronus", "ha-identity", "ra-now"]),
        ],
        _ => vec![s(&["nft", "flush", "set", "inet", GUARD_TABLE, "master"])],
    }
}

/// Does this `/proc/PID/status` text say the process catches SIGUSR1? radvd's default action for SIGUSR1 is to terminate, so a
/// radvd that has just been forked and has not installed its handler yet must not be signalled (CI run 64533: the lane
/// started radvd and keepalived together, the MASTER notify hit radvd before its handler existed, radvd died, no RAs).
pub fn catches_sigusr1(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigCgt:"))
        .and_then(|h| u64::from_str_radix(h.trim(), 16).ok())
        .is_some_and(|m| m & (1 << (libc::SIGUSR1 - 1)) != 0)
}

/// SIGUSR1 to every running radvd that has its handler installed (see the master notify action). Returns how many were signalled.
pub fn ra_now() -> usize {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name();
            let Some(pid) = name.to_str().and_then(|x| x.parse::<i32>().ok()) else {
                continue;
            };
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
            if comm.trim() == "radvd" && catches_sigusr1(&status) {
                // SAFETY: plain kill(2) of a pid we just read from /proc whose comm is radvd; a stale pid at worst gets ESRCH
                if unsafe { libc::kill(pid, libc::SIGUSR1) } == 0 {
                    n += 1;
                }
            }
        }
    }
    n
}

pub fn render_conf(base: &str, vrid: u8) -> String {
    format!("# Managed by Patronus (HA v2). Do not edit.\nbase={base}\nvrid={vrid}\n")
}

pub fn parse_conf(text: &str) -> Option<(String, u8)> {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim().to_string())
    };
    Some((get("base")?, get("vrid")?.parse().ok()?))
}

/// How long a member that takes the role waits for the peer's table after its bulk request: this many polls of 50 ms (400 ms), or less
/// as soon as the peer's datagrams have arrived and stopped.
/// The shell function `ctresync` of the notify script (see the comments in the file).
const CTRESYNC_SH: &str = include_str!("ha_ctresync.sh");
pub const CT_RESYNC_POLLS: u32 = 8;
/// A thawed owner (`rxlower`) waits much longer for the answer of the live peer (bench: the answer of a conntrackd that had just
/// been frozen for 90 s came after the 0.4 s of a takeover, the old cache was committed and the flows of the peer were lost).
pub const CT_RESYNC_POLLS_THAW: u32 = 60;
/// ... and takes the bulk as complete only after this many polls (50 ms each) without a new packet (bench, rebased build run 11: a stop after
/// one quiet poll committed 4 packets of a bulk that brings 60 to 360).
pub const CT_RESYNC_QUIET_THAW: u32 = 6;

/// The notify script keepalived runs (`SCRIPT STATE`). Small on purpose: no service start, no applier, no reload.
pub fn render_notify(p: &Params) -> String {
    let mut o = String::from(
        "#!/bin/sh\n# Managed by Patronus (HA v2). A role change only moves the identity.\n",
    );
    // keepalived runs this with its own umask (077 in practice): everything written here is read by the unprivileged gate and
    // identity units, so the mode is set explicitly (a gate that cannot read `want` stays closed forever)
    o.push_str("umask 022\nSTATE=\"$1\"\nmkdir -p /run/patronus\n");
    // A member that takes the role has an OLD connection table whenever it was the owner before (a whole-VM pause, a stall, a reboot of
    // conntrackd): the flows the peer carried meanwhile have other states and sequence numbers there, and `ct state invalid drop`
    // discards their packets (bench fault 17: 5 of 54 runs lost a connection at the hand-back). So, BEFORE the WAN, the guard or the
    // identity move: throw the kernel table away, ask the peer for its current one (bulk request), wait for it for a short limit, commit
    // what the external cache then holds. A peer that does not answer (it is dead: an unplanned take-over) leaves the cache as the peer's
    // last updates made it; nothing of this member's own old table survives. Only when state sync is configured.
    // A thawed owner never changes state (its own clock stood still), so no MASTER notify runs for it: keepalived's
    // notify_master_rx_lower_pri ("rxlower") runs the same function the moment it hears the peer that took over.
    o.push_str(&CTRESYNC_SH.replace("@GATE_CTL@", GATE_CTL));
    o.push_str(&"if [ \"$STATE\" = rxlower ]; then\n  exec 8>/run/patronus/ha-rxlower.lock; flock 8 2>/dev/null\n  NOW=$(date +%s); LAST=$(cat /run/patronus/ha-rxlower.ts 2>/dev/null)\n  if [ -z \"$LAST\" ] || [ $((NOW-LAST)) -ge 30 ] 2>/dev/null; then echo \"$NOW\" > /run/patronus/ha-rxlower.ts; ctresync rxlower @POLLS@ @QUIET@; else ctready; fi\n  exit 0\nfi\n".replace("@POLLS@", &CT_RESYNC_POLLS_THAW.to_string()).replace("@QUIET@", &CT_RESYNC_QUIET_THAW.to_string()));
    // keepalived forks one notify per instance of the sync group, within milliseconds of each other (master, then backup): the slower
    // one (master moves the MAC first) used to finish LAST and leave `want=1` on a member that is BACKUP (bench, a returning member
    // opened its gate next to the owner: a 24 s hole). One at a time, and a run that started before the last applied one does nothing.
    o.push_str("TS=$(date +%s%N)\nexec 9>/run/patronus/ha-notify.lock\nflock 9 2>/dev/null\nLASTTS=$(cat /run/patronus/ha-notify.ts 2>/dev/null)\nif [ -n \"$LASTTS\" ] && [ \"$TS\" -lt \"$LASTTS\" ] 2>/dev/null; then\n  printf '%s %s %s superseded\\n' \"$(date +%s.%N)\" \"$STATE\" \"$$\" >> /run/patronus/ha-v2-notify.log 2>/dev/null\n  exit 0\nfi\necho \"$TS\" > /run/patronus/ha-notify.ts\n");
    // The two runs can start in either order, so the argument is not the last word: under the lock the member asks what keepalived
    // actually did (the v4 gateway address sits on the vmac device while MASTER only) and follows that.
    if let Some((a, plen)) = p.v4.first() {
        o.push_str(&format!(
            "if [ \"$STATE\" = master ] || [ \"$STATE\" = backup ]; then\n  if ip link show dev {dev} >/dev/null 2>&1; then\n    if ip -o -4 addr show dev {dev} 2>/dev/null | grep -q ' {a}/{plen} '; then REAL=master; else REAL=backup; fi\n  else REAL=$STATE; fi\n  if [ \"$REAL\" != \"$STATE\" ]; then printf '%s %s %s now-%s\\n' \"$(date +%s.%N)\" \"$STATE\" \"$$\" \"$REAL\" >> /run/patronus/ha-v2-notify.log 2>/dev/null; STATE=$REAL; fi\nfi\n",
            dev = vmac_ifname(p.vrid, false)
        ));
    }
    // A reload of a MASTER member (the applier left RELOAD_MARK): keepalived re-initialises the instance, BACKUP for a moment and MASTER
    // again. That is not a role change: no WAN MAC move, no gate change, no WAN client restart. Wait for MASTER; if it comes back
    // the BACKUP run ends here, and the MASTER run only repeats the identity announcements.
    o.push_str(&format!(
        "HS=${{PATRONUS_HA_STATE:-/run/patronus/ha-state}}\nPREV=$(cut -d' ' -f1 \"$HS\" 2>/dev/null)\nRM=${{PATRONUS_HA_RELOAD_MARK:-{RELOAD_MARK}}}\nRELOAD=0\nif [ -s \"$RM\" ] && [ \"$PREV\" = MASTER ]; then\n  MT=$(cat \"$RM\" 2>/dev/null); NOW=$(date +%s)\n  if [ $((NOW - MT)) -le {RELOAD_FRESH_S} ] 2>/dev/null; then RELOAD=1; fi\nfi\n"
    ));
    if let Some((a, plen)) = p.v4.first() {
        o.push_str(&format!(
            "if [ \"$RELOAD\" = 1 ] && [ \"$STATE\" = backup ]; then\n  W=0\n  while [ $W -lt {} ]; do\n    if ip -o -4 addr show dev {dev} 2>/dev/null | grep -q ' {a}/{plen} '; then\n      printf '%s %s %s reload-kept-master\\n' \"$(date +%s.%N)\" \"$STATE\" \"$$\" >> /run/patronus/ha-v2-notify.log 2>/dev/null\n      exit 0\n    fi\n    sleep 0.2 2>/dev/null || sleep 1\n    W=$((W + 1))\n  done\nfi\n",
            RELOAD_WAIT_S * 5,
            dev = vmac_ifname(p.vrid, false)
        ));
    }
    o.push_str("KEPT=0\nif [ \"$RELOAD\" = 1 ] && [ \"$STATE\" = master ]; then KEPT=1; fi\n");
    // Election guard: the supervisor marks the member `unconfirmed` when it woke from a pause. A MASTER role taken on an expired timer
    // right after such a wake-up may be wrong (the peer is alive and its adverts were not read yet): wait here, before any WAN, gate
    // or table action, until the member has been awake for a full settle time or keepalived took the role away again (the live
    // owner's advert has the higher priority: it steps down within one advert). Then the owner flag follows the real role.
    let holder = if let Some((a, plen)) = p.v4.first() {
        format!(
            "holder() {{ ip -o -4 addr show dev {} 2>/dev/null | grep -q ' {a}/{plen} '; }}\n",
            vmac_ifname(p.vrid, false)
        )
    } else {
        format!(
            "holder() {{ ip -o -6 addr show dev {} 2>/dev/null | grep -q 'fe80::1/'; }}\n",
            vmac_ifname(p.vrid, true)
        )
    };
    o.push_str(&holder);
    o.push_str(&format!(
        "AW=${{PATRONUS_HA_GATE_CTL:-{GATE_CTL}}}/awake\nBF=${{PATRONUS_HA_OWNER:-{OWNER_FILE}}}\n\
setowner() {{ [ -e \"$BF\" ] || printf '0\\n' > \"$BF\" 2>/dev/null; printf '%s\\n' \"$1\" | dd of=\"$BF\" conv=notrunc 2>/dev/null; }}\n\
if [ \"$STATE\" = master ] && [ \"$KEPT\" != 1 ] && [ -s \"$AW\" ]; then\n\
  MARK=$(sed -n 's/^unconfirmed \\([0-9][0-9]*\\).*/\\1/p' \"$AW\" | head -1)\n\
  if [ -n \"$MARK\" ]; then\n\
    while holder && [ $(( $(date +%s%N) / 1000000 - MARK )) -lt {AWAKE_SETTLE_MS} ] 2>/dev/null; do sleep 0.05 2>/dev/null || sleep 1; done\n\
    if holder; then printf '%s master %s awake-settled\\n' \"$(date +%s.%N)\" \"$$\" >> /run/patronus/ha-v2-notify.log 2>/dev/null\n\
    else STATE=backup; printf '%s master %s unconfirmed-lost-role\\n' \"$(date +%s.%N)\" \"$$\" >> /run/patronus/ha-v2-notify.log 2>/dev/null; fi\n\
  fi\n\
fi\n\
if [ \"$KEPT\" != 1 ]; then if [ \"$STATE\" = master ]; then setowner 1; else setowner 0; fi; fi\n"
    ));
    o.push_str("printf '%s %s %s\\n' \"$(date +%s.%N)\" \"$STATE\" \"$$\" >> /run/patronus/ha-v2-notify.log 2>/dev/null\n");
    // the state file the warm standby reads (ha_standby::v2_is_master): owner-only publishers (DDNS, UPnP) follow it
    o.push_str("U=$(printf '%s' \"$STATE\" | tr a-z A-Z)\nHS=${PATRONUS_HA_STATE:-/run/patronus/ha-state}\nprintf '%s %s\\n' \"$U\" \"$(date +%s)\" > \"$HS.tmp\" 2>/dev/null && mv \"$HS.tmp\" \"$HS\" 2>/dev/null\n");
    o.push_str(
        &"if [ \"$STATE\" = master ] && [ \"$KEPT\" != 1 ]; then ctresync master @POLLS@; fi\n"
            .replace("@POLLS@", &CT_RESYNC_POLLS.to_string()),
    );
    // The WAN MAC: the provider binds its lease to ONE MAC, so only the owner carries the shared one. MASTER takes it BEFORE the gate
    // may open (the gate needs a listen and a probe window first); every other state gives it back AFTER the gate was told to close.
    o.push_str(&format!(
        "ARGS=${{PATRONUS_HA_GATE_ARGS:-{}}}\nwanmac() {{\n  W_DEV=$(sed -n 's/^wan=//p' \"$ARGS\" 2>/dev/null | head -1)\n  W_SH=$(sed -n 's/^shared_mac=//p' \"$ARGS\" 2>/dev/null | head -1)\n  W_OWN=$(sed -n 's/^own_mac=//p' \"$ARGS\" 2>/dev/null | head -1)\n  if [ -n \"$W_DEV\" ] && [ -n \"$W_SH\" ]; then\n    patronus ha-identity wan-mac --wan \"$W_DEV\" --shared \"$W_SH\" ${{W_OWN:+--own \"$W_OWN\"}} --state \"$STATE\" 2>>/run/patronus/ha-v2-notify.log\n  fi\n}}\nMACCH=\nif [ \"$STATE\" = master ] && [ \"$KEPT\" != 1 ]; then MACCH=$(wanmac); fi\n",
        crate::ha_v2::GATE_ARGS_FILE
    ));
    // the WAN gate (ha_gate_run) is told what VRRP says; it alone decides whether the WAN may open (design-v2.md 2.2.E)
    o.push_str(&format!(
        "GATE=${{PATRONUS_HA_GATE_CTL:-{GATE_CTL}}}\nif [ -d \"$GATE\" ]; then\n    case \"$STATE\" in master) W=1 ;; *) W=0 ;; esac\n    printf '%s\\n' \"$W\" > \"$GATE/want.tmp\" && chmod 0644 \"$GATE/want.tmp\" && mv \"$GATE/want.tmp\" \"$GATE/want\"\nfi\n"
    ));
    o.push_str("if [ \"$STATE\" != master ]; then wanmac >/dev/null; fi\n");
    // The new owner may have no WAN lease (the standby's client could not talk while the gate was closed and sits in its back-off;
    // bench idx 23 and 28). On MASTER a watcher runs in the background until the WAN has an IPv4 address and a default route: it
    // restarts the WAN client with a bounded back-off, writes /run/patronus/ha-wan-status and hands the role back after 30 s
    // without a WAN. Any other state stops it. (`patronus ha-identity wan-watch`, see ha_wanwatch.rs.)
    o.push_str(&format!(
        "WW=${{PATRONUS_HA_WAN_PID:-{}}}\nif [ \"$KEPT\" != 1 ] && [ -s \"$WW\" ]; then kill \"$(cat \"$WW\")\" 2>/dev/null; rm -f \"$WW\"; fi\nif [ \"$STATE\" = master ] && [ \"$KEPT\" != 1 ]; then\n  ARGS=${{PATRONUS_HA_GATE_ARGS:-{}}}\n  WAN=$(sed -n 's/^wan=//p' \"$ARGS\" 2>/dev/null | head -1)\n  if [ -n \"$WAN\" ]; then\n    mkdir -p /run/patronus\n    RF=; [ \"$MACCH\" = changed ] && RF=--restart-first\n    patronus ha-identity wan-watch --wan \"$WAN\" $RF --gate-status \"$GATE/status\" >> /run/patronus/ha-wan-watch.log 2>&1 9>&- &\n    echo $! > \"$WW\"\n  fi\nfi\n",
        crate::ha_wanwatch::PID_FILE,
        crate::ha_v2::GATE_ARGS_FILE
    ));
    o.push_str("case \"$STATE\" in\n  master)\n");
    for a in notify_actions(p, "master") {
        o.push_str(&format!(
            "    {}\n",
            a.join(" ").replace('{', "'{").replace('}', "}'")
        ));
    }
    o.push_str("    ;;\n  *)\n");
    for a in notify_actions(p, "backup") {
        o.push_str(&format!("    {}\n", a.join(" ")));
    }
    o.push_str("    ;;\nesac\n");
    // connection-state sync (the one thing besides the identity that a role change drives): commit the replicated table on
    // MASTER, shorten timers and ask for a resync otherwise. Only when state sync is configured.
    o.push_str(
        "if [ \"$STATE\" != master ] && [ -x $CTB ] && grep -q '^Sync' $CTC 2>/dev/null; then\n\
    $CTB -C $CTC -t; $CTB -C $CTC -n\nfi\n",
    );
    // Settle: keepalived forks one run per transition within milliseconds; the one that gets the lock LAST-STARTED wins and the other is
    // "superseded". When the winner asked the kernel before keepalived had put the addresses on (or taken them off) it followed the
    // wrong answer and nobody ran again: bench (lane-g-ha-takeover): a MASTER with an empty guard set, silent for 43 s. After its work
    // a run therefore looks again and, when the addresses say something else, runs once more with that.
    if let Some((a, plen)) = p.v4.first() {
        o.push_str(&format!(
            "if [ -z \"$SETTLED\" ] && ip link show dev {dev} >/dev/null 2>&1; then\n  sleep 0.5 2>/dev/null || sleep 1\n  if ip -o -4 addr show dev {dev} 2>/dev/null | grep -q ' {a}/{plen} '; then NOW=master; else NOW=backup; fi\n  if [ \"$NOW\" != \"$STATE\" ]; then\n    printf '%s %s %s settle-%s\\n' \"$(date +%s.%N)\" \"$STATE\" \"$$\" \"$NOW\" >> /run/patronus/ha-v2-notify.log 2>/dev/null\n    SETTLED=1 exec sh \"$0\" \"$NOW\"\n  fi\nfi\n",
            dev = vmac_ifname(p.vrid, false)
        ));
    }
    o.push_str("exit 0\n");
    o
}

// ---------------------------------------------------------------------------
// supervisor (R7)
// ---------------------------------------------------------------------------

/// What the supervisor sees each tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seen {
    pub main_alive: bool,
    pub vrrp_alive: bool,
    /// a virtual interface of this identity exists
    pub vmac_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Step {
    Nothing,
    /// delete the virtual interfaces, flush the guard set, kill what is left of keepalived
    Clean,
}

/// Ticks (50 ms each) one of keepalived's two processes may be missing before it counts as dead: the parent respawns a crashed VRRP
/// child within a few ticks (measured: `kill -9` of the child only leaves one owner and a new child).
pub const HALF_DEAD_TICKS: u32 = 20;

/// Armed once keepalived has been seen alive. Measured (keepalived 2.2.8): `kill -9` of the main process alone makes the VRRP child clean
/// up and exit by itself; `kill -9` of the child alone is respawned; `kill -9` of BOTH (the OOM killer, a service manager's SIGKILL of the
/// whole control group, `pkill -9 keepalived`) leaves the virtual interfaces and every address on them in place while the peer takes
/// over: two owners of one virtual MAC. That case is cleaned at once; one process missing for [`HALF_DEAD_TICKS`] is cleaned as well.
/// A planned stop removes the interfaces itself and the supervisor disarms without doing anything.
#[derive(Debug, Default)]
pub struct Supervisor {
    armed: bool,
    half: u32,
}

impl Supervisor {
    pub fn tick(&mut self, s: Seen) -> Step {
        if s.main_alive && s.vrrp_alive {
            self.armed = true;
            self.half = 0;
            return Step::Nothing;
        }
        if !self.armed {
            return Step::Nothing;
        }
        if !s.vmac_present {
            // gone and clean: disarm until it runs again
            self.armed = false;
            self.half = 0;
            return Step::Nothing;
        }
        if !s.main_alive && !s.vrrp_alive {
            return Step::Clean;
        }
        self.half += 1;
        if self.half >= HALF_DEAD_TICKS {
            Step::Clean
        } else {
            Step::Nothing
        }
    }
    pub fn after_clean(&mut self) {
        self.armed = false;
        self.half = 0;
    }
}

/// `ip` argv lists the supervisor runs to remove the identity of `vrid`.
pub fn clean_commands(vrid: u8) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        s(&["nft", "flush", "set", "inet", GUARD_TABLE, "master"]),
        s(&["ip", "link", "del", &vmac_ifname(vrid, false)]),
        s(&["ip", "link", "del", &vmac_ifname(vrid, true)]),
    ]
}

fn pid_alive(path: &str) -> bool {
    let Ok(t) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(pid) = t.trim().parse::<i32>() else {
        return false;
    };
    // /proc/PID/stat: a zombie is not alive
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s
            .rsplit(')')
            .next()
            .map(|r| !r.trim_start().starts_with('Z'))
            .unwrap_or(false),
        Err(_) => false,
    }
}

fn run(argv: &[String]) -> bool {
    std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn link_exists(name: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{name}")).exists()
}

/// Pure: the interface names in the `master` set out of `nft list set inet patronus_ha_guard master` (`elements = { "a", "b" }`).
pub fn parse_master_elements(listing: &str) -> Vec<String> {
    let Some(i) = listing.find("elements") else {
        return vec![];
    };
    let rest = &listing[i..];
    let (Some(a), Some(b)) = (rest.find('{'), rest.find('}')) else {
        return vec![];
    };
    if b < a {
        return vec![];
    }
    rest[a + 1..b]
        .split(',')
        .map(|e| e.trim().trim_matches('"').to_string())
        .filter(|e| {
            !e.is_empty()
                && e.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
        })
        .collect()
}

/// Pure: the guard ruleset, with the members of the `master` set of the running life put back in the same transaction (an
/// update restarts this unit while keepalived keeps running as MASTER: the set must not be empty for even one packet).
pub fn guard_nft_keeping(vrid: u8, base: &str, keep: &[String]) -> String {
    let mut t = guard_nft(vrid, base);
    if !keep.is_empty() {
        let list: Vec<String> = keep.iter().map(|e| format!("\"{e}\"")).collect();
        t.push_str(&format!(
            "add element inet {GUARD_TABLE} master {{ {} }}\n",
            list.join(", ")
        ));
    }
    t
}

/// Pure: `(comm, state, ppid)` out of the text of `/proc/PID/stat` (`pid (comm) S ppid ...`; the name may hold spaces and brackets,
/// so it is cut at the LAST `)`).
pub fn parse_stat(stat: &str) -> Option<(String, char, i32)> {
    let (l, r) = (stat.find('(')?, stat.rfind(')')?);
    if r < l {
        return None;
    }
    let mut rest = stat[r + 1..].split_whitespace();
    let state = rest.next()?.chars().next()?;
    let ppid = rest.next()?.parse().ok()?;
    Some((stat[l + 1..r].to_string(), state, ppid))
}

/// Is keepalived (main process and its VRRP child) running, judged by what the processes ARE and not by what a pid file says?
/// A pid file survives `kill -9`, a crash and a reboot of the service, and its number can belong to another program by now. A
/// member whose keepalived is gone must start as BACKUP with the gate closed (a kept `want=1` could let it own the WAN next to its
/// partner), so "running" needs all of: both pid files name live (not zombie) processes whose program is `keepalived`, and the
/// VRRP process is a child of the main one. `proc` is `/proc` (a directory of the same shape in the tests).
pub fn keepalived_running_in(
    proc: &std::path::Path,
    main_pid_file: &str,
    vrrp_pid_file: &str,
) -> bool {
    let pid_of = |f: &str| {
        std::fs::read_to_string(f)
            .ok()
            .and_then(|t| t.trim().parse::<i32>().ok())
            .filter(|p| *p > 1)
    };
    let stat_of = |pid: i32| {
        std::fs::read_to_string(proc.join(pid.to_string()).join("stat"))
            .ok()
            .and_then(|t| parse_stat(&t))
            .filter(|(comm, st, _)| comm == "keepalived" && !matches!(st, 'Z' | 'X'))
    };
    let (Some(main), Some(vrrp)) = (pid_of(main_pid_file), pid_of(vrrp_pid_file)) else {
        return false;
    };
    matches!((stat_of(main), stat_of(vrrp)), (Some(_), Some((_, _, ppid))) if ppid == main)
}

fn keepalived_running() -> bool {
    keepalived_running_in(
        std::path::Path::new("/proc"),
        KEEPALIVED_PID,
        resolve_pid(KEEPALIVED_VRRP_PID, &VRRP_PID_FALLBACKS),
    )
}

/// Install the pre-keepalived parts: sysctls, the egress filter, the guard (closed). Run before keepalived starts.
///
/// A restart of this unit while keepalived keeps running (a package update restarts the services of the ACTIVE router too) leaves
/// the member as it was: the `master` set is put back with the new rules and the gate's `want` is not touched. Only a unit that
/// starts without keepalived (boot, crash, `kill -9` of everything) starts as BACKUP with the gate closed.
pub fn prepare(p: &Params) -> Result<(), String> {
    for (k, v) in member_sysctls(&p.base_dev) {
        let path = format!("/proc/sys/{k}");
        std::fs::write(&path, v).map_err(|e| format!("{path}: {e}"))?;
    }
    tcp_be_liberal();
    for c in tc_commands(&p.base_dev, p.vrid) {
        if !run(&c) {
            return Err(format!("failed: {}", c.join(" ")));
        }
    }
    let alive = keepalived_running();
    let keep = if alive {
        std::process::Command::new("nft")
            .args(["list", "set", "inet", GUARD_TABLE, "master"])
            .output()
            .map(|o| parse_master_elements(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    } else {
        vec![]
    };
    let mut child = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("nft: {e}"))?;
    {
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(guard_nft_keeping(p.vrid, &p.base_dev, &keep).as_bytes())
            .map_err(|e| e.to_string())?;
    }
    if !child.wait().map_err(|e| e.to_string())?.success() {
        return Err("nft guard table failed".into());
    }
    let _ = std::fs::create_dir_all("/run/patronus");
    if !alive {
        // a fresh keepalived starts as BACKUP: not an owner, not held
        let _ = std::fs::write(OWNER_FILE, "0\n");
        let _ = std::fs::write(HOLD_FILE, "0\n");
    } else {
        for f in [OWNER_FILE, HOLD_FILE] {
            if !std::path::Path::new(f).exists() {
                let _ = std::fs::write(f, "0\n");
            }
        }
    }
    if alive {
        return Ok(());
    }
    // a (re)started identity unit without keepalived starts as BACKUP: a `want=1` left in /run by the previous life (kill -9, a
    // crash) must not let the gate open next to a peer that has taken over since (bench idx 28: the restarted member opened "own"
    // 4 s after start)
    close_gate();
    Ok(())
}

/// Is there a usable (not tentative, DAD not failed) link-local address on `dev` in this `/proc/net/if_inet6` text?
/// keepalived 2.3.4 enters FAULT ("no IPv6 address for interface") when it starts while the only link-local is
/// still tentative, and never leaves FAULT again (measured in the CI netlab image), so it must not be started before.
pub fn link_local_ready(if_inet6: &str, dev: &str) -> bool {
    if_inet6.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 6
            && f[5] == dev
            && f[0].starts_with("fe80")
            && u32::from_str_radix(f[4], 16).is_ok_and(|fl| fl & (0x40 | 0x08) == 0)
    })
}

/// Wait up to `max_ms` for [`link_local_ready`]; false when it never became ready (the caller warns and goes on).
pub async fn wait_link_local(dev: &str, max_ms: u64) -> bool {
    let mut waited = 0;
    loop {
        let t = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        if link_local_ready(&t, dev) {
            return true;
        }
        if waited >= max_ms {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        waited += 100;
    }
}

/// The unit's job: install the pre-keepalived parts for the identity in `conf`, then supervise. Never returns.
pub fn run_unit(conf: &str) -> Result<std::convert::Infallible, String> {
    let text = std::fs::read_to_string(conf).map_err(|e| format!("{conf}: {e}"))?;
    let (base, vrid) = parse_conf(&text).ok_or_else(|| format!("{conf}: need base= and vrid="))?;
    let p = Params {
        base_dev: base,
        vrid,
        priority: 100,
        advert_ms: 150,
        preempt: true,
        unicast: None,
        v4: vec![],
        v6: vec![],
        track: vec![],
        router_id: String::new(),
        notify_script: String::new(),
    };
    prepare(&p)?;
    supervise(vrid, KEEPALIVED_PID, KEEPALIVED_VRRP_PID)
}

/// Where stock keepalived 2.2.x writes the VRRP child's pid when nobody passed `-r` (found on a real VM:
/// the supervisor read `keepalived_vrrp.pid`, never saw the child and never armed).
pub const VRRP_PID_FALLBACKS: [&str; 2] = ["/run/vrrp.pid", "/var/run/vrrp.pid"];

/// The configured pid file when it exists, else the first fallback that does, else the configured one.
pub fn resolve_pid<'a>(configured: &'a str, fallbacks: &[&'a str]) -> &'a str {
    if std::path::Path::new(configured).exists() {
        return configured;
    }
    fallbacks
        .iter()
        .copied()
        .find(|f| std::path::Path::new(f).exists())
        .unwrap_or(configured)
}

/// Pure: the MAC the WAN port must have for this role, `None` when it is right already. The owner (MASTER) presents the SHARED
/// MAC, because the provider binds its lease to one MAC; every other state presents the member's OWN MAC, so the shared one is
/// only ever on one port. Without an own MAC (the NIC only ever had the shared one) a non-owner is left alone.
pub fn wan_mac_target(
    current: &str,
    own: Option<&str>,
    shared: &str,
    master: bool,
) -> Option<String> {
    let cur = current.trim().to_ascii_lowercase();
    let sh = shared.trim().to_ascii_lowercase();
    if master {
        return (cur != sh).then_some(sh);
    }
    let own = own?.trim().to_ascii_lowercase();
    (cur == sh && own != sh).then_some(own)
}

/// No duplicate address detection on the WAN port of an HA member. The link-local address is derived from the shared MAC, which only the
/// owner carries (the gate keeps the pair apart), so there is nothing to detect; and the NS from `::` it sends is the frame a returning
/// member must never put on the wire, and a bridge that reflects multicast back to the sender makes the kernel declare the address
/// `dadfailed` (no IPv6 on the WAN at all, bench lab Dec 28).
pub fn quiet_wan_dad(wan: &str) {
    for k in ["accept_dad", "dad_transmits"] {
        let p = format!("/proc/sys/net/ipv6/conf/{wan}/{k}");
        if std::path::Path::new(&p).exists() {
            let _ = std::fs::write(&p, "0");
        }
    }
}

/// The IPv6 link-local address is derived from the MAC when the interface comes up and does NOT follow a later MAC change (bench s12:
/// the new owner's DHCPv6 client kept sourcing from the link-local of its own MAC while the provider knew the shared one). Turning IPv6
/// off and on on the port makes the kernel build it again from the new MAC (this also drops the port's other IPv6 addresses and
/// routes: the member that just got the MAC has none worth keeping, and its client is restarted next).
pub fn regenerate_link_local(wan: &str) {
    quiet_wan_dad(wan);
    let p = format!("/proc/sys/net/ipv6/conf/{wan}/disable_ipv6");
    if std::path::Path::new(&p).exists() {
        let _ = std::fs::write(&p, "1");
        let _ = std::fs::write(&p, "0");
    }
}

/// Move the WAN port's MAC for `master`/not (see [`wan_mac_target`]). `Ok(true)` when it was changed.
pub fn apply_wan_mac(
    wan: &str,
    own: Option<&str>,
    shared: &str,
    master: bool,
) -> Result<bool, String> {
    let cur = std::fs::read_to_string(format!("/sys/class/net/{wan}/address"))
        .map_err(|e| format!("{wan}: {e}"))?;
    let Some(t) = wan_mac_target(&cur, own, shared, master) else {
        return Ok(false);
    };
    if run(&[
        "ip".into(),
        "link".into(),
        "set".into(),
        "dev".into(),
        wan.into(),
        "address".into(),
        t.clone(),
    ]) {
        regenerate_link_local(wan);
        Ok(true)
    } else {
        Err(format!("ip link set dev {wan} address {t} failed"))
    }
}

/// Write `0` to the gate's `want` file (same atomic write as the notify script).
pub fn close_gate() {
    close_gate_in(&std::env::var("PATRONUS_HA_GATE_CTL").unwrap_or_else(|_| GATE_CTL.to_string()));
}

fn close_gate_in(dir: &str) {
    let d = std::path::Path::new(dir);
    if d.is_dir() {
        let tmp = d.join("want.tmp");
        if std::fs::write(&tmp, "0\n").is_ok() {
            let _ =
                std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644));
            let _ = std::fs::rename(&tmp, d.join("want"));
        }
    }
}

/// Pure: `(open, opens)` out of the gate's status file (`mode=open open=1 epoch=.. opens=N ...`).
pub fn gate_opens(status: &str) -> Option<(bool, u64)> {
    let f = |k: &str| {
        status
            .split_whitespace()
            .find_map(|w| w.strip_prefix(k))
            .map(str::to_string)
    };
    Some((f("open=")? == "1", f("opens=")?.parse().ok()?))
}

/// Pure: has the gate opened since `prev` was read?
pub fn gate_opened_since(prev: Option<u64>, now: Option<(bool, u64)>) -> bool {
    matches!((prev, now), (Some(p), Some((true, n))) if n > p)
}

/// The TCP window a member's connection table holds for a flow is the one of the last state change it heard of (the peer's table
/// carries no running sequence numbers): after a hand-back the next packets of a long download are "out of window" and, with the
/// default, INVALID and dropped by `ct state invalid drop`. Liberal mode lets conntrack accept them (it still tracks the flow).
/// Best effort: the file exists only once the conntrack module is loaded.
pub const TCP_BE_LIBERAL: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal";

pub fn tcp_be_liberal() {
    if std::path::Path::new(TCP_BE_LIBERAL).exists() {
        let _ = std::fs::write(TCP_BE_LIBERAL, "1");
    }
}

/// What a member that opens its gate does for the connection table: take over what the peer sent (commit the external cache into
/// the kernel table), flush, resync from the kernel, send the table to the peer. The notify script does this at a VRRP transition; a
/// member that stayed VRRP master through a host pause gets no transition (keepalived saw nothing) but its table is older than what
/// the peer carried while it was frozen: without this its first packets of those connections are INVALID and they stall (lab: a
/// 31 s stall of a download after the hand-back).
pub const CT_AT_OPEN: [&str; 4] = ["-c", "-f", "-R", "-B"];

fn commit_connections() {
    tcp_be_liberal();
    let (bin, conf) = ("/usr/sbin/conntrackd", "/etc/conntrackd/conntrackd.conf");
    let has_sync = std::fs::read_to_string(conf)
        .map(|t| t.lines().any(|l| l.starts_with("Sync")))
        .unwrap_or(false);
    if !has_sync || !std::path::Path::new("/var/run/conntrackd.ctl").exists() {
        return;
    }
    for a in CT_AT_OPEN {
        let _ = std::process::Command::new(bin)
            .args(["-C", conf, a])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

/// Detects that this member was frozen or starved: its own 50 ms loop comes back much later than planned (CLOCK_MONOTONIC, so a
/// whole-VM pause counts as well as SIGSTOP). Pure: the caller passes the time.
#[derive(Debug)]
pub struct PauseWatch {
    last: std::time::Instant,
}

impl PauseWatch {
    pub fn new(now: std::time::Instant) -> Self {
        PauseWatch { last: now }
    }
    /// Some(gap) when the time since the previous call is at least [`PAUSE_GAP_MS`] more than the planned `period_ms`.
    pub fn tick(&mut self, now: std::time::Instant, period_ms: u64) -> Option<std::time::Duration> {
        let d = now.saturating_duration_since(self.last);
        self.last = now;
        if d.as_millis() as u64 >= period_ms + PAUSE_GAP_MS {
            Some(d)
        } else {
            None
        }
    }
}

/// Write `1` or `0` into a flag file that keepalived watches, in place and without truncating (an empty file would read as `0` for a moment).
fn write_flag(path: &str, on: bool) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
    {
        let _ = f.write_all(if on { b"1\n" } else { b"0\n" });
    }
}

/// Does this member hold the gateway address right now (keepalived puts it on the virtual device while MASTER only)?
fn holds_identity(vrid: u8) -> bool {
    [false, true].iter().any(|v6| {
        std::process::Command::new("ip")
            .args(["-o", "addr", "show", "dev", &vmac_ifname(vrid, *v6)])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("inet"))
            .unwrap_or(false)
    })
}

/// After a freeze: hold this member in FAULT unless it was the MASTER before the freeze (`was_owner`, read at the last tick before the gap)
/// or the hold is already on. A member that was a BACKUP before the freeze is held even if keepalived has promoted it since.
pub fn pause_needs_hold(was_owner: bool, already_held: bool) -> bool {
    !was_owner && !already_held
}

/// The supervisor loop: 50 ms ticks, never returns.
pub fn supervise(vrid: u8, main_pid: &str, vrrp_pid_cfg: &str) -> ! {
    let mut s = Supervisor::default();
    std::thread::spawn(move || crate::ha_reclaim::watch(vrid));
    let mut tick = 0u64;
    let mut prev_opens: Option<u64> = None;
    let mut pause = PauseWatch::new(std::time::Instant::now());
    // the election guard: a BACKUP that was frozen for about a master-down interval (too short for the announcer's 600 ms gap limit) may
    // promote itself on an expired timer before it has read the live owner's adverts. It is held in FAULT (HOLD_FILE) for the settle time:
    // a role it took is released at once (priority 0 advert), the live owner takes it again, and the member listens before it may speak.
    let adir = std::path::Path::new(GATE_CTL);
    let mut held_from: Option<std::time::Instant> = None;
    let mut was_owner = false;
    loop {
        let now = std::time::Instant::now();
        // the role as of the LAST tick, before any freeze: after a freeze keepalived may already have promoted this member on its expired
        // timer and the notify script set OWNER_FILE to 1 before this tick runs (measured: 0.45 s freeze, notify 24 ms after the thaw,
        // the supervisor tick came later and read "owner"), so the flag read now says nothing about what the member was before the pause.
        let owner_now = std::fs::read_to_string(OWNER_FILE)
            .map(|t| t.trim() == "1")
            .unwrap_or(false);
        if let Some(gap) = pause.tick(now, 50) {
            if pause_needs_hold(was_owner, held_from.is_some()) {
                write_flag(HOLD_FILE, true);
                crate::ha_awake::mark_unconfirmed_after_gap(adir, "election-gap");
                held_from = Some(now);
                eprintln!(
                    "ha-identity: this BACKUP was frozen or starved for {} ms: held in FAULT for {} ms, it does not speak before it has listened",
                    gap.as_millis(),
                    AWAKE_SETTLE_MS
                );
            }
        }
        was_owner = owner_now && held_from.is_none();
        if let Some(t) = held_from {
            if now.duration_since(t).as_millis() as u64 >= AWAKE_SETTLE_MS {
                write_flag(HOLD_FILE, false);
                held_from = None;
                if !holds_identity(vrid) {
                    // still a BACKUP: nothing left to wait for (a member that took the role confirms in its notify)
                    crate::ha_awake::confirm(adir);
                }
                eprintln!("ha-identity: the hold is over, the member listens as a BACKUP again");
            }
        }
        tick += 1;
        if tick.is_multiple_of(4) {
            let now = std::fs::read_to_string("/run/patronus-ha/gate/status")
                .ok()
                .and_then(|t| gate_opens(&t));
            if gate_opened_since(prev_opens, now) {
                std::thread::spawn(commit_connections);
            }
            if let Some((_, n)) = now {
                prev_opens = Some(n);
            }
        }
        let vrrp_pid = resolve_pid(vrrp_pid_cfg, &VRRP_PID_FALLBACKS);
        let seen = Seen {
            main_alive: pid_alive(main_pid),
            vrrp_alive: pid_alive(vrrp_pid),
            vmac_present: link_exists(&vmac_ifname(vrid, false))
                || link_exists(&vmac_ifname(vrid, true)),
        };
        if s.tick(seen) == Step::Clean {
            // what is left of keepalived must not keep advertising or answering either
            for f in [vrrp_pid, main_pid] {
                if let Ok(t) = std::fs::read_to_string(f) {
                    if let Ok(pid) = t.trim().parse::<i32>() {
                        // SAFETY: plain kill(2) of a pid read from keepalived's own pid file; a stale pid at worst gets ESRCH
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                    }
                }
            }
            for c in clean_commands(vrid) {
                run(&c);
            }
            // no VRRP means no right to the WAN: tell the gate (a notify script that never ran leaves `want` at 1, and the gate
            // stays open next to the peer that took over: the "foreign owner frames while open (double owner)" events of bench idx 28)
            close_gate();
            eprintln!("ha-identity: keepalived died alone: virtual interfaces removed, gate told to close");
            s.after_clean();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Is `a` something the v6 instance carries? (used by the tests and by the notify path)
pub fn is_router_address(a: &IpAddr) -> bool {
    matches!(a, IpAddr::V6(x) if *x == ROUTER_LL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gate_that_opens_makes_the_member_take_over_the_connection_table() {
        let st = "mode=open open=1 epoch=5 opens=7 takeovers=2 conflicts=0 t=123\n";
        assert_eq!(gate_opens(st), Some((true, 7)));
        assert_eq!(
            gate_opens("mode=closed open=0 epoch=5 opens=7 takeovers=2 conflicts=0 t=1\n"),
            Some((false, 7))
        );
        assert_eq!(gate_opens("garbage"), None);
        assert!(gate_opened_since(Some(6), Some((true, 7))));
        assert!(!gate_opened_since(Some(7), Some((true, 7))), "no new open");
        assert!(
            !gate_opened_since(None, Some((true, 7))),
            "the first reading only sets the baseline"
        );
        assert!(
            !gate_opened_since(Some(6), Some((false, 7))),
            "closed again already"
        );
        assert_eq!(
            CT_AT_OPEN,
            ["-c", "-f", "-R", "-B"],
            "the order of the notify script's master branch"
        );
    }

    #[test]
    fn only_the_owner_carries_the_shared_wan_mac() {
        let (sh, own) = ("aa:01:99:8b:4c:6f", Some("f2:35:f0:ce:99:83"));
        // a new owner takes the shared MAC, an owner that has it already does nothing
        assert_eq!(
            wan_mac_target("f2:35:f0:ce:99:83", own, sh, true).as_deref(),
            Some(sh)
        );
        assert_eq!(wan_mac_target("AA:01:99:8B:4C:6F", own, sh, true), None);
        // everybody else gives it back (also a member that was never master and has its own already: nothing)
        assert_eq!(wan_mac_target(sh, own, sh, false).as_deref(), own);
        assert_eq!(wan_mac_target("f2:35:f0:ce:99:83", own, sh, false), None);
        // a NIC that only ever had the shared MAC keeps it
        assert_eq!(wan_mac_target(sh, None, sh, false), None);
    }

    #[test]
    fn a_notify_run_settles_against_what_the_kernel_shows() {
        let mut p = Params {
            base_dev: "lan0".into(),
            vrid: 51,
            priority: 100,
            advert_ms: 100,
            preempt: true,
            unicast: None,
            v4: vec![("10.77.0.1".parse().unwrap(), 24)],
            v6: vec![],
            track: vec![],
            router_id: String::new(),
            notify_script: String::new(),
        };
        let n = render_notify(&p);
        assert!(n.contains("settle-"), "{n}");
        assert!(n.contains("SETTLED=1 exec sh \"$0\""), "{n}");
        assert!(n.contains("reload-kept-master"), "{n}");
        // without a v4 address there is nothing to ask the kernel
        p.v4.clear();
        let n = render_notify(&p);
        assert!(!n.contains("settle-") && !n.contains("reload-kept-master"));
        assert!(n.trim_end().ends_with("exit 0"));
    }

    #[test]
    fn the_notify_script_moves_the_wan_mac_around_the_gate() {
        let n = render_notify(&params());
        let take = n
            .find("MACCH=$(wanmac)")
            .expect("MASTER takes the shared MAC");
        let gate = n.find("want.tmp").expect("gate told");
        let give = n.find("wanmac >/dev/null").expect("others give it back");
        assert!(
            take < gate,
            "the owner has the MAC before the gate may open"
        );
        assert!(
            gate < give,
            "the MAC goes back only after the gate was told to close"
        );
        assert!(
            n.contains("--restart-first"),
            "a changed MAC restarts the client"
        );
    }

    #[test]
    fn keepalived_is_running_only_when_both_processes_are_keepalived_and_related() {
        assert_eq!(
            parse_stat("1234 (keepalived) S 1 1234 1234 0 -1 4194560"),
            Some(("keepalived".into(), 'S', 1))
        );
        assert_eq!(
            parse_stat("77 (a) b) Z 5 77"),
            Some(("a) b".into(), 'Z', 5)),
            "the name is cut at the last bracket"
        );
        assert_eq!(parse_stat("garbage"), None);
        let d = std::env::temp_dir().join(format!("pha-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let proc = d.join("proc");
        std::fs::create_dir_all(&proc).unwrap();
        let put = |pid: i32, comm: &str, st: char, ppid: i32| {
            let p = proc.join(pid.to_string());
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join("stat"),
                format!("{pid} ({comm}) {st} {ppid} 1 1 0 -1 0"),
            )
            .unwrap();
        };
        let (mf, vf) = (d.join("ka.pid"), d.join("vrrp.pid"));
        let (m, v) = (mf.to_str().unwrap(), vf.to_str().unwrap());
        let up = || keepalived_running_in(&proc, m, v);
        std::fs::write(&mf, "100\n").unwrap();
        std::fs::write(&vf, "101\n").unwrap();
        assert!(!up(), "pid files without processes");
        put(100, "keepalived", 'S', 1);
        assert!(!up(), "the child is gone (kill -9 of the child only)");
        put(101, "keepalived", 'S', 100);
        assert!(up(), "parent and its child");
        std::fs::remove_dir_all(proc.join("100")).unwrap();
        assert!(
            !up(),
            "the parent is gone (kill -9 of the parent only): the child is an orphan"
        );
        put(100, "keepalived", 'S', 1);
        put(101, "keepalived", 'S', 1);
        assert!(!up(), "a keepalived that is not the main one's child");
        put(101, "keepalived", 'Z', 100);
        assert!(!up(), "a zombie child");
        put(101, "keepalived", 'S', 100);
        put(100, "sleep", 'S', 1);
        assert!(!up(), "the number now belongs to another program");
        put(100, "keepalived", 'S', 1);
        put(101, "nginx", 'S', 100);
        assert!(!up(), "so does the child's");
        std::fs::write(&vf, "garbage").unwrap();
        assert!(!up(), "an unreadable pid file");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_restart_of_the_unit_on_the_master_puts_the_master_set_back() {
        let l = "table inet patronus_ha_guard {\n\tset master {\n\t\ttype ifname\n\t\telements = { \"hav4_51\", \"hav6_51\" }\n\t}\n}\n";
        assert_eq!(parse_master_elements(l), vec!["hav4_51", "hav6_51"]);
        let empty = "table inet patronus_ha_guard {\n\tset master {\n\t\ttype ifname\n\t}\n}\n";
        assert!(parse_master_elements(empty).is_empty());
        assert!(parse_master_elements("").is_empty());
        let keep = vec!["a_1".to_string(), "b_2".to_string()];
        let g = guard_nft_keeping(51, "lan0", &keep);
        assert!(
            g.starts_with(&guard_nft(51, "lan0")),
            "same rules as a fresh start"
        );
        assert!(g.ends_with("add element inet patronus_ha_guard master { \"a_1\", \"b_2\" }\n"));
        assert_eq!(
            guard_nft_keeping(51, "lan0", &[]),
            guard_nft(51, "lan0"),
            "a backup starts closed"
        );
        // nothing that is not an interface name is ever put into the ruleset
        assert!(parse_master_elements("elements = { \"x; flush ruleset\" }").is_empty());
    }

    #[test]
    fn a_dead_or_restarted_unit_leaves_the_gate_wanting_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("pha-gate-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("want"), "1\n").unwrap(); // left by the previous life
        close_gate_in(d.to_str().unwrap());
        assert_eq!(std::fs::read_to_string(d.join("want")).unwrap(), "0\n");
        let mode = std::fs::metadata(d.join("want"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "the unprivileged gate must be able to read it");
        // no gate directory (gate off): nothing happens, nothing is created
        close_gate_in("/nonexistent-pha-gate-dir");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_a_process_that_catches_sigusr1_is_signalled() {
        // SigCgt bit 9 (signal 10) set / clear
        assert!(catches_sigusr1("Name:\tradvd\nSigCgt:\t0000000000000200\n"));
        assert!(!catches_sigusr1(
            "Name:\tradvd\nSigCgt:\t0000000000010000\n"
        ));
        assert!(!catches_sigusr1("Name:\tradvd\n"));
    }

    fn params() -> Params {
        Params {
            base_dev: "lan0".into(),
            vrid: 51,
            priority: 100,
            advert_ms: 150,
            preempt: false,
            unicast: Some(("10.0.0.2".parse().unwrap(), "10.0.0.3".parse().unwrap())),
            v4: vec![("10.0.0.1".parse().unwrap(), 24)],
            v6: vec![("fd00::1".parse().unwrap(), 64)],
            track: vec!["lan0".into()],
            router_id: "rtr-a".into(),
            notify_script: "/usr/libexec/patronus/ha-v2-notify".into(),
        }
    }

    #[test]
    fn a_preempting_member_waits_before_it_takes_the_role_back() {
        let mut p = params();
        p.preempt = true;
        let c = render_keepalived(&p).unwrap();
        assert_eq!(
            c.matches(&format!("preempt_delay {PREEMPT_DELAY_S}"))
                .count(),
            2,
            "{c}"
        );
        assert!(!c.contains("nopreempt"));
        p.preempt = false;
        let c = render_keepalived(&p).unwrap();
        assert!(c.contains("nopreempt") && !c.contains("preempt_delay"));
    }

    #[test]
    fn two_instances_two_vmacs_version_3_and_one_garp_burst() {
        let c = render_keepalived(&params()).unwrap();
        assert_eq!(
            c.matches("vrrp_instance ").count(),
            2,
            "one instance per family: {c}"
        );
        assert_eq!(
            c.matches("version 3").count(),
            2,
            "VRRPv2 would round advert_int to whole seconds"
        );
        assert_eq!(c.matches("use_vmac").count(), 2);
        assert_eq!(c.matches("vmac_xmit_base").count(), 2);
        assert!(c.contains("use_vmac hav4_51") && c.contains("use_vmac hav6_51"));
        assert!(c.contains("vrrp_min_garp on") && c.contains("vrrp_garp_master_repeat 1"));
        assert!(c.contains("advert_int 0.150"));
        assert!(
            c.contains("        fe80::1/64\n"),
            "the shared link-local is the first v6 address, with a /64"
        );
        assert!(c.contains("        10.0.0.1/24\n") && c.contains("        fd00::1/64\n"));
        assert!(
            !c.contains(" dev hav"),
            "a vmac interface does not exist when the file is read: no `dev` on the addresses"
        );
        assert!(c.contains("vrrp_sync_group PATRONUS2"));
        assert!(c.contains("unicast_peer"));
        assert!(
            !c.contains("authentication"),
            "VRRPv3 has no authentication"
        );
    }

    #[test]
    fn advert_interval_bounds() {
        let mut p = params();
        p.advert_ms = 5;
        assert!(
            render_keepalived(&p).is_err(),
            "0.005 s is refused by keepalived"
        );
        p.advert_ms = 10;
        assert!(render_keepalived(&p).unwrap().contains("advert_int 0.010"));
    }

    #[test]
    fn vmac_bytes() {
        assert_eq!(mac_str(vmac(51, false)), "00:00:5e:00:01:33");
        assert_eq!(mac_str(vmac(51, true)), "00:00:5e:00:02:33");
        assert!(vmac_ifname(255, true).len() <= 15);
    }

    #[test]
    fn the_egress_filter_is_the_one_measured_in_e1() {
        // E1's command, with VRID 0x33: the same bytes
        let c = tc_commands("lan0", 0x33);
        assert_eq!(c[0].join(" "), "tc qdisc replace dev lan0 clsact");
        assert_eq!(
            c[1].join(" "),
            "tc filter replace dev lan0 egress protocol ipv6 prio 1 u32 match u16 0x0000 0xffff at -8 match u16 0x5e00 0xffff at -6 match u16 0x0233 0xffff at -4 match u8 136 0xff at 40 match u8 0x00 0x80 at 44 action drop"
        );
    }

    #[test]
    fn base_nic_forwarding_is_written_after_all() {
        let s = member_sysctls("lan0");
        let pos = |k: &str| s.iter().position(|(a, _)| a == k).unwrap();
        assert!(pos("net/ipv6/conf/all/forwarding") < pos("net/ipv6/conf/lan0/forwarding"));
        assert_eq!(s[pos("net/ipv6/conf/lan0/forwarding")].1, "0");
        assert_eq!(s[pos("net/ipv6/conf/lan0/accept_ra")].1, "0");
        assert_eq!(s[pos("net/ipv4/conf/lan0/arp_ignore")].1, "1");
        assert_eq!(s[pos("net/ipv4/conf/all/arp_announce")].1, "2");
    }

    #[test]
    fn guard_drops_before_routing_unless_master() {
        let g = guard_nft(51, "lan0");
        assert!(
            g.contains("hook prerouting"),
            "a forward-hook rule comes after the ICMPv6 redirect is sent"
        );
        let r = g.find("iifname @master return").unwrap();
        let d = g.find("drop").unwrap();
        assert!(r < d, "the master set is checked first");
        assert!(g.contains("\"hav4_51\"") && g.contains("\"hav6_51\""));
    }

    #[test]
    fn a_member_never_sends_an_icmpv6_redirect_on_the_shared_lan() {
        let g = guard_nft(51, "lan0");
        let out = &g[g.find("chain out").expect("an output chain")..];
        assert!(
            out.contains("hook output"),
            "locally generated: the kernel's redirect leaves through output"
        );
        assert!(out.contains("icmpv6 type nd-redirect counter drop"));
        for dev in ["lan0", "hav4_51", "hav6_51"] {
            assert!(out.contains(&format!("\"{dev}\"")), "{dev} is covered");
        }
        // a drop that only covers one interface would let the other one send the redirect
        assert!(
            !out.contains("return") && out.matches("oifname").count() == 1,
            "no earlier rule can let a redirect through"
        );
    }

    #[test]
    fn notify_never_starts_or_reloads_anything() {
        let p = params();
        for st in ["master", "backup", "fault", "stop"] {
            for a in notify_actions(&p, st) {
                let j = a.join(" ");
                assert!(
                    !j.contains("rc-service")
                        && !j.contains("systemctl")
                        && !j.contains("patronus apply")
                        && !j.contains("nft -f"),
                    "{j}"
                );
            }
        }
        let master = notify_actions(&p, "master");
        assert_eq!(
            master.len(),
            3,
            "open the guard, announce, advertise now: nothing else"
        );
        assert!(render_notify(&p).contains("ha-identity announce hav6_51 fe80::1"));
        assert!(render_notify(&p).contains("ha-identity ra-now"));
    }

    #[test]
    fn supervisor_cleans_when_keepalived_dies_alone() {
        let mut s = Supervisor::default();
        let up = Seen {
            main_alive: true,
            vrrp_alive: true,
            vmac_present: true,
        };
        assert_eq!(
            s.tick(Seen {
                main_alive: false,
                vrrp_alive: false,
                vmac_present: false
            }),
            Step::Nothing,
            "not armed before it ran"
        );
        assert_eq!(s.tick(up), Step::Nothing);
        // both processes gone (SIGKILL of the whole group) and the interfaces still there: at once
        assert_eq!(
            s.tick(Seen {
                main_alive: false,
                vrrp_alive: false,
                vmac_present: true
            }),
            Step::Clean
        );
        s.after_clean();
        assert_eq!(
            s.tick(Seen {
                main_alive: false,
                vrrp_alive: false,
                vmac_present: false
            }),
            Step::Nothing
        );
    }

    #[test]
    fn a_respawning_vrrp_child_is_not_cleaned_but_a_stuck_half_is() {
        let mut s = Supervisor::default();
        let up = Seen {
            main_alive: true,
            vrrp_alive: true,
            vmac_present: true,
        };
        let half = Seen {
            main_alive: true,
            vrrp_alive: false,
            vmac_present: true,
        };
        assert_eq!(s.tick(up), Step::Nothing);
        for _ in 0..HALF_DEAD_TICKS - 1 {
            assert_eq!(
                s.tick(half),
                Step::Nothing,
                "the parent is respawning the child"
            );
        }
        assert_eq!(s.tick(up), Step::Nothing, "back: the count restarts");
        for _ in 0..HALF_DEAD_TICKS - 1 {
            assert_eq!(s.tick(half), Step::Nothing);
        }
        assert_eq!(s.tick(half), Step::Clean, "still missing after 1 s");
    }

    #[test]
    fn a_planned_stop_is_not_touched() {
        let mut s = Supervisor::default();
        assert_eq!(
            s.tick(Seen {
                main_alive: true,
                vrrp_alive: true,
                vmac_present: true
            }),
            Step::Nothing
        );
        // keepalived removed its own interfaces and exited
        assert_eq!(
            s.tick(Seen {
                main_alive: false,
                vrrp_alive: false,
                vmac_present: false
            }),
            Step::Nothing
        );
        // and a later restart arms it again
        assert_eq!(
            s.tick(Seen {
                main_alive: true,
                vrrp_alive: true,
                vmac_present: true
            }),
            Step::Nothing
        );
        assert_eq!(
            s.tick(Seen {
                main_alive: false,
                vrrp_alive: false,
                vmac_present: true
            }),
            Step::Clean
        );
    }

    #[test]
    fn clean_removes_both_interfaces_and_closes_the_guard() {
        let c = clean_commands(51);
        assert!(c.iter().any(|a| a.join(" ") == "ip link del hav4_51"));
        assert!(c.iter().any(|a| a.join(" ") == "ip link del hav6_51"));
        assert!(c.iter().any(|a| a
            .join(" ")
            .contains("flush set inet patronus_ha_guard master")));
    }

    #[test]
    fn link_local_ready_ignores_tentative_and_failed_addresses() {
        let t = "fe800000000000000000000000000001 02 40 20 40 lan0\nfd770000000000000000000000000002 02 40 00 80 lan0\n";
        assert!(!link_local_ready(t, "lan0"), "tentative (0x40)");
        let t = "fe800000000000000000000000000001 02 40 20 80 lan0\n";
        assert!(link_local_ready(t, "lan0"), "permanent (0x80)");
        assert!(!link_local_ready(t, "lan1"), "other device");
        let t = "fe800000000000000000000000000001 02 40 20 c8 lan0\n";
        assert!(!link_local_ready(t, "lan0"), "dadfailed (0x08)");
        assert!(!link_local_ready("", "lan0"));
    }

    #[test]
    fn resolve_pid_prefers_the_configured_file_then_the_fallbacks() {
        let d = std::env::temp_dir().join(format!("hid-pid-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (a, b) = (d.join("a.pid"), d.join("b.pid"));
        let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
        assert_eq!(
            resolve_pid(a, &[b]),
            a,
            "nothing exists: the configured one"
        );
        std::fs::write(b, "1").unwrap();
        assert_eq!(resolve_pid(a, &[b]), b, "only the fallback exists");
        std::fs::write(a, "1").unwrap();
        assert_eq!(resolve_pid(a, &[b]), a, "the configured file wins");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_new_owner_watches_its_wan_until_it_has_a_lease() {
        let n = render_notify(&params());
        let k = n.find("wan-watch").expect("watcher present");
        let c = n.find("case \"$STATE\" in\n  master)").unwrap();
        assert!(k < c, "after the gate was told, before the identity moves");
        assert!(n.contains("if [ \"$STATE\" = master ]"), "only on MASTER");
        assert!(n.contains("--gate-status \"$GATE/status\""));
        assert!(
            n.contains("kill \"$(cat \"$WW\")\""),
            "every role change stops the previous watcher"
        );
        assert!(n.contains("2>&1 9>&- &"), "never blocks keepalived");
    }

    #[test]
    fn two_notifies_of_one_transition_run_one_at_a_time_and_the_older_one_loses() {
        let n = render_notify(&params());
        let lock = n.find("flock 9").expect("the notify takes a lock");
        let want = n.find("want.tmp").expect("writes want");
        let mac = n.find("wanmac()").expect("moves the MAC");
        assert!(
            lock < want && lock < mac,
            "everything happens under the lock"
        );
        assert!(
            n.contains("superseded"),
            "a run that started before the last applied one does nothing"
        );
        assert!(
            n.contains("9>&- &"),
            "the background watcher must not inherit (and hold) the lock"
        );
    }

    #[test]
    fn notify_files_are_readable_by_the_unprivileged_units() {
        // keepalived starts the script with umask 077; the gate (own account) must still be able to read `want`
        let n = render_notify(&params());
        let u = n.find("umask 022\n").expect("umask set");
        assert!(u < n.find("mkdir -p /run/patronus").unwrap());
        assert!(u < n.find("want.tmp").unwrap());
        assert!(n.contains("chmod 0644 \"$GATE/want.tmp\" && mv"));
    }

    #[test]
    fn notify_tells_the_gate_what_vrrp_says_before_anything_else() {
        let n = render_notify(&params());
        let g = n
            .find("GATE=${PATRONUS_HA_GATE_CTL:-/run/patronus-ha/gate}")
            .unwrap();
        let c = n.find("case \"$STATE\" in\n  master)").unwrap();
        assert!(g < c, "the gate hears first");
        assert!(n.contains("master) W=1 ;; *) W=0 ;; esac"));
        assert!(
            n.contains("mv \"$GATE/want.tmp\" \"$GATE/want\""),
            "atomic write: the gate reads the file every tick"
        );
    }

    #[test]
    fn conf_round_trips() {
        assert_eq!(
            parse_conf(&render_conf("lan0", 51)),
            Some(("lan0".to_string(), 51))
        );
        assert_eq!(parse_conf("base=lan0\n"), None);
    }

    #[test]
    fn notify_drives_conntrackd_only_when_configured() {
        let n = render_notify(&params());
        assert!(
            n.contains("grep -q '^Sync' $CTC"),
            "no state sync configured: conntrackd is not touched"
        );
        assert!(n.contains("$CTB -C $CTC -f; $CTB -C $CTC -R; $CTB -C $CTC -B"));
        assert!(n.contains("$CTB -C $CTC -t; $CTB -C $CTC -n"));
        // the identity move and the conntrackd part start no service; the WAN watcher (a background process that restarts the
        // WAN client and, after 30 s without a WAN, keepalived) sits before the identity move and is the one exception
        let after_kick = &n[n.find("case \"$STATE\" in\n  master)").unwrap()..];
        assert!(!after_kick.contains("rc-service") && !after_kick.contains("systemctl"));
    }

    /// Bench fault 17: the member that takes the role first drops its old kernel table, asks the peer for the current one and commits it,
    /// and only then moves the WAN MAC, opens the gate and the guard.
    #[test]
    fn a_member_that_takes_the_role_resyncs_its_connection_table_before_anything_else() {
        let n = render_notify(&params());
        let at = |needle: &str| n.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        let ask = at("$CTB -C $CTC -n >/dev/null");
        let flush = at("$CTB -C $CTC -F");
        let commit = at("; $CTB -C $CTC -c\n");
        assert!(
            ask < flush && flush < commit,
            "ask (old table still forwards), then drop and commit back to back"
        );
        // the call for a MASTER comes before the WAN MAC, the gate, the watcher and the guard
        let call = at(&format!("if [ \"$STATE\" = master ] && [ \"$KEPT\" != 1 ]; then ctresync master {CT_RESYNC_POLLS}; fi"));
        for later in [
            "patronus ha-identity wan-mac",
            "want.tmp",
            "ha-identity wan-watch",
            "nft add element",
        ] {
            assert!(call < at(later), "the table is committed before: {later}");
        }
        // the wait is bounded and only with state sync configured
        assert!(
            n.contains("-lt $CTMAX ]") && n.contains(&format!("ctresync master {CT_RESYNC_POLLS}"))
        );
        assert!(n.contains("[ -x $CTB ] && grep -q '^Sync' $CTC"));
    }

    /// A thawed owner never changes state, so no MASTER notify runs for it: keepalived's notify_master_rx_lower_pri resyncs it, before
    /// the notify script touches the role files (a resync is not a role change).
    #[test]
    fn a_master_that_hears_a_lower_priority_peer_resyncs_without_a_role_change() {
        let k = render_keepalived(&params()).unwrap();
        assert_eq!(
            k.matches("notify_master_rx_lower_pri \"/usr/libexec/patronus/ha-v2-notify rxlower\"")
                .count(),
            2,
            "both instances: {k}"
        );
        let n = render_notify(&params());
        let rx = n
            .find("if [ \"$STATE\" = rxlower ]")
            .expect("rxlower branch");
        assert!(
            rx < n.find("ha-notify.ts").unwrap(),
            "before the role bookkeeping"
        );
        assert!(rx < n.find("ha-state").unwrap());
        assert!(
            n[rx..].contains(&format!(
                "ctresync rxlower {CT_RESYNC_POLLS_THAW} {CT_RESYNC_QUIET_THAW}; else ctready; fi\n  exit 0"
            )),
            "{n}"
        );
        assert!(
            n[rx..].contains("-ge 30 ]"),
            "one resync per thaw: keepalived reports the lower-priority peer several times"
        );
    }

    /// The last line of ha-v2-notify.log is the member's role (the bench and `status` read it): a resync must not write there.
    #[test]
    fn a_resync_does_not_write_into_the_role_log() {
        let n = render_notify(&params());
        let at = n.find("conntrack resync %s").unwrap();
        let line_end = n[at..].find("2>/dev/null").unwrap();
        assert!(
            n[at..at + line_end].contains("ha-ct-resync.log"),
            "{}",
            &n[at..at + line_end]
        );
        assert!(!n[at..at + line_end].contains("ha-v2-notify.log"));
    }

    /// Fault 17, captured (bench runs 22 and 28 of the first capture series, 2 of 41 lost a connection, both had exactly one
    /// established TCP flow whose source port the NAT had changed, 0 of 39 others lost one): while the table is empty a mid-stream
    /// packet of a flow creates a NEW entry (nf_conntrack_tcp_loose=1) with a NEW source port, the far side answers with a reset.
    /// So between the flush and the commit loose mode is off (the packet is INVALID and dropped, TCP resends it after the commit), the
    /// old table keeps forwarding while the peer's table is requested, and loose mode is restored afterwards.
    #[test]
    fn the_flush_to_commit_window_cannot_re_create_a_flow_with_another_nat_port() {
        let n = render_notify(&params());
        let a = n.find("CTB=").unwrap();
        let b = n[a..].find("\n}\n").unwrap() + a + 3;
        let dir = std::env::temp_dir().join(format!("ha-ctres-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls");
        let loose = dir.join("loose");
        std::fs::write(&loose, "1\n").unwrap();
        std::fs::write(dir.join("conf"), "Sync {\n}\n").unwrap();
        let ct = dir.join("conntrackd");
        std::fs::write(
            &ct,
            format!(
                "#!/bin/sh\ncase \"$3$4\" in\n  -snetwork) c=$(cat {d}/recv 2>/dev/null || echo 0); echo \"  $c Pckts recv\";;\n  -n) echo $(( $(cat {d}/recv 2>/dev/null || echo 0) + 5 )) > {d}/recv; echo n >> {l}; [ -e {d}/gate/resyncing ] && echo marker-at-ask >> {l};;\n  -F) echo \"F loose=$(cat {lo})\" >> {l};;\n  -c) echo \"c loose=$(cat {lo})\" >> {l}; echo \"ready-at-commit=$(cat {d}/gate/awake 2>/dev/null)\" >> {l};;\n  *) echo \"$3$4\" >> {l};;\nesac\n",
                d = dir.display(),
                l = log.display(),
                lo = loose.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ct, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(dir.join("gate")).unwrap();
        std::fs::write(dir.join("gate/awake"), "unconfirmed 1 gate peer\n").unwrap(); // the gate of a member that came back says: not yet
        let script = format!("{}\nctresync t 8\n", &n[a..b]);
        let o = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env("PATRONUS_HA_CONNTRACKD", &ct)
            .env("PATRONUS_HA_CONNTRACKD_CONF", dir.join("conf"))
            .env("PATRONUS_HA_TCP_LOOSE", &loose)
            .env("PATRONUS_HA_GATE_CTL", dir.join("gate"))
            .output();
        let ready = std::fs::read_to_string(dir.join("gate/awake")).unwrap_or_default();
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        let after = std::fs::read_to_string(&loose).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(o) = o else { return };
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let l: Vec<&str> = calls.lines().collect();
        assert_eq!(
            l.first(),
            Some(&"n"),
            "ask first, the old table still forwards: {calls}"
        );
        assert!(
            l.contains(&"F loose=0"),
            "flush with loose mode off: {calls}"
        );
        assert!(
            l.contains(&"c loose=0"),
            "commit with loose mode off: {calls}"
        );
        let f = l.iter().position(|x| x.starts_with('F')).unwrap();
        assert_eq!(
            l.get(f + 1),
            Some(&"c loose=0"),
            "commit right after the flush: {calls}"
        );
        assert_eq!(after.trim(), "1", "loose mode restored");
        assert!(
            l.contains(&"marker-at-ask"),
            "a resync that runs says so (the file `resyncing`): {calls}"
        );
        assert!(
            l.contains(&"ready-at-commit=unconfirmed 1 gate peer"),
            "the gate is told nothing before the commit: {calls}"
        );
        assert_eq!(
            ready.split_whitespace().next().unwrap_or(""),
            "confirmed",
            "after the commit the gate may open (awake=confirmed)"
        );
    }

    /// Fault 17, captured on the gate-hold build (bench run 2 of the first loop, 31.7 s): the thawed owner asked the peer for its table, the
    /// answer of the just-thawed conntrackd came after the 0.4 s that a takeover waits, a's cache (the flows of BEFORE the pause) was committed
    /// and its table flushed: the flows that b carried were not in it. A thawed owner whose peer has not answered keeps its table.
    #[test]
    fn a_thawed_owner_that_gets_no_answer_does_not_flush_its_table() {
        let n = render_notify(&params());
        let a = n.find("CTB=").unwrap();
        let b = n[a..].find("\n}\n").unwrap() + a + 3;
        let dir = std::env::temp_dir().join(format!("ha-ctres-mute-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("gate")).unwrap();
        let log = dir.join("calls");
        let loose = dir.join("loose");
        std::fs::write(&loose, "1\n").unwrap();
        std::fs::write(dir.join("conf"), "Sync {\n}\n").unwrap();
        std::fs::write(dir.join("gate/awake"), "unconfirmed 1 gate peer\n").unwrap();
        let ct = dir.join("conntrackd");
        // a peer that never answers: the receive counter stays where it is
        std::fs::write(
            &ct,
            format!(
                "#!/bin/sh\ncase \"$3$4\" in\n  -snetwork) echo \"  7 Pckts recv\";;\n  *) echo \"$3$4\" >> {l};;\nesac\n",
                l = log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ct, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = |label: &str| {
            let _ = std::fs::remove_file(&log);
            let o = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("{}\nctresync {label} 3\n", &n[a..b]))
                .env("PATRONUS_HA_CONNTRACKD", &ct)
                .env("PATRONUS_HA_CONNTRACKD_CONF", dir.join("conf"))
                .env("PATRONUS_HA_TCP_LOOSE", &loose)
                .env("PATRONUS_HA_GATE_CTL", dir.join("gate"))
                .output();
            (o, std::fs::read_to_string(&log).unwrap_or_default())
        };
        let (o, thawed) = run("rxlower");
        let (o2, takeover) = run("master");
        let ready = std::fs::read_to_string(dir.join("gate/awake")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let (Ok(o), Ok(_)) = (o, o2) else { return };
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(
            !thawed.lines().any(|l| l == "-F" || l == "-c"),
            "no answer of a live peer: the table is neither flushed nor replaced: {thawed}"
        );
        assert!(
            takeover.lines().any(|l| l == "-c"),
            "a takeover with a dead peer still commits what the external cache holds: {takeover}"
        );
        assert_eq!(
            ready.split_whitespace().next(),
            Some("confirmed"),
            "the gate is released either way"
        );
    }

    /// Fault 17, captured on the rebased build (run 11, 26.6 s): the bulk of the peer arrives in bursts (4 packets, then 360); a wait that
    /// ended after ONE quiet poll committed the first burst. A thawed owner takes the bulk as complete only after several quiet polls.
    #[test]
    fn a_thawed_owner_does_not_commit_the_first_burst_of_the_peers_bulk() {
        let n = render_notify(&params());
        let a = n.find("CTB=").unwrap();
        let b = n[a..].find("\n}\n").unwrap() + a + 3;
        let dir = std::env::temp_dir().join(format!("ha-ctres-burst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("gate")).unwrap();
        let log = dir.join("calls");
        let loose = dir.join("loose");
        std::fs::write(&loose, "1\n").unwrap();
        std::fs::write(dir.join("recv"), "100\n").unwrap();
        std::fs::write(dir.join("conf"), "Sync {\n}\n").unwrap();
        let ct = dir.join("conntrackd");
        // -n: 4 packets now, 60 more 0.25 s later (5 polls of 50 ms)
        std::fs::write(
            &ct,
            format!(
                "#!/bin/sh\ncase \"$3$4\" in\n  -snetwork) echo \"  $(cat {d}/recv) Pckts recv\";;\n  -n) echo 104 > {d}/recv; (sleep 0.25; echo 164 > {d}/recv; echo second-burst >> {l}) >/dev/null 2>&1 &;;\n  *) echo \"$3$4\" >> {l};;\nesac\n",
                d = dir.display(),
                l = log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ct, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = |quiet: u32| {
            let _ = std::fs::remove_file(&log);
            std::fs::write(dir.join("recv"), "100\n").unwrap();
            let o = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("{}\nctresync rxlower 60 {quiet}\n", &n[a..b]))
                .env("PATRONUS_HA_CONNTRACKD", &ct)
                .env("PATRONUS_HA_CONNTRACKD_CONF", dir.join("conf"))
                .env("PATRONUS_HA_TCP_LOOSE", &loose)
                .env("PATRONUS_HA_GATE_CTL", dir.join("gate"))
                .output();
            std::thread::sleep(std::time::Duration::from_millis(400));
            (o, std::fs::read_to_string(&log).unwrap_or_default())
        };
        let (o, patient) = run(CT_RESYNC_QUIET_THAW);
        let (o2, hasty) = run(1);
        let _ = std::fs::remove_dir_all(&dir);
        let (Ok(_), Ok(_)) = (o, o2) else { return };
        let pos = |c: &str, w: &str| c.lines().position(|l| l == w);
        assert!(
            pos(&patient, "second-burst") < pos(&patient, "-F"),
            "the flush comes after the whole bulk: {patient}"
        );
        assert!(
            pos(&hasty, "-F") < pos(&hasty, "second-burst"),
            "(control) one quiet poll commits the first burst: {hasty}"
        );
    }

    /// The end of the bulk is a real signal (fault 17): the peer tells how many entries its internal cache holds (gate message, file
    /// `peer-ctn`); a thawed owner commits only when that many entries were created or updated in its external cache. 4 of 64 entries
    /// (the first burst) is not the end; an incomplete bulk after the bound keeps the table.
    #[test]
    fn a_thawed_owner_commits_when_the_peers_entry_count_has_arrived() {
        let n = render_notify(&params());
        let a = n.find("CTB=").unwrap();
        let b = n[a..].find("\n}\n").unwrap() + a + 3;
        let dir = std::env::temp_dir().join(format!("ha-ctres-count-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("gate")).unwrap();
        let log = dir.join("calls");
        let loose = dir.join("loose");
        std::fs::write(&loose, "1\n").unwrap();
        std::fs::write(dir.join("conf"), "Sync {\n}\n").unwrap();
        let ct = dir.join("conntrackd");
        // -n: 4 entries now, `more` entries 0.3 s later; -s cache shows the external cache counters
        std::fs::write(
            &ct,
            format!(
                "#!/bin/sh\ncase \"$3$4\" in\n  -snetwork) echo \"  $(cat {d}/recv) Pckts recv\";;\n  -scache) printf 'cache:internal\\tactive objects:\\t 1\\ncache:external\\tactive objects:\\t 9\\n\\tcreation OK/failed:\\t %s/ 0\\n\\tupdate OK/failed:\\t 3/ 0\\n' $(cat {d}/ext);;\n  -n) echo 104 > {d}/recv; echo 1004 > {d}/ext; (sleep 0.3; echo 164 > {d}/recv; echo 1064 > {d}/ext; echo second-burst >> {l}) >/dev/null 2>&1 &;;\n  *) echo \"$3$4\" >> {l};;\nesac\n",
                d = dir.display(),
                l = log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ct, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = |peer_n: &str| {
            let _ = std::fs::remove_file(&log);
            std::fs::write(dir.join("recv"), "100\n").unwrap();
            std::fs::write(dir.join("ext"), "1000\n").unwrap();
            std::fs::write(dir.join("gate/peer-ctn"), format!("{peer_n} 1\n")).unwrap();
            std::fs::write(dir.join("gate/awake"), "unconfirmed 1 gate peer\n").unwrap();
            let o = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "{}\nctresync rxlower 40 {}\n",
                    &n[a..b],
                    CT_RESYNC_QUIET_THAW
                ))
                .env("PATRONUS_HA_CONNTRACKD", &ct)
                .env("PATRONUS_HA_CONNTRACKD_CONF", dir.join("conf"))
                .env("PATRONUS_HA_TCP_LOOSE", &loose)
                .env("PATRONUS_HA_GATE_CTL", dir.join("gate"))
                .output();
            std::thread::sleep(std::time::Duration::from_millis(400));
            (
                o,
                std::fs::read_to_string(&log).unwrap_or_default(),
                std::fs::read_to_string(dir.join("gate/awake")).unwrap_or_default(),
            )
        };
        // the peer holds 67 entries (4 + 60 new + 3 updated ones that the stub counts as already there)
        let (o, whole, awake) = run("64");
        let (o2, partial, awake2) = run("500");
        let _ = std::fs::remove_dir_all(&dir);
        let (Ok(_), Ok(_)) = (o, o2) else { return };
        let pos = |c: &str, w: &str| c.lines().position(|l| l == w);
        assert!(
            pos(&whole, "second-burst").is_some()
                && pos(&whole, "second-burst") < pos(&whole, "-F"),
            "commit after the whole bulk: {whole}"
        );
        assert_eq!(awake.split_whitespace().next(), Some("confirmed"));
        assert!(
            !partial.lines().any(|l| l == "-F" || l == "-c"),
            "an incomplete bulk is never committed: {partial}"
        );
        assert_eq!(
            awake2.split_whitespace().next().unwrap_or(""),
            "confirmed",
            "the wait is bounded, the member is released"
        );
    }

    #[test]
    fn the_notify_script_is_valid_shell() {
        let f = std::env::temp_dir().join(format!("ha-notify-{}.sh", std::process::id()));
        std::fs::write(&f, render_notify(&params())).unwrap();
        let o = std::process::Command::new("sh").arg("-n").arg(&f).output();
        let _ = std::fs::remove_file(&f);
        if let Ok(o) = o {
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
    }

    #[test]
    fn a_held_member_is_in_fault_through_a_weightless_tracked_file() {
        let c = render_keepalived(&params()).unwrap();
        // weight 0: keepalived ignores a weighted tracked file for an instance of a sync group
        assert!(
            c.contains(&format!(
                "track_file patronus_hold {{\n    file {HOLD_FILE}\n    weight 0\n}}"
            )),
            "{c}"
        );
        assert_eq!(
            c.matches("    track_file {\n        patronus_hold\n    }")
                .count(),
            2,
            "both instances: {c}"
        );
    }

    #[test]
    fn the_notify_script_waits_for_an_unconfirmed_member_and_follows_the_real_role() {
        let n = render_notify(&params());
        assert!(
            n.contains("awake-settled") && n.contains("unconfirmed-lost-role"),
            "{n}"
        );
        assert!(n.contains("setowner 1") && n.contains("setowner 0"), "{n}");
        // the wait comes before any conntrack, WAN or gate action of the MASTER run
        let wait = n.find("awake-settled").unwrap();
        assert!(wait < n.find("ctresync master").unwrap());
        assert!(wait < n.find("GATE=").unwrap());
    }

    #[test]
    fn a_backup_promoted_by_its_own_timer_during_a_freeze_is_still_held() {
        // the role before the freeze decides, not the flag after it (the notify script sets it to 1 when keepalived promotes the member)
        assert!(pause_needs_hold(false, false));
        assert!(!pause_needs_hold(true, false));
        assert!(!pause_needs_hold(false, true));
    }

    #[test]
    fn a_tick_that_comes_much_later_than_planned_is_a_pause() {
        let t0 = std::time::Instant::now();
        let ms = |n| std::time::Duration::from_millis(n);
        let mut w = PauseWatch::new(t0);
        assert!(w.tick(t0 + ms(52), 50).is_none(), "a normal tick");
        assert!(
            w.tick(t0 + ms(52 + 95), 50).is_none(),
            "a slow tick is not a pause"
        );
        let g = w.tick(t0 + ms(52 + 95 + 410), 50).expect("0.41 s frozen");
        assert_eq!(g.as_millis(), 410);
        let g = w
            .tick(t0 + ms(52 + 95 + 410 + 200), 50)
            .expect("a 0.2 s freeze (keepalived's master-down timer can fire after it)");
        assert_eq!(g.as_millis(), 200);
        assert!(
            w.tick(t0 + ms(52 + 95 + 410 + 200 + 50), 50).is_none(),
            "back to normal"
        );
    }

    #[test]
    fn router_address_is_fe80_1() {
        assert!(is_router_address(&"fe80::1".parse().unwrap()));
        assert!(!is_router_address(&"fe80::2".parse().unwrap()));
    }
}
