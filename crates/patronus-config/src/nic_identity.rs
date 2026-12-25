//! Stable NIC identity: kernel device names that stay put when the hardware path changes.
//!
//! Every stored reference to a port in Patronus is a kernel device NAME: interface roles,
//! addresses, DHCP server and RA settings, VPN binds, routes and gateways, firewall and NAT
//! rules, bond and bridge members, VLAN and PPPoE parents, segmentation, Wi-Fi. Device names
//! are not stable: the same disk booted with its NICs on other PCI slots (a VM moved to another
//! hypervisor, a card moved to another slot, a firmware or naming-policy change) gets `enp0s3`
//! where yesterday it had `ens18`, and every one of those references then points at nothing,
//! or worse, at the wrong cable.
//!
//! Patronus therefore keeps the NAMES stable instead of rewriting the references:
//!
//! * each name is **pinned** to the NIC's permanent hardware MAC (`ETHTOOL_GPERMADDR`, never a
//!   spoofed or bond-inherited address) plus the bus position it had (`nic_pins`, NON_CONFIG);
//! * at boot, before any network configuration ([`plan_restore`] + [`execute`], run by
//!   `patronus nic-identity restore --boot` ahead of `patronus-firewall`), every pinned NIC that
//!   came up under another name gets its pinned name back. Swaps and longer cycles go through
//!   temporary names; the whole set is one transaction that is rolled back on any failure;
//! * nothing is guessed: a missing NIC, a MAC two NICs share (and the bus position cannot tell
//!   apart), two pins on one NIC, a name held by a virtual device or by a pinned NIC that cannot
//!   move are left exactly as they are and reported. A NIC nobody pinned that sits on a pinned
//!   name is renamed aside (`pxparkN`) so the pinned NIC can have its name; it carries no
//!   configuration afterwards;
//! * `patronus apply` and the web UI never rename anything. They [`check`] the live state: a
//!   configured name carried by a NIC that is pinned somewhere else (a restore that failed) is
//!   **misassigned**, and `patronus apply` then refuses to configure the box and loads a lockdown
//!   ruleset that only allows management on verified ports;
//! * pins are recorded when a role is assigned (web/API), on demand (re-pin after a card swap)
//!   and learned for present NICs whose name and MAC nobody pinned yet, but only while every
//!   name the configuration expects on a NIC is present ([`learn_candidates`]): an upgraded
//!   installation that already lost its names is never "learned" in the wrong state.
//!
//! Everything here is pure (plain data in, plain data out) except the store accessors; the
//! kernel side (sysfs, the ethtool ioctl, `ip link`) is `patronus_network::nic_names`.

use crate::db::PoolWriteExt as _;
use crate::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

/// Names given to an unpinned NIC that was moved off a pinned name.
pub const PARK_PREFIX: &str = "pxpark";
/// Names used for one step during a restore (a swap needs a free name).
pub const TMP_PREFIX: &str = "pxtmp";
/// `nic_identity_state` key of the last boot report.
const BOOT_REPORT_KEY: &str = "boot_report";
/// Linux IFNAMSIZ - 1.
const IFNAME_MAX: usize = 15;

/// A NIC as the kernel reports it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicObservation {
    pub name: String,
    #[serde(default)]
    pub ifindex: u32,
    /// Permanent (burned-in) MAC, lower-case colon form. `None` when the driver exposes none.
    pub hw_mac: Option<String>,
    /// `pci:0000:02:00.0`, `usb:1-2:1.0@pci:0000:00:14.0`, ... `None` for virtual devices.
    pub bus_hint: Option<String>,
    /// Backed by hardware (a `device` link in sysfs). Bonds, VLANs, bridges and tunnels are not.
    pub physical: bool,
    /// Administratively up (IFF_UP).
    #[serde(default)]
    pub up: bool,
}

/// A device name pinned to a NIC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub name: String,
    pub hw_mac: String,
    pub bus_hint: Option<String>,
    /// `learned` (boot / apply), `assigned` (role set in the UI or API), `manual` (re-pin).
    pub source: String,
    pub recorded_at: i64,
}

/// What the configuration expects to exist, by device name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigNames {
    /// device -> role (`wan`, `lan`, `optN`, ...)
    pub roles: BTreeMap<String, String>,
    /// Names the configuration uses for a port: interface rows, VLAN / PPPoE parents, bond and
    /// bridge members (and the role names).
    pub used: BTreeSet<String>,
    /// Names Patronus itself creates (VLANs, bonds, bridges, PPPoE, overlays, WireGuard): they
    /// do not exist before the interfaces phase and have no hardware identity.
    pub virtual_names: BTreeSet<String>,
}

impl ConfigNames {
    /// Names that must be a NIC (used, not created by Patronus).
    pub fn nic_names(&self) -> BTreeSet<&str> {
        self.used
            .iter()
            .chain(self.roles.keys())
            .filter(|n| !self.virtual_names.contains(*n))
            .map(String::as_str)
            .collect()
    }
    fn role(&self, name: &str) -> Option<String> {
        self.roles.get(name).cloned()
    }
    fn label(&self, name: &str) -> String {
        match self.roles.get(name) {
            Some(r) => format!("{} ({name})", r.to_uppercase()),
            None => name.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenameWhy {
    /// A pinned NIC gets its pinned name back.
    Restore,
    /// An unpinned NIC moves off a pinned name.
    Park,
}

/// One kernel rename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRename {
    pub ifindex: u32,
    pub from: String,
    pub to: String,
    pub hw_mac: Option<String>,
    pub why: RenameWhy,
    pub role: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NicWarningKind {
    /// The pinned NIC is not present.
    Missing,
    /// Several present NICs carry the pinned MAC and the bus position does not single one out.
    Ambiguous,
    /// Two pins resolve to the same NIC.
    DuplicatePin,
    /// The pinned NIC is absent and another, unknown NIC now carries the name (replaced card?):
    /// the name keeps its configuration, as before NIC identity existed.
    MacMismatch,
    /// A restore rename was not done (its name is held by something that cannot move).
    Blocked,
    /// An unpinned NIC was renamed off a pinned name.
    Parked,
    /// A name the configuration expects on a NIC is absent and was never pinned.
    NoIdentity,
    /// New identities were not recorded because the configured names do not match the NICs.
    LearnHeld,
    /// A configured name is carried by a NIC pinned to another name (failed restore): unsafe.
    Misassigned,
    /// A pinned NIC is present under another name (restore pending or failed).
    Moved,
    /// The kernel refused a rename; everything was put back.
    RestoreFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicWarning {
    pub kind: NicWarningKind,
    /// Device name the warning is about (the pinned / configured name).
    pub interface: String,
    pub role: Option<String>,
    pub message: String,
}

/// What a restore would do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlan {
    pub renames: Vec<LinkRename>,
    pub warnings: Vec<NicWarning>,
}

/// What the boot-time restore did; kept in `nic_identity_state` for the Interfaces page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootReport {
    pub checked_at: i64,
    /// Ran from the boot unit (allowed to take links down).
    pub boot: bool,
    /// Renames that are in effect now.
    pub renames: Vec<LinkRename>,
    /// Pins recorded by this run.
    pub learned: Vec<Pin>,
    pub warnings: Vec<NicWarning>,
    /// Set when the renames failed (and were rolled back when `rolled_back`).
    pub error: Option<String>,
    pub rolled_back: bool,
}

impl BootReport {
    /// One human line per rename, learned pin, warning and error, for the console and logs.
    pub fn lines(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .renames
            .iter()
            .map(|r| match r.why {
                RenameWhy::Restore => format!(
                    "NIC identity: {} came up as {}; renamed back to {} (permanent MAC {})",
                    r.role
                        .as_deref()
                        .map(|x| format!("{} port", x.to_uppercase()))
                        .unwrap_or_else(|| format!("port {}", r.to)),
                    r.from,
                    r.to,
                    r.hw_mac.as_deref().unwrap_or("?")
                ),
                RenameWhy::Park => format!(
                    "NIC identity: unrecognised NIC (MAC {}) moved from {} to {} so the pinned NIC can have {}; it carries no configuration",
                    r.hw_mac.as_deref().unwrap_or("unknown"),
                    r.from,
                    r.to,
                    r.from
                ),
            })
            .collect();
        v.extend(self.learned.iter().map(|p| {
            format!(
                "NIC identity: recorded {} = permanent MAC {}{}",
                p.name,
                p.hw_mac,
                p.bus_hint
                    .as_deref()
                    .map(|b| format!(" at {b}"))
                    .unwrap_or_default()
            )
        }));
        v.extend(
            self.warnings
                .iter()
                .filter(|w| w.kind != NicWarningKind::Parked)
                .map(|w| w.message.clone()),
        );
        if let Some(e) = &self.error {
            v.push(format!(
                "NIC identity: renaming failed: {e}; {}",
                if self.rolled_back {
                    "every NIC keeps the name it came up with"
                } else {
                    "the rollback failed too, NIC names are as listed by `ip link`"
                }
            ));
        }
        v
    }
}

/// Lower-case colon MAC, or `None` for anything else (including all-zero and broadcast).
pub fn normalize_mac(s: &str) -> Option<String> {
    let b: Vec<&str> = s.trim().split([':', '-']).collect();
    if b.len() != 6
        || !b
            .iter()
            .all(|o| o.len() == 2 && o.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    let m = b.join(":").to_ascii_lowercase();
    (m != "00:00:00:00:00:00" && m != "ff:ff:ff:ff:ff:ff").then_some(m)
}

/// A name the kernel accepts (and that is not one of our scratch names).
pub fn valid_pin_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= IFNAME_MAX
        && n != "."
        && n != ".."
        && !n.starts_with(PARK_PREFIX)
        && !n.starts_with(TMP_PREFIX)
        && n.bytes()
            .all(|c| c.is_ascii_graphic() && c != b'/' && c != b':')
}

enum Res<'a> {
    Dev(&'a NicObservation),
    Missing,
    Ambiguous(Vec<&'a NicObservation>),
}

fn resolve<'a>(pin: &Pin, observed: &'a [NicObservation]) -> Res<'a> {
    let mut c: Vec<&NicObservation> = observed
        .iter()
        .filter(|o| o.physical && o.hw_mac.as_deref() == Some(pin.hw_mac.as_str()))
        .collect();
    if c.len() > 1 {
        if let Some(b) = pin.bus_hint.as_deref() {
            let n: Vec<_> = c
                .iter()
                .copied()
                .filter(|o| o.bus_hint.as_deref() == Some(b))
                .collect();
            if n.len() == 1 {
                c = n;
            }
        }
    }
    match c.len() {
        0 => Res::Missing,
        1 => Res::Dev(c[0]),
        _ => Res::Ambiguous(c),
    }
}

fn warn(kind: NicWarningKind, names: &ConfigNames, iface: &str, message: String) -> NicWarning {
    NicWarning {
        kind,
        interface: iface.to_string(),
        role: names.role(iface),
        message: format!("NIC identity: {message}"),
    }
}

/// Warnings about the pins themselves (missing, ambiguous, duplicate, replaced card), shared by
/// [`plan_restore`] and [`check`]. Returns the pins that resolve to exactly one NIC.
fn resolve_all<'a>(
    pins: &'a [Pin],
    observed: &'a [NicObservation],
    names: &ConfigNames,
    w: &mut Vec<NicWarning>,
) -> Vec<(&'a Pin, &'a NicObservation)> {
    let obs = |n: &str| observed.iter().find(|o| o.name == n);
    let resolved: Vec<(&Pin, Res)> = pins.iter().map(|p| (p, resolve(p, observed))).collect();
    let mut claims: HashMap<u32, Vec<&str>> = HashMap::new();
    for (p, r) in &resolved {
        if let Res::Dev(d) = r {
            claims.entry(d.ifindex).or_default().push(&p.name);
        }
    }
    let mut ok = Vec::new();
    for (p, r) in resolved {
        let label = names.label(&p.name);
        match r {
            Res::Dev(d) if claims[&d.ifindex].len() > 1 => w.push(warn(
                NicWarningKind::DuplicatePin,
                names,
                &p.name,
                format!(
                    "{label}: the NIC {} (MAC {}) is pinned to several names ({}); not guessing which, nothing renamed",
                    d.name,
                    p.hw_mac,
                    claims[&d.ifindex].join(", ")
                ),
            )),
            Res::Dev(d) => ok.push((p, d)),
            Res::Missing => match obs(&p.name).filter(|o| o.physical) {
                Some(o) => w.push(warn(
                    NicWarningKind::MacMismatch,
                    names,
                    &p.name,
                    format!(
                        "{label} is pinned to MAC {}, which is not present; {} is now a different NIC (MAC {}) and keeps the configuration of {}. \
                         If the card was replaced, re-pin {} on the Interfaces page",
                        p.hw_mac,
                        p.name,
                        o.hw_mac.as_deref().unwrap_or("unknown"),
                        p.name,
                        p.name
                    ),
                )),
                None => w.push(warn(
                    NicWarningKind::Missing,
                    names,
                    &p.name,
                    format!(
                        "{label} is pinned to MAC {}{}, which is not present; nothing was changed",
                        p.hw_mac,
                        p.bus_hint
                            .as_deref()
                            .map(|b| format!(" (last at {b})"))
                            .unwrap_or_default()
                    ),
                )),
            },
            Res::Ambiguous(v) => w.push(warn(
                NicWarningKind::Ambiguous,
                names,
                &p.name,
                format!(
                    "{label} is pinned to MAC {}, which {} NICs share ({}) and the bus position does not tell apart; not guessing, nothing renamed",
                    p.hw_mac,
                    v.len(),
                    v.iter().map(|o| o.name.as_str()).collect::<Vec<_>>().join(", ")
                ),
            )),
        }
    }
    ok
}

fn no_identity(
    pins: &[Pin],
    observed: &[NicObservation],
    names: &ConfigNames,
    w: &mut Vec<NicWarning>,
) {
    for n in names.nic_names() {
        if pins.iter().any(|p| p.name == n) || observed.iter().any(|o| o.name == n) {
            continue;
        }
        w.push(warn(
            NicWarningKind::NoIdentity,
            names,
            n,
            format!(
                "{} is configured but no NIC has that name, and no hardware identity was recorded for it; \
                 it cannot be recovered automatically (assign the port again on the Interfaces page)",
                names.label(n)
            ),
        ));
    }
}

/// Decide which kernel renames give every pinned NIC its pinned name back. Pure.
///
/// A rename happens only when its target name is free afterwards: free now, held by a NIC that
/// itself moves (swaps and cycles), or held by an unpinned NIC (which is parked under
/// [`PARK_PREFIX`]). Anything else blocks it, and a blocked rename blocks every rename that
/// needed its NIC to move away (computed to a fixpoint, so the plan never puts two NICs on one
/// name).
pub fn plan_restore(pins: &[Pin], observed: &[NicObservation], names: &ConfigNames) -> RestorePlan {
    let mut p = RestorePlan::default();
    let ok = resolve_all(pins, observed, names, &mut p.warnings);
    let pinned_macs: HashSet<&str> = pins.iter().map(|p| p.hw_mac.as_str()).collect();
    let moves: Vec<(&Pin, &NicObservation)> =
        ok.into_iter().filter(|(p, d)| d.name != p.name).collect();
    let mut active = vec![true; moves.len()];
    let mut why: Vec<Option<String>> = vec![None; moves.len()];
    let mut parks: BTreeMap<u32, &NicObservation>;
    loop {
        parks = BTreeMap::new();
        let moving: HashSet<u32> = moves
            .iter()
            .zip(&active)
            .filter(|(_, a)| **a)
            .map(|((_, d), _)| d.ifindex)
            .collect();
        let mut changed = false;
        for (i, (pin, _)) in moves.iter().enumerate() {
            if !active[i] {
                continue;
            }
            let Some(o) = observed.iter().find(|o| o.name == pin.name) else {
                continue;
            };
            if moving.contains(&o.ifindex) {
                continue;
            }
            let unpinned = o.hw_mac.as_deref().is_none_or(|m| !pinned_macs.contains(m));
            if o.physical && unpinned {
                parks.insert(o.ifindex, o);
                continue;
            }
            active[i] = false;
            changed = true;
            why[i] = Some(if !o.physical {
                format!("{} is a virtual device", pin.name)
            } else {
                format!(
                    "{} is held by the NIC with MAC {}, which stays where it is",
                    pin.name,
                    o.hw_mac.as_deref().unwrap_or("unknown")
                )
            });
        }
        if !changed {
            break;
        }
    }
    for (i, (pin, d)) in moves.iter().enumerate() {
        if active[i] {
            p.renames.push(LinkRename {
                ifindex: d.ifindex,
                from: d.name.clone(),
                to: pin.name.clone(),
                hw_mac: Some(pin.hw_mac.clone()),
                why: RenameWhy::Restore,
                role: names.role(&pin.name),
            });
        } else {
            p.warnings.push(warn(
                NicWarningKind::Blocked,
                names,
                &pin.name,
                format!(
                    "{} (MAC {}) came up as {} but was not renamed back: {}",
                    names.label(&pin.name),
                    pin.hw_mac,
                    d.name,
                    why[i].as_deref().unwrap_or("blocked")
                ),
            ));
        }
    }
    let mut taken: HashSet<String> = observed.iter().map(|o| o.name.clone()).collect();
    taken.extend(pins.iter().map(|p| p.name.clone()));
    let mut n = 0;
    for o in parks.values() {
        let to = loop {
            let c = format!("{PARK_PREFIX}{n}");
            n += 1;
            if !taken.contains(&c) {
                break c;
            }
        };
        taken.insert(to.clone());
        p.warnings.push(warn(
            NicWarningKind::Parked,
            names,
            &o.name,
            format!(
                "an unrecognised NIC (MAC {}) was on {}, which is pinned to another NIC; renamed to {} with no configuration",
                o.hw_mac.as_deref().unwrap_or("unknown"),
                o.name,
                to
            ),
        ));
        p.renames.push(LinkRename {
            ifindex: o.ifindex,
            from: o.name.clone(),
            to,
            hw_mac: o.hw_mac.clone(),
            why: RenameWhy::Park,
            role: None,
        });
    }
    no_identity(pins, observed, names, &mut p.warnings);
    p
}

/// Result of [`check`]: the live state as the configuration would see it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub warnings: Vec<NicWarning>,
    /// Configured names carried by a NIC that belongs elsewhere: configuring them would put the
    /// settings of one port on another cable.
    pub misassigned: Vec<String>,
    /// Configured names whose NIC is the pinned one.
    pub verified: Vec<String>,
}

/// Compare pins, configuration and the kernel without changing anything (apply, web). Pure.
pub fn check(pins: &[Pin], observed: &[NicObservation], names: &ConfigNames) -> Check {
    let mut c = Check::default();
    let ok = resolve_all(pins, observed, names, &mut c.warnings);
    let used: BTreeSet<&str> = names.nic_names();
    let pin_of_mac: HashMap<&str, &str> = pins
        .iter()
        .map(|p| (p.hw_mac.as_str(), p.name.as_str()))
        .collect();
    for (p, d) in &ok {
        if d.name == p.name {
            if used.contains(p.name.as_str()) {
                c.verified.push(p.name.clone());
            }
            continue;
        }
        c.warnings.push(warn(
            NicWarningKind::Moved,
            names,
            &p.name,
            format!(
                "the NIC pinned as {} (MAC {}) is present as {}; it gets its name back at the next boot",
                names.label(&p.name),
                p.hw_mac,
                d.name
            ),
        ));
    }
    // a configured name on a NIC that is pinned to (or whose pinned NIC is) somewhere else
    for n in &used {
        let Some(o) = observed.iter().find(|o| o.name == *n && o.physical) else {
            continue;
        };
        let own_pin = pins.iter().find(|p| p.name == *n);
        if own_pin.is_some_and(|p| o.hw_mac.as_deref() == Some(p.hw_mac.as_str())) {
            continue;
        }
        let belongs_to = o
            .hw_mac
            .as_deref()
            .and_then(|m| pin_of_mac.get(m))
            .filter(|other| *other != n);
        let own_elsewhere = own_pin.and_then(|p| {
            ok.iter()
                .find(|(q, d)| q.name == p.name && d.name != *n)
                .map(|(_, d)| d.name.as_str())
        });
        if belongs_to.is_none() && own_elsewhere.is_none() {
            continue;
        }
        c.misassigned.push(n.to_string());
        c.warnings.push(warn(
            NicWarningKind::Misassigned,
            names,
            n,
            format!(
                "{} is carried by the NIC with MAC {}{}{}; configuring it would put its settings on the wrong cable, \
                 so Patronus refuses to apply the configuration (reboot, or see `patronus nic-identity status`)",
                names.label(n),
                o.hw_mac.as_deref().unwrap_or("unknown"),
                belongs_to
                    .map(|b| format!(", which is pinned as {b}"))
                    .unwrap_or_default(),
                own_elsewhere
                    .map(|e| format!(", while its own NIC is present as {e}"))
                    .unwrap_or_default()
            ),
        ));
    }
    no_identity(pins, observed, names, &mut c.warnings);
    c
}

/// Pins to record for NICs nobody pinned yet. Pure.
///
/// Only while it is safe: every name the configuration expects on a NIC and that has no pin
/// must be present now. Otherwise (an upgraded installation that already came up with other
/// names) nothing is learned, and the returned warning says why. Learned are physical NICs with
/// a permanent MAC no other present NIC shares, whose name and MAC are both unpinned.
pub fn learn_candidates(
    pins: &[Pin],
    observed: &[NicObservation],
    names: &ConfigNames,
    now: i64,
) -> (Vec<Pin>, Option<NicWarning>) {
    let pinned_name = |n: &str| pins.iter().any(|p| p.name == n);
    let absent: Vec<&str> = names
        .nic_names()
        .into_iter()
        .filter(|n| !pinned_name(n) && !observed.iter().any(|o| o.name == *n))
        .collect();
    if !absent.is_empty() {
        return (
            Vec::new(),
            Some(NicWarning {
                kind: NicWarningKind::LearnHeld,
                interface: absent[0].to_string(),
                role: names.role(absent[0]),
                message: format!(
                    "NIC identity: not recording NIC identities: configured port(s) {} are not present, so the \
                     present NICs may not be the ones the configuration was written for",
                    absent.join(", ")
                ),
            }),
        );
    }
    let mut count: HashMap<&str, usize> = HashMap::new();
    for o in observed.iter().filter(|o| o.physical) {
        if let Some(m) = o.hw_mac.as_deref() {
            *count.entry(m).or_default() += 1;
        }
    }
    let v = observed
        .iter()
        .filter(|o| o.physical && valid_pin_name(&o.name) && !pinned_name(&o.name))
        .filter_map(|o| {
            let m = o.hw_mac.as_deref()?;
            (count[m] == 1 && !pins.iter().any(|p| p.hw_mac == m)).then(|| Pin {
                name: o.name.clone(),
                hw_mac: m.to_string(),
                bus_hint: o.bus_hint.clone(),
                source: "learned".into(),
                recorded_at: now,
            })
        })
        .collect();
    (v, None)
}

// ---------------------------------------------------------------------------
// executing a plan (the kernel side is a trait, so failures are testable)
// ---------------------------------------------------------------------------

/// Link operations a restore needs. The real one is `patronus_network::nic_names::IpLink`.
pub trait LinkOps {
    fn set_up(&mut self, name: &str, up: bool) -> std::result::Result<(), String>;
    fn rename(&mut self, from: &str, to: &str) -> std::result::Result<(), String>;
}

/// Outcome of [`execute`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutcome {
    /// Renames now in effect.
    pub done: Vec<LinkRename>,
    pub error: Option<String>,
    /// After an error: every NIC is back on the name it came up with.
    pub rolled_back: bool,
}

/// Carry out `renames` as one transaction: links that are up are taken down first (only when
/// `allow_down`, i.e. at boot before any network configuration; otherwise nothing is done),
/// every NIC goes to a temporary name, then to its final name, and links that were up come up
/// again. Any failure puts every NIC back on its original name.
pub fn execute(
    renames: &[LinkRename],
    observed: &[NicObservation],
    ops: &mut dyn LinkOps,
    allow_down: bool,
) -> ExecOutcome {
    let mut out = ExecOutcome::default();
    if renames.is_empty() {
        return out;
    }
    let orig: Vec<String> = renames.iter().map(|r| r.from.clone()).collect();
    let was_up: Vec<bool> = renames
        .iter()
        .map(|r| observed.iter().any(|o| o.ifindex == r.ifindex && o.up))
        .collect();
    if was_up.iter().any(|u| *u) && !allow_down {
        out.error = Some(format!(
            "{} up; renaming a link needs it down, which only the boot pass does",
            renames
                .iter()
                .zip(&was_up)
                .filter(|(_, u)| **u)
                .map(|(r, _)| r.from.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        out.rolled_back = true;
        return out;
    }
    let mut taken: HashSet<String> = observed.iter().map(|o| o.name.clone()).collect();
    taken.extend(renames.iter().map(|r| r.to.clone()));
    let mut fresh = {
        let mut n = 0usize;
        move |taken: &mut HashSet<String>| loop {
            let c = format!("{TMP_PREFIX}{n}");
            n += 1;
            if taken.insert(c.clone()) {
                break c;
            }
        }
    };
    let mut cur = orig.clone();
    let mut downed: Vec<usize> = Vec::new();
    let mut fail: Option<String> = None;
    for (i, up) in was_up.iter().enumerate() {
        if *up {
            match ops.set_up(&cur[i], false) {
                Ok(()) => downed.push(i),
                Err(e) => {
                    fail = Some(format!("{} down: {e}", cur[i]));
                    break;
                }
            }
        }
    }
    if fail.is_none() {
        'steps: for final_step in [false, true] {
            for (i, r) in renames.iter().enumerate() {
                let to = if final_step {
                    r.to.clone()
                } else {
                    fresh(&mut taken)
                };
                if let Err(e) = ops.rename(&cur[i], &to) {
                    fail = Some(format!("{} -> {to}: {e}", cur[i]));
                    break 'steps;
                }
                cur[i] = to;
            }
        }
    }
    if let Some(e) = fail {
        // put everything back: through fresh names, so a half-done swap cannot collide
        let mut ok = true;
        for final_step in [false, true] {
            for i in 0..renames.len() {
                if cur[i] == orig[i] {
                    continue;
                }
                let to = if final_step {
                    orig[i].clone()
                } else {
                    fresh(&mut taken)
                };
                match ops.rename(&cur[i], &to) {
                    Ok(()) => cur[i] = to,
                    Err(_) => ok = false,
                }
            }
        }
        for i in downed {
            if ops.set_up(&cur[i], true).is_err() {
                ok = false;
            }
        }
        out.error = Some(e);
        out.rolled_back = ok && cur == orig;
        return out;
    }
    let mut up_err = Vec::new();
    for i in downed {
        if let Err(e) = ops.set_up(&cur[i], true) {
            up_err.push(format!("{} up: {e}", cur[i]));
        }
    }
    out.done = renames.to_vec();
    if !up_err.is_empty() {
        out.error = Some(up_err.join("; "));
    }
    out
}

// ---------------------------------------------------------------------------
// reading sysfs (the ethtool ioctl lives in patronus-network)
// ---------------------------------------------------------------------------

/// PCI-address-shaped path component (`0000:02:00.0`).
fn is_pci_addr(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
}

/// Bus hint from the resolved `device` link of a NIC: `pci:<addr>` for a PCI function, else
/// `<subsystem>:<leaf>` plus the PCI controller it hangs below (virtio, USB).
pub fn bus_hint_from_path(real: &Path, subsystem: Option<&str>) -> Option<String> {
    let comps: Vec<String> = real
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(String::from))
        .collect();
    let leaf = comps.last()?;
    let last_pci = comps.iter().rposition(|c| is_pci_addr(c));
    match last_pci {
        Some(i) if i + 1 == comps.len() => Some(format!("pci:{}", comps[i])),
        Some(i) => Some(format!(
            "{}:{leaf}@pci:{}",
            subsystem.unwrap_or("dev"),
            comps[i]
        )),
        None => Some(format!("{}:{leaf}", subsystem.unwrap_or("dev"))),
    }
}

/// Observe the NICs under `sys_net` (normally `/sys/class/net`). `perm` returns a device's
/// permanent MAC (the ethtool ioctl on a live system).
pub fn observe_from(
    sys_net: &Path,
    perm: &dyn Fn(&str, &Path) -> Option<String>,
) -> Vec<NicObservation> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(sys_net) else {
        return v;
    };
    let read = |p: &Path| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let dir = e.path();
        let dev = dir.join("device");
        let physical = dev.exists();
        let ifindex = read(&dir.join("ifindex"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let up = read(&dir.join("flags"))
            .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .is_some_and(|f| f & 1 == 1);
        let (hw_mac, bus_hint) = if physical {
            let real = std::fs::canonicalize(&dev).unwrap_or_else(|_| dev.clone());
            let sub = std::fs::read_link(dev.join("subsystem"))
                .ok()
                .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()));
            (perm(&name, &dir), bus_hint_from_path(&real, sub.as_deref()))
        } else {
            (None, None)
        };
        v.push(NicObservation {
            name,
            ifindex,
            hw_mac,
            bus_hint,
            physical,
            up,
        });
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// `Permanent address: aa:bb:cc:dd:ee:ff` (ethtool -P)
pub fn parse_ethtool_perm(out: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("Permanent address:"))
        .and_then(normalize_mac)
}

// ---------------------------------------------------------------------------
// store
// ---------------------------------------------------------------------------

fn db(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Config(crate::db::describe(what, &e))
}

impl ConfigStore {
    /// Every pin, by name.
    pub async fn nic_pins(&self) -> Result<Vec<Pin>> {
        let rows = sqlx::query(
            "SELECT name, hw_mac, bus_hint, source, recorded_at FROM nic_pins ORDER BY name",
        )
        .fetch_all(self.pool()?)
        .await
        .map_err(db("load NIC pins"))?;
        Ok(rows
            .iter()
            .map(|r| Pin {
                name: r.get(0),
                hw_mac: r.get(1),
                bus_hint: r.get(2),
                source: r.get(3),
                recorded_at: r.get(4),
            })
            .collect())
    }

    /// Insert or replace the pin of `pin.name`.
    pub async fn save_nic_pin(&self, pin: &Pin) -> Result<()> {
        if !valid_pin_name(&pin.name) || normalize_mac(&pin.hw_mac).as_deref() != Some(&pin.hw_mac)
        {
            return Err(Error::Config(format!(
                "Invalid NIC pin {} = {}",
                pin.name, pin.hw_mac
            )));
        }
        sqlx::query(
            "INSERT INTO nic_pins (name, hw_mac, bus_hint, source, recorded_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(name) DO UPDATE SET hw_mac = excluded.hw_mac, bus_hint = excluded.bus_hint,
                 source = excluded.source, recorded_at = excluded.recorded_at",
        )
        .bind(&pin.name)
        .bind(&pin.hw_mac)
        .bind(&pin.bus_hint)
        .bind(&pin.source)
        .bind(pin.recorded_at)
        .execute(self.pool()?)
        .await
        .map_err(db("save NIC pin"))?;
        Ok(())
    }

    /// Record learned pins in one transaction; a pin whose name or MAC was taken meanwhile is
    /// skipped (never overwritten). Returns what was stored.
    pub async fn record_learned_pins(&self, pins: &[Pin]) -> Result<Vec<Pin>> {
        if pins.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = self
            .pool()?
            .begin_write()
            .await
            .map_err(db("begin NIC pins"))?;
        let mut stored = Vec::new();
        for p in pins {
            let r = sqlx::query(
                "INSERT INTO nic_pins (name, hw_mac, bus_hint, source, recorded_at)
                 SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM nic_pins WHERE name = ? OR hw_mac = ?)",
            )
            .bind(&p.name)
            .bind(&p.hw_mac)
            .bind(&p.bus_hint)
            .bind(&p.source)
            .bind(p.recorded_at)
            .bind(&p.name)
            .bind(&p.hw_mac)
            .execute(&mut *tx)
            .await
            .map_err(db("record NIC pin"))?;
            if r.rows_affected() == 1 {
                stored.push(p.clone());
            }
        }
        tx.commit().await.map_err(db("commit NIC pins"))?;
        Ok(stored)
    }

    /// Remove the pin of `name`; `false` when there was none.
    pub async fn remove_nic_pin(&self, name: &str) -> Result<bool> {
        let r = sqlx::query("DELETE FROM nic_pins WHERE name = ?")
            .bind(name)
            .execute(self.pool()?)
            .await
            .map_err(db("remove NIC pin"))?;
        Ok(r.rows_affected() > 0)
    }

    /// What the last boot-time restore did.
    pub async fn nic_boot_report(&self) -> Result<Option<BootReport>> {
        let v: Option<String> =
            sqlx::query_scalar("SELECT value FROM nic_identity_state WHERE key = ?")
                .bind(BOOT_REPORT_KEY)
                .fetch_optional(self.pool()?)
                .await
                .map_err(db("load NIC boot report"))?;
        v.map(|t| {
            serde_json::from_str(&t)
                .map_err(|e| Error::Config(format!("NIC boot report is unreadable: {e}")))
        })
        .transpose()
    }

    pub async fn save_nic_boot_report(&self, r: &BootReport) -> Result<()> {
        let v = serde_json::to_string(r).map_err(|e| Error::Config(e.to_string()))?;
        sqlx::query(
            "INSERT INTO nic_identity_state (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(BOOT_REPORT_KEY)
        .bind(v)
        .bind(r.checked_at)
        .execute(self.pool()?)
        .await
        .map_err(db("save NIC boot report"))?;
        Ok(())
    }
}

/// Pin `name` to the NIC that carries it now (role assignment, re-pin). `replace` adopts a
/// different NIC for an already pinned name (a replaced card). Errors starting with "Invalid"
/// are the caller's (HTTP 400).
pub async fn pin_live(
    store: &ConfigStore,
    name: &str,
    observed: &[NicObservation],
    source: &str,
    replace: bool,
) -> Result<Pin> {
    let o = observed
        .iter()
        .find(|o| o.name == name)
        .ok_or_else(|| Error::Config(format!("Invalid interface {name:?}: not present")))?;
    if !o.physical {
        return Err(Error::Config(format!(
            "Invalid interface {name:?}: a virtual device has no hardware identity"
        )));
    }
    if !valid_pin_name(name) {
        return Err(Error::Config(format!(
            "Invalid interface {name:?}: give the NIC a regular name first"
        )));
    }
    let mac = o.hw_mac.clone().ok_or_else(|| {
        Error::Config(format!(
            "Invalid interface {name:?}: the driver reports no permanent MAC address"
        ))
    })?;
    let pins = store.nic_pins().await?;
    if let Some(other) = pins.iter().find(|p| p.hw_mac == mac && p.name != name) {
        return Err(Error::Config(format!(
            "Invalid request: the NIC on {name} (MAC {mac}) is already pinned as {}; remove that pin first",
            other.name
        )));
    }
    if let Some(cur) = pins.iter().find(|p| p.name == name) {
        if cur.hw_mac == mac {
            return Ok(cur.clone());
        }
        if !replace {
            return Err(Error::Config(format!(
                "Invalid request: {name} is pinned to MAC {}, but the NIC on it now has {mac}; re-pin to adopt this NIC",
                cur.hw_mac
            )));
        }
    }
    let pin = Pin {
        name: name.to_string(),
        hw_mac: mac,
        bus_hint: o.bus_hint.clone(),
        source: source.to_string(),
        recorded_at: chrono::Utc::now().timestamp(),
    };
    store.save_nic_pin(&pin).await?;
    Ok(pin)
}

#[cfg(test)]
mod tests;
