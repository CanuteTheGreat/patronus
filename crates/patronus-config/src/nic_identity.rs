//! Stable NIC identity for interface roles.
//!
//! A role (`wan`, `lan`, `optN`, `mgmt`) is stored against a kernel device
//! name, and device names are not stable: a new kernel, a different PCI
//! enumeration order, an added card or a BIOS update can turn yesterday's
//! `eth0` into `eth1`. Every role row therefore also carries the NIC's
//! **permanent hardware MAC** (not a spoofed one) and a **bus hint** (the PCI
//! address, or the USB/other bus path) recorded when the role was assigned
//! (installer / first boot / web UI / API).
//!
//! At boot [`reconcile`] compares the stored identities with the devices the
//! kernel reports and:
//!
//! * leaves a role alone when the named device still has the recorded MAC;
//! * **re-pins** the role (and the rows that name the device) to the new
//!   name when exactly one present NIC has the recorded permanent MAC;
//! * never guesses: duplicate MACs that the bus hint cannot separate, a
//!   device name now owned by a different NIC, a missing NIC, and a rename
//!   that would collide with another configured entry are all left exactly
//!   as stored and reported as warnings;
//! * records the identity of roles that predate this feature (backfill) from
//!   the device that currently carries the name.
//!
//! The decision is a pure function ([`plan`]) over plain data so it is unit
//! tested without hardware; [`observe_live`] reads `/sys/class/net`.

use crate::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::path::Path;

/// `system_config` key holding the last [`NicReport`] (JSON) for the UI.
pub const REPORT_KEY: &str = "nic_identity.report";

/// A NIC as the kernel reports it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicObservation {
    pub name: String,
    /// Permanent (burned-in) MAC, lower-case colon form. `None` when the
    /// driver does not expose one.
    pub hw_mac: Option<String>,
    /// `pci:0000:02:00.0`, `usb:1-2:1.0`, ... `None` for virtual devices.
    pub bus_hint: Option<String>,
    /// Backed by hardware (a `device` link in sysfs). Bonds, VLANs, bridges
    /// and tunnels are not: they have no identity to pin.
    pub physical: bool,
}

/// A stored interface row that carries a role and/or an identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredNic {
    pub name: String,
    pub role: Option<String>,
    pub hw_mac: Option<String>,
    pub bus_hint: Option<String>,
}

/// Role identity as shown by the API/UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicIdentity {
    pub hw_mac: Option<String>,
    pub bus_hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NicWarningKind {
    /// The pinned NIC is not present and nothing else claims its MAC.
    Missing,
    /// Several present NICs carry the recorded MAC and the bus hint does not
    /// single one out: nothing was changed.
    Ambiguous,
    /// The role's device name is present but has a different permanent MAC
    /// (replaced card?) and the recorded NIC is nowhere: nothing was changed.
    MacMismatch,
    /// A re-pin was refused (target name is another configured entry, or
    /// two roles want the same device).
    RenameBlocked,
    /// A role without a recorded identity names a device that is not present
    /// (cannot be recovered automatically).
    NoIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicWarning {
    pub kind: NicWarningKind,
    /// Device name the role is stored against.
    pub interface: String,
    pub role: Option<String>,
    pub message: String,
}

/// A role moved to another device name because its permanent MAC moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicRename {
    pub role: Option<String>,
    pub from: String,
    pub to: String,
    pub hw_mac: String,
}

/// Identity recorded (new or refreshed bus hint) for a row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicRecord {
    pub interface: String,
    pub hw_mac: Option<String>,
    pub bus_hint: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub renames: Vec<NicRename>,
    /// Identity to store; `interface` is the name AFTER renames.
    pub records: Vec<NicRecord>,
    pub warnings: Vec<NicWarning>,
}

/// What a boot-time reconcile did; persisted under [`REPORT_KEY`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicReport {
    pub checked_at: i64,
    pub renames: Vec<NicRename>,
    pub recorded: Vec<NicRecord>,
    pub warnings: Vec<NicWarning>,
}

impl NicReport {
    /// One human line per rename and warning, for the console and logs.
    pub fn lines(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .renames
            .iter()
            .map(|r| {
                format!(
                    "NIC identity: {} role moved {} -> {} (permanent MAC {} now on {})",
                    r.role.as_deref().unwrap_or("(none)").to_uppercase(),
                    r.from,
                    r.to,
                    r.hw_mac,
                    r.to
                )
            })
            .collect();
        v.extend(self.warnings.iter().map(|w| w.message.clone()));
        v
    }
}

/// Lower-case colon MAC, or `None` for anything else (including all-zero).
pub fn normalize_mac(s: &str) -> Option<String> {
    let b: Vec<&str> = s.trim().split(|c| c == ':' || c == '-').collect();
    if b.len() != 6
        || !b
            .iter()
            .all(|o| o.len() == 2 && o.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    let m = b.join(":").to_ascii_lowercase();
    (m != "00:00:00:00:00:00").then_some(m)
}

/// Decide what to do. Pure: no I/O.
///
/// `stored` is every interface row (rows with neither role nor identity only
/// matter as occupied names).
pub fn plan(stored: &[StoredNic], observed: &[NicObservation]) -> Plan {
    let mut p = Plan::default();
    let obs = |n: &str| observed.iter().find(|o| o.name == n);

    // (row name, target name) per row that wants to move
    let mut moves: Vec<(&StoredNic, &NicObservation)> = Vec::new();

    for row in stored.iter().filter(|r| r.role.is_some() || r.hw_mac.is_some()) {
        let role_s = row.role.as_deref().unwrap_or("no role");
        match row.hw_mac.as_deref() {
            Some(m) => {
                let mut cands: Vec<&NicObservation> = observed
                    .iter()
                    .filter(|o| o.physical && o.hw_mac.as_deref() == Some(m))
                    .collect();
                if cands.len() > 1 {
                    if let Some(b) = row.bus_hint.as_deref() {
                        let narrowed: Vec<_> = cands
                            .iter()
                            .copied()
                            .filter(|o| o.bus_hint.as_deref() == Some(b))
                            .collect();
                        if narrowed.len() == 1 {
                            cands = narrowed;
                        }
                    }
                }
                match cands.as_slice() {
                    [c] if c.name == row.name => {
                        if row.bus_hint != c.bus_hint && c.bus_hint.is_some() {
                            p.records.push(NicRecord {
                                interface: row.name.clone(),
                                hw_mac: Some(m.to_string()),
                                bus_hint: c.bus_hint.clone(),
                            });
                        }
                    }
                    [c] => moves.push((row, c)),
                    [] => match obs(&row.name).filter(|o| o.physical) {
                        Some(o) => p.warnings.push(NicWarning {
                            kind: NicWarningKind::MacMismatch,
                            interface: row.name.clone(),
                            role: row.role.clone(),
                            message: format!(
                                "NIC identity: {role_s} role is stored on {n}, pinned to MAC {m}, \
                                 but {n} now has MAC {now} and no present NIC has {m}; role left on \
                                 {n} (if the card was replaced, re-pin it from the Interfaces page)",
                                n = row.name,
                                now = o.hw_mac.as_deref().unwrap_or("(unknown)"),
                            ),
                        }),
                        None => p.warnings.push(NicWarning {
                            kind: NicWarningKind::Missing,
                            interface: row.name.clone(),
                            role: row.role.clone(),
                            message: format!(
                                "NIC identity: {role_s} role is pinned to MAC {m} (last seen as {n}{bus}), \
                                 which is not present; nothing was changed",
                                n = row.name,
                                bus = row
                                    .bus_hint
                                    .as_deref()
                                    .map(|b| format!(" at {b}"))
                                    .unwrap_or_default(),
                            ),
                        }),
                    },
                    many => p.warnings.push(NicWarning {
                        kind: NicWarningKind::Ambiguous,
                        interface: row.name.clone(),
                        role: row.role.clone(),
                        message: format!(
                            "NIC identity: {role_s} role is pinned to MAC {m}, which {n} NICs share ({}); \
                             not guessing, role left on {}",
                            many.iter().map(|o| o.name.as_str()).collect::<Vec<_>>().join(", "),
                            row.name,
                            n = many.len(),
                        ),
                    }),
                }
            }
            None => match obs(&row.name) {
                Some(o) if o.physical => {
                    if o.hw_mac.is_some() || o.bus_hint.is_some() {
                        p.records.push(NicRecord {
                            interface: row.name.clone(),
                            hw_mac: o.hw_mac.clone(),
                            bus_hint: o.bus_hint.clone(),
                        });
                    }
                }
                Some(_) => {} // virtual device: nothing to pin
                None => p.warnings.push(NicWarning {
                    kind: NicWarningKind::NoIdentity,
                    interface: row.name.clone(),
                    role: row.role.clone(),
                    message: format!(
                        "NIC identity: {role_s} role names {}, which is not present, and no \
                         hardware identity was recorded for it; cannot recover it automatically",
                        row.name
                    ),
                }),
            },
        }
    }

    // Validate the moves: no two rows to one target, and a target must not be
    // another stored entry that stays where it is.
    let mut ok: Vec<(&StoredNic, &NicObservation)> = Vec::new();
    for (row, c) in &moves {
        let dup = moves
            .iter()
            .filter(|(r, t)| t.name == c.name && r.name != row.name)
            .count()
            > 0;
        let occupied = stored.iter().any(|s| {
            s.name == c.name && s.name != row.name && !moves.iter().any(|(r, _)| r.name == s.name)
        });
        let reason = if dup {
            Some(format!("another role also resolves to {}", c.name))
        } else if occupied {
            Some(format!("{} is already another configured interface", c.name))
        } else {
            None
        };
        match reason {
            Some(why) => p.warnings.push(NicWarning {
                kind: NicWarningKind::RenameBlocked,
                interface: row.name.clone(),
                role: row.role.clone(),
                message: format!(
                    "NIC identity: {} role would move {} -> {} (MAC {}) but {why}; nothing was changed",
                    row.role.as_deref().unwrap_or("(none)").to_uppercase(),
                    row.name,
                    c.name,
                    row.hw_mac.as_deref().unwrap_or("?"),
                ),
            }),
            None => ok.push((row, c)),
        }
    }
    for (row, c) in ok {
        p.renames.push(NicRename {
            role: row.role.clone(),
            from: row.name.clone(),
            to: c.name.clone(),
            hw_mac: row.hw_mac.clone().unwrap_or_default(),
        });
        if row.bus_hint != c.bus_hint && c.bus_hint.is_some() {
            p.records.push(NicRecord {
                interface: c.name.clone(),
                hw_mac: row.hw_mac.clone(),
                bus_hint: c.bus_hint.clone(),
            });
        }
    }
    p
}

// ---------------------------------------------------------------------------
// reading the kernel
// ---------------------------------------------------------------------------

/// PCI-address-shaped path component (`0000:02:00.0`).
fn is_pci_addr(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
}

/// Bus hint from the resolved `device` link of a NIC: the deepest PCI address
/// on the path (a USB or virtio NIC hangs below its controller), else
/// `<subsystem>:<leaf>`.
pub fn bus_hint_from_path(real: &Path, subsystem: Option<&str>) -> Option<String> {
    let comps: Vec<String> = real
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(String::from))
        .collect();
    let last_pci = comps.iter().rposition(|c| is_pci_addr(c));
    let leaf = comps.last()?;
    match (last_pci, subsystem) {
        (Some(i), Some("pci")) | (Some(i), None) if i + 1 == comps.len() => {
            Some(format!("pci:{}", comps[i]))
        }
        (_, Some(sub)) => match last_pci {
            // virtio / usb below a PCI controller: keep both, so two USB ports
            // behind one controller still differ
            Some(i) if comps[i] != *leaf => Some(format!("{sub}:{leaf}@pci:{}", comps[i])),
            _ => Some(format!("{sub}:{leaf}")),
        },
        (Some(i), None) => Some(format!("pci:{}", comps[i])),
        (None, None) => Some(leaf.clone()),
    }
}

/// Observe the NICs under `sys_net` (normally `/sys/class/net`). `perm` looks
/// up a device's permanent MAC when sysfs cannot tell (see [`live_perm_mac`]).
pub fn observe_from(
    sys_net: &Path,
    perm: &dyn Fn(&str, &Path) -> Option<String>,
) -> Vec<NicObservation> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(sys_net) else {
        return v;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let dir = e.path();
        let dev = dir.join("device");
        let physical = dev.exists();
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
            hw_mac,
            bus_hint,
            physical,
        });
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// The permanent MAC: sysfs `address` when `addr_assign_type` says it was not
/// changed (0 = permanent), otherwise `ethtool -P`. A spoofed MAC with no
/// ethtool answer yields `None` (never the spoofed value).
pub fn live_perm_mac(name: &str, dir: &Path) -> Option<String> {
    let assign = std::fs::read_to_string(dir.join("addr_assign_type"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    if assign == Some(0) {
        if let Some(m) = std::fs::read_to_string(dir.join("address"))
            .ok()
            .and_then(|s| normalize_mac(&s))
        {
            return Some(m);
        }
    }
    let out = std::process::Command::new("ethtool")
        .arg("-P")
        .arg(name)
        .output()
        .ok()?;
    parse_ethtool_perm(&String::from_utf8_lossy(&out.stdout))
}

/// `Permanent address: aa:bb:cc:dd:ee:ff`
pub fn parse_ethtool_perm(out: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("Permanent address:"))
        .and_then(normalize_mac)
}

/// The NICs of this machine now.
pub fn observe_live() -> Vec<NicObservation> {
    observe_from(Path::new("/sys/class/net"), &live_perm_mac)
}

// ---------------------------------------------------------------------------
// store
// ---------------------------------------------------------------------------

/// Tables whose column holds an interface name that follows a re-pin.
const RENAME_TARGETS: &[(&str, &str)] = &[
    ("interface_addresses", "interface_name"),
    ("vlans", "parent_interface"),
    ("pppoe_links", "parent_interface"),
    ("l2_bond_members", "member"),
    ("l2_bridge_members", "member"),
];

fn db(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Config(format!("{what}: {e}"))
}

impl ConfigStore {
    /// Every interface row with a role or a recorded identity.
    pub async fn nic_rows(&self) -> Result<Vec<StoredNic>> {
        let rows = sqlx::query("SELECT name, role, hw_mac, bus_hint FROM interfaces ORDER BY name")
            .fetch_all(self.pool()?)
            .await
            .map_err(db("load NIC identities"))?;
        Ok(rows
            .iter()
            .map(|r| StoredNic {
                name: r.get(0),
                role: r.get(1),
                hw_mac: r.get(2),
                bus_hint: r.get(3),
            })
            .collect())
    }

    /// Identity recorded for `name`.
    pub async fn nic_identity(&self, name: &str) -> Result<Option<NicIdentity>> {
        Ok(self
            .nic_rows()
            .await?
            .into_iter()
            .find(|r| r.name == name)
            .map(|r| NicIdentity {
                hw_mac: r.hw_mac,
                bus_hint: r.bus_hint,
            }))
    }

    /// Record the identity of `name` from the kernel observation (creating
    /// the row when it has none). Returns what was stored; an error when the
    /// device is absent, virtual, or exposes no permanent MAC.
    pub async fn pin_nic(&self, name: &str, observed: &[NicObservation]) -> Result<NicIdentity> {
        let o = observed
            .iter()
            .find(|o| o.name == name)
            .ok_or_else(|| Error::Config(format!("Invalid interface {name:?}: not present")))?;
        if !o.physical {
            return Err(Error::Config(format!(
                "Invalid interface {name:?}: virtual devices have no hardware identity"
            )));
        }
        let mac = o.hw_mac.clone().ok_or_else(|| {
            Error::Config(format!(
                "Invalid interface {name:?}: the driver exposes no permanent MAC address"
            ))
        })?;
        sqlx::query(
            "INSERT INTO interfaces (name, hw_mac, bus_hint, updated_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(name) DO UPDATE SET hw_mac = excluded.hw_mac,
                 bus_hint = excluded.bus_hint, updated_at = excluded.updated_at",
        )
        .bind(name)
        .bind(&mac)
        .bind(&o.bus_hint)
        .bind(chrono::Utc::now().timestamp())
        .execute(self.pool()?)
        .await
        .map_err(db("pin NIC"))?;
        Ok(NicIdentity {
            hw_mac: Some(mac),
            bus_hint: o.bus_hint.clone(),
        })
    }

    /// The report the last boot reconcile stored.
    pub async fn nic_report(&self) -> Result<Option<NicReport>> {
        Ok(self
            .load_system_config(REPORT_KEY)
            .await?
            .and_then(|t| serde_json::from_str(&t).ok()))
    }

    async fn apply_nic_plan(&self, p: &Plan) -> Result<()> {
        let mut tx = self.pool()?.begin().await.map_err(db("begin re-pin"))?;
        sqlx::query("PRAGMA defer_foreign_keys = ON")
            .execute(&mut *tx)
            .await
            .map_err(db("defer fks"))?;
        // two phases through a scratch name, so a swap (eth0 <-> eth1) works
        for (i, r) in p.renames.iter().enumerate() {
            let tmp = format!("~pin{i}");
            rename_everywhere(&mut tx, &r.from, &tmp).await?;
        }
        for (i, r) in p.renames.iter().enumerate() {
            let tmp = format!("~pin{i}");
            rename_everywhere(&mut tx, &tmp, &r.to).await?;
        }
        for r in &p.records {
            sqlx::query(
                "UPDATE interfaces SET hw_mac = COALESCE(?, hw_mac), bus_hint = COALESCE(?, bus_hint),
                     updated_at = ? WHERE name = ?",
            )
            .bind(&r.hw_mac)
            .bind(&r.bus_hint)
            .bind(chrono::Utc::now().timestamp())
            .bind(&r.interface)
            .execute(&mut *tx)
            .await
            .map_err(db("record NIC identity"))?;
        }
        tx.commit().await.map_err(db("commit re-pin"))
    }
}

async fn rename_everywhere(
    tx: &mut sqlx::SqliteConnection,
    from: &str,
    to: &str,
) -> Result<()> {
    sqlx::query("UPDATE interfaces SET name = ? WHERE name = ?")
        .bind(to)
        .bind(from)
        .execute(&mut *tx)
        .await
        .map_err(db("re-pin interface"))?;
    for (t, c) in RENAME_TARGETS {
        // optional tables of disabled lanes simply do not exist in older stores
        let _ = sqlx::query(&format!("UPDATE {t} SET {c} = ? WHERE {c} = ?"))
            .bind(to)
            .bind(from)
            .execute(&mut *tx)
            .await;
    }
    Ok(())
}

/// Boot-time reconcile: plan against `observed`, apply the safe parts, store
/// the report for the UI and log every line. Safe to call at every boot and
/// after role assignment (it then only backfills identity).
pub async fn reconcile(store: &ConfigStore, observed: &[NicObservation]) -> Result<NicReport> {
    let stored = store.nic_rows().await?;
    let p = plan(&stored, observed);
    store.apply_nic_plan(&p).await?;
    let rep = NicReport {
        checked_at: chrono::Utc::now().timestamp(),
        renames: p.renames,
        recorded: p.records,
        warnings: p.warnings,
    };
    for l in rep.lines() {
        tracing::warn!("{l}");
    }
    store
        .save_system_config(
            REPORT_KEY,
            &serde_json::to_string(&rep).map_err(|e| Error::Config(e.to_string()))?,
        )
        .await?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(name: &str, mac: &str, bus: &str) -> NicObservation {
        NicObservation {
            name: name.into(),
            hw_mac: Some(mac.into()),
            bus_hint: Some(bus.into()),
            physical: true,
        }
    }
    fn s(name: &str, role: &str, mac: Option<&str>, bus: Option<&str>) -> StoredNic {
        StoredNic {
            name: name.into(),
            role: Some(role.into()),
            hw_mac: mac.map(Into::into),
            bus_hint: bus.map(Into::into),
        }
    }
    const A: &str = "aa:00:00:00:00:01";
    const B: &str = "aa:00:00:00:00:02";

    #[test]
    fn unchanged_names_change_nothing() {
        let p = plan(
            &[s("eth0", "wan", Some(A), Some("pci:0000:01:00.0"))],
            &[o("eth0", A, "pci:0000:01:00.0")],
        );
        assert_eq!(p, Plan::default());
    }

    #[test]
    fn a_unique_mac_on_a_new_name_repins_the_role() {
        let p = plan(
            &[s("eth0", "wan", Some(A), Some("pci:0000:01:00.0"))],
            &[o("eth1", A, "pci:0000:03:00.0"), o("eth0", B, "pci:0000:01:00.0")],
        );
        assert_eq!(p.renames.len(), 1);
        assert_eq!((p.renames[0].from.as_str(), p.renames[0].to.as_str()), ("eth0", "eth1"));
        assert_eq!(p.records[0].interface, "eth1");
        assert_eq!(p.records[0].bus_hint.as_deref(), Some("pci:0000:03:00.0"));
        assert!(p.warnings.is_empty());
    }

    #[test]
    fn a_swap_moves_both_roles() {
        let p = plan(
            &[
                s("eth0", "wan", Some(A), None),
                s("eth1", "lan", Some(B), None),
            ],
            &[o("eth0", B, "x"), o("eth1", A, "y")],
        );
        assert_eq!(p.renames.len(), 2);
        assert!(p.warnings.is_empty());
    }

    #[test]
    fn duplicate_macs_without_a_distinguishing_bus_hint_are_not_guessed() {
        let p = plan(
            &[s("eth0", "wan", Some(A), None)],
            &[o("eth1", A, "usb:1"), o("eth2", A, "usb:2")],
        );
        assert!(p.renames.is_empty());
        assert_eq!(p.warnings[0].kind, NicWarningKind::Ambiguous);
    }

    #[test]
    fn duplicate_macs_are_split_by_the_bus_hint() {
        let p = plan(
            &[s("eth0", "wan", Some(A), Some("usb:2"))],
            &[o("eth1", A, "usb:1"), o("eth2", A, "usb:2")],
        );
        assert_eq!(p.renames[0].to, "eth2");
        assert!(p.warnings.is_empty());
    }

    #[test]
    fn a_replaced_card_under_the_same_name_is_reported_not_adopted() {
        let p = plan(
            &[s("eth0", "wan", Some(A), None)],
            &[o("eth0", B, "pci:0000:01:00.0")],
        );
        assert!(p.renames.is_empty() && p.records.is_empty());
        assert_eq!(p.warnings[0].kind, NicWarningKind::MacMismatch);
        assert!(p.warnings[0].message.contains(B));
    }

    #[test]
    fn a_missing_nic_is_reported() {
        let p = plan(&[s("eth0", "lan", Some(A), None)], &[]);
        assert_eq!(p.warnings[0].kind, NicWarningKind::Missing);
    }

    #[test]
    fn roles_without_identity_are_backfilled_or_reported() {
        let p = plan(
            &[s("eth0", "wan", None, None), s("eth7", "lan", None, None)],
            &[o("eth0", A, "pci:0000:01:00.0")],
        );
        assert_eq!(p.records[0].hw_mac.as_deref(), Some(A));
        assert_eq!(p.warnings.len(), 1);
        assert_eq!(p.warnings[0].kind, NicWarningKind::NoIdentity);
    }

    #[test]
    fn virtual_devices_are_never_pinned() {
        let br = NicObservation {
            name: "br0".into(),
            hw_mac: None,
            bus_hint: None,
            physical: false,
        };
        let p = plan(&[s("br0", "lan", None, None)], &[br]);
        assert_eq!(p, Plan::default());
    }

    #[test]
    fn a_repin_onto_another_configured_entry_is_blocked() {
        // eth1 is a roleless-but-configured row that stays: do not take its name
        let mut other = s("eth1", "opt1", None, None);
        other.role = None;
        let p = plan(
            &[s("eth0", "wan", Some(A), None), other],
            &[o("eth1", A, "pci:0000:03:00.0")],
        );
        assert!(p.renames.is_empty());
        assert_eq!(p.warnings[0].kind, NicWarningKind::RenameBlocked);
    }

    #[test]
    fn two_roles_resolving_to_one_device_are_both_blocked() {
        let p = plan(
            &[s("eth0", "wan", Some(A), None), s("eth5", "lan", Some(A), None)],
            &[o("eth9", A, "x")],
        );
        assert!(p.renames.is_empty());
        assert_eq!(p.warnings.len(), 2);
    }

    #[test]
    fn mac_and_bus_parsing() {
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-0F").as_deref(), Some("aa:bb:cc:dd:ee:0f"));
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("nonsense"), None);
        assert_eq!(
            parse_ethtool_perm("Permanent address: AA:BB:CC:DD:EE:FF\n").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(
            bus_hint_from_path(
                Path::new("/sys/devices/pci0000:00/0000:00:1c.0/0000:02:00.0"),
                Some("pci")
            )
            .as_deref(),
            Some("pci:0000:02:00.0")
        );
        assert_eq!(
            bus_hint_from_path(
                Path::new("/sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0"),
                Some("usb")
            )
            .as_deref(),
            Some("usb:1-2:1.0@pci:0000:00:14.0")
        );
    }

    #[test]
    fn observe_from_a_fake_sysfs() {
        let d = tempfile::tempdir().unwrap();
        let net = d.path().join("net");
        let pci = d.path().join("devices/pci0000:00/0000:00:1c.0/0000:02:00.0");
        std::fs::create_dir_all(&pci).unwrap();
        std::fs::create_dir_all(net.join("eth3")).unwrap();
        std::os::unix::fs::symlink(&pci, net.join("eth3/device")).unwrap();
        std::fs::create_dir_all(net.join("br0")).unwrap();
        let v = observe_from(&net, &|n, _| (n == "eth3").then(|| A.to_string()));
        assert_eq!(v.len(), 2);
        let eth3 = v.iter().find(|x| x.name == "eth3").unwrap();
        assert!(eth3.physical);
        assert_eq!(eth3.hw_mac.as_deref(), Some(A));
        assert_eq!(eth3.bus_hint.as_deref(), Some("pci:0000:02:00.0"));
        assert!(!v.iter().find(|x| x.name == "br0").unwrap().physical);
    }

    #[test]
    fn perm_mac_ignores_a_spoofed_address() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("address"), "de:ad:be:ef:00:01\n").unwrap();
        std::fs::write(d.path().join("addr_assign_type"), "3\n").unwrap();
        // spoofed (assign type 3): the sysfs value must not be reported
        // (ethtool does not know this device name either)
        assert_eq!(live_perm_mac("nosuchdev0", d.path()), None);
        std::fs::write(d.path().join("addr_assign_type"), "0\n").unwrap();
        assert_eq!(
            live_perm_mac("nosuchdev0", d.path()).as_deref(),
            Some("de:ad:be:ef:00:01")
        );
    }

    #[tokio::test]
    async fn reconcile_renames_the_row_and_what_hangs_off_it() {
        let st = ConfigStore::open_in_memory().await.unwrap();
        st.set_interface_role("eth0", Some("wan")).await.unwrap();
        st.set_interface_role("eth1", Some("lan")).await.unwrap();
        let before = vec![o("eth0", A, "pci:1"), o("eth1", B, "pci:2")];
        let r = reconcile(&st, &before).await.unwrap();
        assert!(r.renames.is_empty() && r.recorded.len() == 2, "backfill: {r:?}");
        sqlx::query(
            "INSERT INTO interface_addresses (interface_name, address, prefix_len, family)
             VALUES ('eth1', '192.0.2.1', 24, 'ipv4')",
        )
        .execute(st.pool().unwrap())
        .await
        .unwrap();
        // kernel enumerates the other way round now
        let after = vec![o("eth0", B, "pci:2"), o("eth1", A, "pci:1")];
        let r = reconcile(&st, &after).await.unwrap();
        assert_eq!(r.renames.len(), 2, "{r:?}");
        assert_eq!(st.interfaces_with_role("wan").await.unwrap(), vec!["eth1"]);
        assert_eq!(st.interfaces_with_role("lan").await.unwrap(), vec!["eth0"]);
        let addr: String = sqlx::query("SELECT interface_name FROM interface_addresses")
            .fetch_one(st.pool().unwrap())
            .await
            .unwrap()
            .get(0);
        assert_eq!(addr, "eth0", "addressing followed the LAN NIC");
        // the report is what the UI reads, and a second boot is a no-op
        let stored = st.nic_report().await.unwrap().unwrap();
        assert_eq!(stored.renames.len(), 2);
        let again = reconcile(&st, &after).await.unwrap();
        assert!(again.renames.is_empty() && again.warnings.is_empty());
        assert_eq!(
            st.nic_identity("eth1").await.unwrap().unwrap().hw_mac.as_deref(),
            Some(A)
        );
    }

    #[tokio::test]
    async fn reconcile_leaves_ambiguity_untouched_and_says_so() {
        let st = ConfigStore::open_in_memory().await.unwrap();
        st.set_interface_role("eth0", Some("wan")).await.unwrap();
        reconcile(&st, &[o("eth0", A, "usb:1")]).await.unwrap();
        let r = reconcile(&st, &[o("eth1", A, "usb:2"), o("eth2", A, "usb:3")])
            .await
            .unwrap();
        assert_eq!(r.warnings[0].kind, NicWarningKind::Ambiguous);
        assert_eq!(st.interfaces_with_role("wan").await.unwrap(), vec!["eth0"]);
    }

    #[tokio::test]
    async fn pin_nic_records_and_rejects_virtual_or_absent_devices() {
        let st = ConfigStore::open_in_memory().await.unwrap();
        let obs = vec![
            o("eth0", A, "pci:1"),
            NicObservation {
                name: "br0".into(),
                hw_mac: None,
                bus_hint: None,
                physical: false,
            },
        ];
        let id = st.pin_nic("eth0", &obs).await.unwrap();
        assert_eq!(id.hw_mac.as_deref(), Some(A));
        assert!(st.pin_nic("br0", &obs).await.unwrap_err().to_string().contains("Invalid"));
        assert!(st.pin_nic("eth9", &obs).await.unwrap_err().to_string().contains("Invalid"));
    }
}
