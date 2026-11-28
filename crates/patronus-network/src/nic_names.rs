//! Kernel side of NIC identity (`patronus_config::nic_identity`): reading the permanent MAC of
//! every NIC, renaming links, and the boot-time restore that gives every pinned NIC its pinned
//! name back before anything configures the network.
//!
//! Only [`restore`] renames links, and only `patronus nic-identity restore --boot` (the boot
//! unit, ahead of `patronus-firewall`, with nothing configured on the links yet) may take a
//! link down to do it. `patronus apply`, applyd and the web UI only [`check_live`] and
//! [`learn_live`].

use crate::netconf::NetConfig;
use patronus_config::nic_identity::{
    self, BootReport, Check, ConfigNames, LinkOps, NicObservation, NicWarning, NicWarningKind,
    Pin, RenameWhy,
};
use patronus_config::ConfigStore;
use patronus_core::{Error, Result};
use sqlx::Row;
use std::path::Path;
use std::process::Command;

const ETHTOOL_GPERMADDR: u32 = 0x20;
const SIOCETHTOOL: libc::c_ulong = 0x8946;
const MAX_ADDR_LEN: usize = 32;

#[repr(C)]
struct PermAddr {
    cmd: u32,
    size: u32,
    data: [u8; MAX_ADDR_LEN],
}

#[repr(C)]
struct IfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    data: *mut libc::c_void,
    _pad: [u8; 16],
}

/// The permanent MAC as the driver reports it (`ETHTOOL_GPERMADDR`, what `ethtool -P` shows).
/// Unaffected by a spoofed address, bonding or failover. `None` when the driver has none.
pub fn ioctl_perm_mac(name: &str) -> Option<String> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return None;
    }
    // SAFETY: plain socket + ioctl with buffers that outlive the call; the fd is closed below.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return None;
        }
        let mut pa = PermAddr {
            cmd: ETHTOOL_GPERMADDR,
            size: MAX_ADDR_LEN as u32,
            data: [0; MAX_ADDR_LEN],
        };
        let mut ifr = IfReq {
            name: [0; libc::IFNAMSIZ],
            data: &mut pa as *mut PermAddr as *mut libc::c_void,
            _pad: [0; 16],
        };
        for (d, s) in ifr.name.iter_mut().zip(name.bytes()) {
            *d = s as libc::c_char;
        }
        let r = libc::ioctl(fd, SIOCETHTOOL as _, &mut ifr as *mut IfReq);
        libc::close(fd);
        if r != 0 || pa.size != 6 {
            return None;
        }
        nic_identity::normalize_mac(
            &pa.data[..6]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        )
    }
}

/// Permanent MAC of `name`: the ethtool ioctl, else the sysfs address when the kernel says it
/// is the permanent one (`addr_assign_type` 0). Never a spoofed value.
pub fn live_perm_mac(name: &str, dir: &Path) -> Option<String> {
    if let Some(m) = ioctl_perm_mac(name) {
        return Some(m);
    }
    let assign = std::fs::read_to_string(dir.join("addr_assign_type"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    if assign == Some(0) {
        return std::fs::read_to_string(dir.join("address"))
            .ok()
            .and_then(|s| nic_identity::normalize_mac(&s));
    }
    None
}

/// The NICs of this machine now (`/sys/class/net`; readable without privileges).
pub fn observe_live() -> Vec<NicObservation> {
    nic_identity::observe_from(Path::new("/sys/class/net"), &live_perm_mac)
}

/// Real link operations through `ip link`.
pub struct IpLink;

fn ip(args: &[&str]) -> std::result::Result<(), String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("ip: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

impl LinkOps for IpLink {
    fn set_up(&mut self, name: &str, up: bool) -> std::result::Result<(), String> {
        ip(&["link", "set", "dev", name, if up { "up" } else { "down" }])
    }
    fn rename(&mut self, from: &str, to: &str) -> std::result::Result<(), String> {
        ip(&["link", "set", "dev", from, "name", to])
    }
}

/// The names the stored configuration uses and creates.
pub async fn config_names(store: &ConfigStore) -> Result<ConfigNames> {
    let cfg = NetConfig::load(store).await?;
    let mut n = ConfigNames::default();
    for i in &cfg.interfaces {
        n.used.insert(i.name.clone());
        if let Some(r) = &i.role {
            n.roles.insert(i.name.clone(), r.clone());
        }
    }
    for v in &cfg.vlans {
        n.virtual_names.insert(v.name.clone());
        n.used.insert(v.parent.clone());
    }
    for b in &cfg.bonds {
        n.virtual_names.insert(b.name.clone());
        n.used.extend(b.members.iter().cloned());
    }
    for b in &cfg.bridges {
        n.virtual_names.insert(b.name.clone());
        n.used.extend(b.members.iter().cloned());
    }
    for p in &cfg.pppoe {
        n.virtual_names.insert(p.name.clone());
        n.used.insert(p.parent.clone());
    }
    for o in &cfg.overlays {
        n.virtual_names.insert(o.name.clone());
    }
    // WireGuard links (lane F) are created by Patronus too; the table exists only with that lane
    let pool = store.pool()?;
    let has_wg: Option<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'wg_interfaces'")
            .fetch_optional(pool)
            .await
            .map_err(|e| Error::Config(format!("NIC identity: {e}")))?;
    if has_wg.is_some() {
        for r in sqlx::query("SELECT name FROM wg_interfaces")
            .fetch_all(pool)
            .await
            .map_err(|e| Error::Config(format!("NIC identity: WireGuard names: {e}")))?
        {
            n.virtual_names.insert(r.get(0));
        }
    }
    Ok(n)
}

/// Live [`nic_identity::check`] (apply guard, web UI). Read-only.
pub async fn check_live(store: &ConfigStore) -> Result<Check> {
    let pins = store.nic_pins().await?;
    let names = config_names(store).await?;
    Ok(nic_identity::check(&pins, &observe_live(), &names))
}

/// `Some(reason)` when configured ports are carried by the wrong NIC right now (applyd refuses
/// to apply anything then, like `patronus apply`). A failed check does not block.
pub async fn misassigned_refusal(store: &ConfigStore) -> Option<String> {
    match check_live(store).await {
        Ok(c) if !c.misassigned.is_empty() => Some(format!(
            "NIC identity: {} carried by the wrong NIC; nothing was applied (reboot so the NICs get their pinned names back, or re-pin on the Interfaces page)",
            c.misassigned.join(", ")
        )),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!("NIC identity check failed: {e}");
            None
        }
    }
}

/// Record pins for present NICs nobody pinned yet, when that is safe (see
/// [`nic_identity::learn_candidates`]). Never renames anything.
pub async fn learn_live(store: &ConfigStore) -> Result<(Vec<Pin>, Option<NicWarning>)> {
    let pins = store.nic_pins().await?;
    let names = config_names(store).await?;
    let (cands, held) = nic_identity::learn_candidates(
        &pins,
        &observe_live(),
        &names,
        chrono::Utc::now().timestamp(),
    );
    Ok((store.record_learned_pins(&cands).await?, held))
}

fn udev_settle() {
    // a rename racing udev's own naming of a just-probed NIC would fail; wait for udev first
    let _ = Command::new("udevadm")
        .args(["settle", "--timeout=30"])
        .status();
}

/// The boot-time restore. `boot` = run from the boot unit before the network is configured:
/// waits for udev, may take links down for the rename, and stores the report for the UI.
/// Without `boot` it refuses to touch a link that is up (and stores no report unless it
/// renamed something).
pub async fn restore(store: &ConfigStore, boot: bool) -> Result<BootReport> {
    restore_with(store, boot, &mut IpLink, &observe_live, boot.then_some(udev_settle as fn())).await
}

/// [`restore`] with the kernel side injected (tests).
pub async fn restore_with(
    store: &ConfigStore,
    boot: bool,
    ops: &mut dyn LinkOps,
    observe: &dyn Fn() -> Vec<NicObservation>,
    settle: Option<fn()>,
) -> Result<BootReport> {
    if let Some(s) = settle {
        s();
    }
    let now = chrono::Utc::now().timestamp();
    let obs = observe();
    let pins = store.nic_pins().await?;
    let names = config_names(store).await?;
    let plan = nic_identity::plan_restore(&pins, &obs, &names);
    let x = nic_identity::execute(&plan.renames, &obs, ops, boot);
    let mut rep = BootReport {
        checked_at: now,
        boot,
        renames: x.done,
        warnings: plan.warnings,
        error: x.error,
        rolled_back: x.rolled_back,
        ..Default::default()
    };
    // prove it: every restored name must now be the pinned NIC
    let after = observe();
    for r in rep.renames.iter().filter(|r| r.why == RenameWhy::Restore) {
        let ok = after
            .iter()
            .any(|o| o.name == r.to && o.hw_mac.is_some() && o.hw_mac == r.hw_mac);
        if !ok {
            let e = format!("after renaming, {} is not the NIC with MAC {}", r.to, r.hw_mac.as_deref().unwrap_or("?"));
            rep.error = Some(match rep.error.take() {
                Some(p) => format!("{p}; {e}"),
                None => e,
            });
            rep.rolled_back = false;
        }
    }
    if let Some(e) = &rep.error {
        rep.warnings.push(NicWarning {
            kind: NicWarningKind::RestoreFailed,
            interface: plan
                .renames
                .first()
                .map(|r| r.to.clone())
                .unwrap_or_default(),
            role: None,
            message: format!("NIC identity: renaming NICs to their pinned names failed: {e}"),
        });
    } else {
        let (cands, held) = nic_identity::learn_candidates(&pins, &after, &names, now);
        rep.learned = store.record_learned_pins(&cands).await?;
        rep.warnings.extend(held);
    }
    if boot || !rep.renames.is_empty() {
        store.save_nic_boot_report(&rep).await?;
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    const A: &str = "52:54:00:aa:00:01";
    const B: &str = "52:54:00:aa:00:02";
    const C: &str = "52:54:00:aa:00:03";

    /// links by ifindex: (name, MAC, up)
    struct FakeKernel(Mutex<BTreeMap<u32, (String, String, bool)>>);
    impl FakeKernel {
        fn new(v: &[(u32, &str, &str)]) -> Self {
            FakeKernel(Mutex::new(
                v.iter()
                    .map(|(i, n, m)| (*i, (n.to_string(), m.to_string(), false)))
                    .collect(),
            ))
        }
        fn observe(&self) -> Vec<NicObservation> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .map(|(i, (n, m, up))| NicObservation {
                    name: n.clone(),
                    ifindex: *i,
                    hw_mac: Some(m.clone()),
                    bus_hint: Some(format!("pci:0000:00:{i:02x}.0")),
                    physical: true,
                    up: *up,
                })
                .collect()
        }
        fn name(&self, i: u32) -> String {
            self.0.lock().unwrap()[&i].0.clone()
        }
    }
    struct Ops<'a>(&'a FakeKernel);
    impl LinkOps for Ops<'_> {
        fn set_up(&mut self, name: &str, up: bool) -> std::result::Result<(), String> {
            let mut k = self.0 .0.lock().unwrap();
            let l = k.values_mut().find(|l| l.0 == name).ok_or("no device")?;
            l.2 = up;
            Ok(())
        }
        fn rename(&mut self, from: &str, to: &str) -> std::result::Result<(), String> {
            let mut k = self.0 .0.lock().unwrap();
            if k.values().any(|l| l.0 == to) {
                return Err("exists".into());
            }
            let l = k.values_mut().find(|l| l.0 == from).ok_or("no device")?;
            if l.2 {
                return Err("busy".into());
            }
            l.0 = to.into();
            Ok(())
        }
    }

    async fn store_wan_lan() -> ConfigStore {
        let st = ConfigStore::open_in_memory().await.unwrap();
        st.set_interface_role("ens18", Some("wan")).await.unwrap();
        st.set_interface_role("ens19", Some("lan")).await.unwrap();
        st
    }

    #[tokio::test]
    async fn first_boot_learns_then_a_slot_move_and_a_swap_are_restored() {
        let st = store_wan_lan().await;
        // as installed: learn
        let k = FakeKernel::new(&[(2, "ens18", A), (3, "ens19", B)]);
        let r = restore_with(&st, true, &mut Ops(&k), &|| k.observe(), None).await.unwrap();
        assert_eq!(r.learned.len(), 2, "{r:?}");
        assert!(r.renames.is_empty() && r.error.is_none());
        // same disk, NICs on other slots: names come back, nothing new learned
        let k = FakeKernel::new(&[(2, "enp0s3", A), (3, "enp0s4", B)]);
        let r = restore_with(&st, true, &mut Ops(&k), &|| k.observe(), None).await.unwrap();
        assert_eq!(r.error, None);
        assert_eq!((k.name(2), k.name(3)), ("ens18".into(), "ens19".into()));
        assert!(r.learned.is_empty());
        assert_eq!(st.nic_boot_report().await.unwrap().unwrap().renames.len(), 2, "the UI sees the moved NICs");
        // swapped names
        let k = FakeKernel::new(&[(2, "ens19", A), (3, "ens18", B), (4, "ens20", C)]);
        let r = restore_with(&st, true, &mut Ops(&k), &|| k.observe(), None).await.unwrap();
        assert_eq!((k.name(2), k.name(3)), ("ens18".into(), "ens19".into()));
        assert_eq!(r.learned.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["ens20"]);
        // the configuration was never rewritten: roles still name ens18 / ens19
        let roles: BTreeMap<_, _> = st.interface_roles().await.unwrap().into_iter().collect();
        assert_eq!(roles.get("ens18").map(String::as_str), Some("wan"));
        assert_eq!(roles.get("ens19").map(String::as_str), Some("lan"));
    }

    #[tokio::test]
    async fn an_upgraded_box_that_already_lost_its_names_learns_nothing() {
        let st = store_wan_lan().await;
        let k = FakeKernel::new(&[(2, "enp0s3", A), (3, "enp0s4", B)]);
        let r = restore_with(&st, true, &mut Ops(&k), &|| k.observe(), None).await.unwrap();
        assert!(r.learned.is_empty() && r.renames.is_empty());
        assert!(r.warnings.iter().any(|w| w.kind == NicWarningKind::LearnHeld));
        assert!(r.warnings.iter().any(|w| w.kind == NicWarningKind::NoIdentity));
        assert!(st.nic_pins().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn outside_boot_an_up_link_is_not_renamed_and_no_report_is_overwritten() {
        let st = store_wan_lan().await;
        let k = FakeKernel::new(&[(2, "ens18", A), (3, "ens19", B)]);
        restore_with(&st, true, &mut Ops(&k), &|| k.observe(), None).await.unwrap();
        let before = st.nic_boot_report().await.unwrap().unwrap();
        let k = FakeKernel::new(&[(2, "ens19", A), (3, "ens18", B)]);
        k.0.lock().unwrap().get_mut(&2).unwrap().2 = true;
        let r = restore_with(&st, false, &mut Ops(&k), &|| k.observe(), None).await.unwrap();
        assert!(r.error.as_deref().unwrap().contains("up"), "{r:?}");
        assert_eq!((k.name(2), k.name(3)), ("ens19".into(), "ens18".into()), "untouched");
        assert_eq!(st.nic_boot_report().await.unwrap().unwrap(), before);
        // and the guard sees the danger
        let pins = st.nic_pins().await.unwrap();
        let c = nic_identity::check(&pins, &k.observe(), &config_names(&st).await.unwrap());
        assert_eq!(c.misassigned, vec!["ens18", "ens19"]);
    }

    #[tokio::test]
    async fn config_names_cover_members_parents_and_created_devices() {
        let st = store_wan_lan().await;
        let mut cfg = NetConfig::load(&st).await.unwrap();
        cfg.vlans.push(crate::netconf::VlanConfig {
            name: "ens18.7".into(),
            parent: "ens18".into(),
            vlan_id: 7,
            protocol: "802.1q".into(),
            enabled: true,
            description: None,
        });
        cfg.save(&st).await.unwrap();
        let n = config_names(&st).await.unwrap();
        assert!(n.virtual_names.contains("ens18.7") && n.used.contains("ens18"));
        assert_eq!(n.nic_names().into_iter().collect::<Vec<_>>(), vec!["ens18", "ens19"]);
    }

    #[test]
    fn the_ioctl_answers_nothing_for_a_missing_or_bad_name() {
        assert_eq!(ioctl_perm_mac("nosuchdev0"), None);
        assert_eq!(ioctl_perm_mac(""), None);
        assert_eq!(ioctl_perm_mac("a-name-much-too-long"), None);
    }
}
