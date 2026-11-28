use super::*;

const A: &str = "52:54:00:aa:00:01";
const B: &str = "52:54:00:aa:00:02";
const C: &str = "52:54:00:aa:00:03";
const X: &str = "52:54:00:ee:00:09";

fn o(name: &str, idx: u32, mac: &str, bus: &str) -> NicObservation {
    NicObservation {
        name: name.into(),
        ifindex: idx,
        hw_mac: Some(mac.into()),
        bus_hint: Some(bus.into()),
        physical: true,
        up: false,
    }
}
fn virt(name: &str, idx: u32) -> NicObservation {
    NicObservation {
        name: name.into(),
        ifindex: idx,
        hw_mac: None,
        bus_hint: None,
        physical: false,
        up: false,
    }
}
fn pin(name: &str, mac: &str) -> Pin {
    Pin {
        name: name.into(),
        hw_mac: mac.into(),
        bus_hint: None,
        source: "learned".into(),
        recorded_at: 1,
    }
}
fn wan_lan() -> ConfigNames {
    let mut n = ConfigNames::default();
    n.roles.insert("ens18".into(), "wan".into());
    n.roles.insert("ens19".into(), "lan".into());
    n.used.extend(["ens18".to_string(), "ens19".to_string()]);
    n
}
fn kinds(w: &[NicWarning]) -> Vec<NicWarningKind> {
    w.iter().map(|w| w.kind).collect()
}

/// A kernel that enforces what the real one does: unique names, rename only while down.
#[derive(Default)]
struct Kernel {
    links: BTreeMap<u32, (String, bool)>,
    fail_rename_to: Option<String>,
    fail_every_rename_after: Option<usize>,
    renames: usize,
    log: Vec<String>,
}
impl Kernel {
    fn from(obs: &[NicObservation]) -> Self {
        Kernel {
            links: obs
                .iter()
                .map(|o| (o.ifindex, (o.name.clone(), o.up)))
                .collect(),
            ..Default::default()
        }
    }
    fn name_of(&self, idx: u32) -> &str {
        &self.links[&idx].0
    }
    fn idx(&self, name: &str) -> Option<u32> {
        self.links
            .iter()
            .find(|(_, (n, _))| n == name)
            .map(|(i, _)| *i)
    }
}
impl LinkOps for Kernel {
    fn set_up(&mut self, name: &str, up: bool) -> std::result::Result<(), String> {
        let i = self.idx(name).ok_or("no such device")?;
        self.links.get_mut(&i).unwrap().1 = up;
        self.log
            .push(format!("{name} {}", if up { "up" } else { "down" }));
        Ok(())
    }
    fn rename(&mut self, from: &str, to: &str) -> std::result::Result<(), String> {
        self.renames += 1;
        if self
            .fail_every_rename_after
            .is_some_and(|n| self.renames > n)
        {
            return Err("EPERM".into());
        }
        if self.fail_rename_to.as_deref() == Some(to) {
            self.fail_rename_to = None; // the kernel refuses once (the way back works)
            return Err("File exists (altname)".into());
        }
        let i = self.idx(from).ok_or("no such device")?;
        if self.idx(to).is_some() {
            return Err(format!("{to}: name taken"));
        }
        if self.links[&i].1 {
            return Err("Device or resource busy (up)".into());
        }
        self.links.get_mut(&i).unwrap().0 = to.into();
        self.log.push(format!("{from}->{to}"));
        Ok(())
    }
}

#[test]
fn names_that_match_their_pins_change_nothing() {
    let obs = [
        o("ens18", 2, A, "pci:0000:00:12.0"),
        o("ens19", 3, B, "pci:0000:00:13.0"),
    ];
    let p = plan_restore(&[pin("ens18", A), pin("ens19", B)], &obs, &wan_lan());
    assert_eq!(p, RestorePlan::default());
    let c = check(&[pin("ens18", A), pin("ens19", B)], &obs, &wan_lan());
    assert!(c.warnings.is_empty() && c.misassigned.is_empty(), "{c:?}");
    assert_eq!(c.verified, vec!["ens18", "ens19"]);
}

#[test]
fn nics_on_other_pci_slots_get_their_names_back() {
    let obs = [
        o("enp0s3", 2, A, "pci:0000:00:03.0"),
        o("enp0s4", 3, B, "pci:0000:00:04.0"),
    ];
    let pins = [pin("ens18", A), pin("ens19", B)];
    let p = plan_restore(&pins, &obs, &wan_lan());
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    let got: Vec<_> = p
        .renames
        .iter()
        .map(|r| (r.from.as_str(), r.to.as_str(), r.role.as_deref()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("enp0s3", "ens18", Some("wan")),
            ("enp0s4", "ens19", Some("lan"))
        ]
    );
    // before the restore, the configuration would find nothing: check says so, but it is not unsafe
    let c = check(&pins, &obs, &wan_lan());
    assert!(c.misassigned.is_empty());
    assert_eq!(
        kinds(&c.warnings),
        vec![NicWarningKind::Moved, NicWarningKind::Moved]
    );
    let mut k = Kernel::from(&obs);
    let x = execute(&p.renames, &obs, &mut k, true);
    assert_eq!(x.error, None);
    assert_eq!((k.name_of(2), k.name_of(3)), ("ens18", "ens19"));
}

#[test]
fn a_wan_lan_name_swap_is_undone_through_temporary_names() {
    // the kernel hands out the two names the other way round
    let obs = [
        o("ens18", 2, B, "pci:0000:00:12.0"),
        o("ens19", 3, A, "pci:0000:00:13.0"),
    ];
    let pins = [pin("ens18", A), pin("ens19", B)];
    // unrestored, this is the dangerous state: WAN settings on the LAN cable
    let c = check(&pins, &obs, &wan_lan());
    assert_eq!(c.misassigned, vec!["ens18", "ens19"]);
    assert!(c.verified.is_empty());
    let p = plan_restore(&pins, &obs, &wan_lan());
    assert_eq!(p.renames.len(), 2);
    assert!(p.warnings.is_empty());
    let mut k = Kernel::from(&obs);
    let x = execute(&p.renames, &obs, &mut k, true);
    assert_eq!(x.error, None, "{:?}", k.log);
    assert_eq!(
        (k.name_of(3), k.name_of(2)),
        ("ens18", "ens19"),
        "{:?}",
        k.log
    );
    assert!(k.log.iter().any(|l| l.contains(TMP_PREFIX)));
    let after: Vec<_> = [o("ens18", 3, A, "x"), o("ens19", 2, B, "y")].to_vec();
    let c = check(&pins, &after, &wan_lan());
    assert!(c.misassigned.is_empty() && c.warnings.is_empty(), "{c:?}");
}

#[test]
fn a_three_way_cycle_is_restored() {
    let obs = [
        o("eth0", 1, B, "1"),
        o("eth1", 2, C, "2"),
        o("eth2", 3, A, "3"),
    ];
    let pins = [pin("eth0", A), pin("eth1", B), pin("eth2", C)];
    let p = plan_restore(&pins, &obs, &ConfigNames::default());
    assert_eq!(p.renames.len(), 3);
    let mut k = Kernel::from(&obs);
    assert_eq!(execute(&p.renames, &obs, &mut k, true).error, None);
    assert_eq!(
        (k.name_of(3), k.name_of(1), k.name_of(2)),
        ("eth0", "eth1", "eth2")
    );
}

#[test]
fn a_shared_mac_is_never_guessed_but_the_bus_position_can_separate_it() {
    let obs = [
        o("eth1", 1, A, "usb:1-1@pci:0000:00:14.0"),
        o("eth2", 2, A, "usb:1-2@pci:0000:00:14.0"),
    ];
    let p = plan_restore(&[pin("eth0", A)], &obs, &ConfigNames::default());
    assert!(p.renames.is_empty());
    assert_eq!(kinds(&p.warnings), vec![NicWarningKind::Ambiguous]);
    let mut q = pin("eth0", A);
    q.bus_hint = Some("usb:1-2@pci:0000:00:14.0".into());
    let p = plan_restore(&[q], &obs, &ConfigNames::default());
    assert_eq!(p.renames.len(), 1);
    assert_eq!(
        (p.renames[0].from.as_str(), p.renames[0].to.as_str()),
        ("eth2", "eth0")
    );
}

#[test]
fn a_missing_or_replaced_nic_changes_nothing_and_is_reported() {
    let p = plan_restore(&[pin("ens19", B)], &[o("ens18", 2, A, "x")], &wan_lan());
    assert!(p.renames.is_empty());
    assert_eq!(kinds(&p.warnings), vec![NicWarningKind::Missing]);
    assert!(
        p.warnings[0].message.contains("LAN (ens19)"),
        "{}",
        p.warnings[0].message
    );
    // a new card on the same name (pinned card gone): keeps the configuration, says so loudly
    let obs = [o("ens18", 2, A, "x"), o("ens19", 3, X, "y")];
    let pins = [pin("ens18", A), pin("ens19", B)];
    let p = plan_restore(&pins, &obs, &wan_lan());
    assert!(p.renames.is_empty());
    assert_eq!(kinds(&p.warnings), vec![NicWarningKind::MacMismatch]);
    assert!(p.warnings[0].message.contains(X) && p.warnings[0].message.contains("re-pin"));
    let c = check(&pins, &obs, &wan_lan());
    assert!(
        c.misassigned.is_empty(),
        "an unknown card on a name is the old behaviour, not a cross-wiring"
    );
    assert_eq!(c.verified, vec!["ens18"]);
}

#[test]
fn an_unknown_nic_on_a_pinned_name_is_parked_so_the_pinned_nic_gets_it() {
    // the WAN card moved to enp0s5 and a new, never pinned card came up as ens18
    let obs = [
        o("ens18", 2, X, "a"),
        o("enp0s5", 3, A, "b"),
        o("ens19", 4, B, "c"),
    ];
    let pins = [pin("ens18", A), pin("ens19", B)];
    let c = check(&pins, &obs, &wan_lan());
    assert_eq!(
        c.misassigned,
        vec!["ens18"],
        "WAN settings would land on the unknown card"
    );
    let p = plan_restore(&pins, &obs, &wan_lan());
    let got: Vec<_> = p
        .renames
        .iter()
        .map(|r| (r.from.as_str(), r.to.as_str(), r.why))
        .collect();
    assert_eq!(
        got,
        vec![
            ("enp0s5", "ens18", RenameWhy::Restore),
            ("ens18", "pxpark0", RenameWhy::Park)
        ]
    );
    assert_eq!(kinds(&p.warnings), vec![NicWarningKind::Parked]);
    let mut k = Kernel::from(&obs);
    assert_eq!(execute(&p.renames, &obs, &mut k, true).error, None);
    assert_eq!((k.name_of(3), k.name_of(2)), ("ens18", "pxpark0"));
}

#[test]
fn a_blocked_rename_blocks_the_renames_that_depended_on_it() {
    // WAN's NIC sits on ens19 and must go to ens18, which a bridge holds: blocked.
    // LAN's NIC sits on enp0s4 and needs ens19, which only frees up if WAN moves: blocked too,
    // otherwise two NICs would end up called ens19.
    let obs = [
        virt("ens18", 9),
        o("ens19", 2, A, "a"),
        o("enp0s4", 3, B, "b"),
    ];
    let pins = [pin("ens18", A), pin("ens19", B)];
    let p = plan_restore(&pins, &obs, &wan_lan());
    assert!(p.renames.is_empty(), "{:?}", p.renames);
    assert_eq!(
        kinds(&p.warnings),
        vec![NicWarningKind::Blocked, NicWarningKind::Blocked]
    );
    assert!(p.warnings[0].message.contains("virtual"));
    assert!(p.warnings[1].message.contains("stays where it is"));
}

#[test]
fn two_pins_on_one_nic_are_not_guessed() {
    let p = plan_restore(
        &[pin("eth0", A), pin("eth5", A)],
        &[o("eth9", 1, A, "x")],
        &ConfigNames::default(),
    );
    assert!(p.renames.is_empty());
    assert_eq!(
        kinds(&p.warnings),
        vec![NicWarningKind::DuplicatePin, NicWarningKind::DuplicatePin]
    );
}

#[test]
fn configured_ports_without_identity_are_reported_but_virtual_ones_are_not() {
    let mut n = wan_lan();
    n.roles.insert("bond0.100".into(), "opt1".into());
    n.used.insert("bond0".into());
    n.virtual_names
        .extend(["bond0.100".to_string(), "bond0".to_string()]);
    n.used.insert("eth3".into()); // a bond member
    let p = plan_restore(&[], &[o("ens18", 1, A, "x"), o("ens19", 2, B, "y")], &n);
    assert_eq!(kinds(&p.warnings), vec![NicWarningKind::NoIdentity]);
    assert_eq!(p.warnings[0].interface, "eth3");
}

#[test]
fn learning_records_unpinned_nics_only_while_the_configuration_matches_them() {
    let obs = [
        o("ens18", 1, A, "a"),
        o("ens19", 2, B, "b"),
        o("ens20", 3, C, "c"),
        virt("br0", 4),
    ];
    let (v, held) = learn_candidates(&[], &obs, &wan_lan(), 7);
    assert!(held.is_none());
    assert_eq!(
        v.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        vec!["ens18", "ens19", "ens20"]
    );
    assert!(v
        .iter()
        .all(|p| p.source == "learned" && p.recorded_at == 7));
    // an upgraded box whose names already moved: learning would pin the wrong state
    let moved = [o("enp0s3", 1, A, "a"), o("enp0s4", 2, B, "b")];
    let (v, held) = learn_candidates(&[], &moved, &wan_lan(), 7);
    assert!(v.is_empty());
    let h = held.unwrap();
    assert_eq!(h.kind, NicWarningKind::LearnHeld);
    assert!(h.message.contains("ens18, ens19"), "{}", h.message);
    // pinned names, pinned MACs, shared MACs and parked NICs are never learned
    let obs = [
        o("ens18", 1, A, "a"),
        o("ens19", 2, B, "b"),
        o("eth7", 3, A, "c"),
        o("eth8", 4, X, "d"),
        o("eth9", 5, X, "e"),
        o("pxpark0", 6, C, "f"),
    ];
    let (v, _) = learn_candidates(&[pin("ens18", A), pin("ens19", B)], &obs, &wan_lan(), 7);
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn renames_of_up_links_happen_only_in_the_boot_pass() {
    let mut obs = vec![o("enp0s3", 2, A, "a"), o("enp0s4", 3, B, "b")];
    obs[0].up = true;
    let p = plan_restore(&[pin("ens18", A), pin("ens19", B)], &obs, &wan_lan());
    let mut k = Kernel::from(&obs);
    let x = execute(&p.renames, &obs, &mut k, false);
    assert!(x.error.unwrap().contains("enp0s3 up"));
    assert!(
        x.done.is_empty() && k.log.is_empty(),
        "nothing touched: {:?}",
        k.log
    );
    let mut k = Kernel::from(&obs);
    let x = execute(&p.renames, &obs, &mut k, true);
    assert_eq!(x.error, None);
    assert_eq!(
        k.links[&2],
        ("ens18".to_string(), true),
        "it comes back up under its name"
    );
    assert_eq!(k.links[&3], ("ens19".to_string(), false));
}

#[test]
fn a_refused_rename_puts_every_nic_back() {
    let mut obs = vec![o("ens18", 2, B, "a"), o("ens19", 3, A, "b")];
    obs[1].up = true;
    let p = plan_restore(&[pin("ens18", A), pin("ens19", B)], &obs, &wan_lan());
    let mut k = Kernel::from(&obs);
    k.fail_rename_to = Some("ens19".into()); // e.g. an altname of another device
    let x = execute(&p.renames, &obs, &mut k, true);
    assert!(x.error.as_deref().unwrap().contains("altname"));
    assert!(x.rolled_back && x.done.is_empty());
    assert_eq!(k.links[&2], ("ens18".to_string(), false));
    assert_eq!(
        k.links[&3],
        ("ens19".to_string(), true),
        "back on its name and up again: {:?}",
        k.log
    );
    // a kernel that also refuses the way back: reported as not rolled back
    let mut k = Kernel::from(&obs);
    k.fail_every_rename_after = Some(3);
    let x = execute(&p.renames, &obs, &mut k, true);
    assert!(x.error.is_some() && !x.rolled_back);
}

#[test]
fn report_lines_name_the_role_the_old_name_and_the_failure() {
    let r = BootReport {
        renames: vec![LinkRename {
            ifindex: 2,
            from: "enp0s3".into(),
            to: "ens18".into(),
            hw_mac: Some(A.into()),
            why: RenameWhy::Restore,
            role: Some("wan".into()),
        }],
        learned: vec![pin("ens20", C)],
        error: Some("x".into()),
        rolled_back: true,
        ..Default::default()
    };
    let l = r.lines();
    assert!(
        l[0].contains("WAN port came up as enp0s3; renamed back to ens18"),
        "{l:?}"
    );
    assert!(l[1].contains("recorded ens20"));
    assert!(l[2].contains("every NIC keeps the name it came up with"));
}

#[test]
fn mac_names_and_bus_hints() {
    assert_eq!(
        normalize_mac("AA-BB-CC-DD-EE-0F").as_deref(),
        Some("aa:bb:cc:dd:ee:0f")
    );
    assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
    assert_eq!(normalize_mac("nonsense"), None);
    assert_eq!(
        parse_ethtool_perm("Permanent address: AA:BB:CC:DD:EE:FF\n").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert!(valid_pin_name("enp0s31f6") && !valid_pin_name("pxpark1") && !valid_pin_name("a/b"));
    assert!(!valid_pin_name("sixteen-chars-xx"));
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
            Path::new("/sys/devices/pci0000:00/0000:00:12.0/virtio2"),
            Some("virtio")
        )
        .as_deref(),
        Some("virtio:virtio2@pci:0000:00:12.0")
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
fn observe_reads_a_fake_sysfs() {
    let d = tempfile::tempdir().unwrap();
    let net = d.path().join("net");
    let pci = d
        .path()
        .join("devices/pci0000:00/0000:00:1c.0/0000:02:00.0");
    std::fs::create_dir_all(&pci).unwrap();
    std::fs::create_dir_all(net.join("eth3")).unwrap();
    std::os::unix::fs::symlink(&pci, net.join("eth3/device")).unwrap();
    std::fs::write(net.join("eth3/ifindex"), "4\n").unwrap();
    std::fs::write(net.join("eth3/flags"), "0x1003\n").unwrap();
    std::fs::create_dir_all(net.join("br0")).unwrap();
    std::fs::write(net.join("br0/flags"), "0x1002\n").unwrap();
    let v = observe_from(&net, &|n, _| (n == "eth3").then(|| A.to_string()));
    let eth3 = v.iter().find(|x| x.name == "eth3").unwrap();
    assert_eq!(
        (
            eth3.ifindex,
            eth3.up,
            eth3.physical,
            eth3.hw_mac.as_deref(),
            eth3.bus_hint.as_deref()
        ),
        (4, true, true, Some(A), Some("pci:0000:02:00.0"))
    );
    let br = v.iter().find(|x| x.name == "br0").unwrap();
    assert!(!br.physical && !br.up && br.hw_mac.is_none());
}

#[tokio::test]
async fn pins_and_the_boot_report_persist_and_are_not_configuration() {
    let st = ConfigStore::open_in_memory().await.unwrap();
    st.save_nic_pin(&pin("ens18", A)).await.unwrap();
    assert!(st.save_nic_pin(&pin("pxpark0", B)).await.is_err());
    assert!(st.save_nic_pin(&pin("ens19", "AA:BB")).await.is_err());
    // learned pins never take a pinned name or MAC
    let stored = st
        .record_learned_pins(&[pin("ens18", C), pin("ens30", A), pin("ens19", B)])
        .await
        .unwrap();
    assert_eq!(stored, vec![pin("ens19", B)]);
    assert_eq!(
        st.nic_pins().await.unwrap(),
        vec![pin("ens18", A), pin("ens19", B)]
    );
    let rep = BootReport {
        checked_at: 5,
        boot: true,
        learned: vec![pin("ens19", B)],
        ..Default::default()
    };
    st.save_nic_boot_report(&rep).await.unwrap();
    assert_eq!(st.nic_boot_report().await.unwrap(), Some(rep));
    // configuration history neither carries nor rewinds them
    let doc = st.export_json().await.unwrap();
    assert!(doc["tables"].get("nic_pins").is_none(), "{}", doc["tables"]);
    assert!(doc["tables"].get("nic_identity_state").is_none());
    let rev = st.snapshot("test", "before").await.unwrap();
    assert!(st.remove_nic_pin("ens19").await.unwrap());
    st.save_nic_pin(&pin("ens40", C)).await.unwrap();
    st.restore_revision(rev, "test").await.unwrap();
    assert_eq!(
        st.nic_pins().await.unwrap(),
        vec![pin("ens18", A), pin("ens40", C)]
    );
    assert!(!st.remove_nic_pin("nope").await.unwrap());
}

#[tokio::test]
async fn pinning_a_live_nic_refuses_what_it_cannot_prove() {
    let st = ConfigStore::open_in_memory().await.unwrap();
    let mut nomac = o("eth5", 5, A, "z");
    nomac.hw_mac = None;
    let obs = vec![
        o("ens18", 1, A, "a"),
        o("ens19", 2, B, "b"),
        virt("br0", 3),
        nomac,
    ];
    let e = |r: Result<Pin>| r.unwrap_err().to_string();
    assert!(e(pin_live(&st, "eth9", &obs, "assigned", false).await).contains("Invalid"));
    assert!(e(pin_live(&st, "br0", &obs, "assigned", false).await).contains("virtual"));
    assert!(e(pin_live(&st, "eth5", &obs, "assigned", false).await).contains("no permanent MAC"));
    let p = pin_live(&st, "ens18", &obs, "assigned", false)
        .await
        .unwrap();
    assert_eq!((p.hw_mac.as_str(), p.source.as_str()), (A, "assigned"));
    // the same again is a no-op, another name for the same NIC is refused
    assert_eq!(
        pin_live(&st, "ens18", &obs, "manual", false)
            .await
            .unwrap()
            .source,
        "assigned"
    );
    let moved = vec![o("ens20", 1, A, "a")];
    assert!(e(pin_live(&st, "ens20", &moved, "assigned", false).await)
        .contains("already pinned as ens18"));
    // a replaced card: refused unless re-pinned explicitly
    let replaced = vec![o("ens18", 7, X, "a")];
    assert!(e(pin_live(&st, "ens18", &replaced, "assigned", false).await).contains("re-pin"));
    let p = pin_live(&st, "ens18", &replaced, "manual", true)
        .await
        .unwrap();
    assert_eq!(p.hw_mac, X);
    assert_eq!(st.nic_pins().await.unwrap()[0].hw_mac, X);
}
