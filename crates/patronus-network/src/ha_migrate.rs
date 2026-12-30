//! Moving a pair from the v1 fence controller to HA v2 by the normal update (brief item 4).
//!
//! v1 keeps what it needs for the WAN in an operator file (`/etc/patronus/ha-fence.site`: this member's node name, the shared WAN
//! MAC, the shared secret) and learns the peer's node name only from the peer's messages (`/run/patronus/ha-peer`). v2 reads the same
//! facts from the store (`ha.gate.*`). The package's post-install step runs `patronus ha-sync migrate-v2`: it derives those keys
//! and switches `ha.v2` on in ONE step, and keeps the way back:
//!
//! * the old value (or its absence) of every key it touches is saved under `ha.v1_backup.*`; nothing of v1 is deleted;
//! * `migrate-v2 --revert` puts the keys back (and sets `ha.v2=0`, so no later update migrates again) and is refused once v2 has been applied on this member (`ha.v2.used_at` is written by
//!   the v2 applier the first time it applies): after that the new way is the way, and the way back is the previous package;
//! * it does nothing when `ha.v2` is already set (on or off): somebody decided, the migration never decides twice;
//! * a v1 pair keeps one VRID per address family (the old failover's virtual-router link-local belongs to the IPv6 one); v2 has ONE
//!   shared identity (one interface, one VRID) and refuses anything else, which left a migrated pair without an owner. The migration
//!   therefore puts every enabled carp virtual IP on the VRID of the first IPv4 one (the old VRIDs are saved under
//!   `ha.v1_backup.vips` and put back by `--revert`); virtual IPs on different interfaces cannot be unified by a program: that is an error
//!   which changes nothing, naming them;
//! * anything it cannot derive (no peer node name, a node name that is not this host's) is an error that changes nothing, so the
//!   member keeps running v1 and the message says which key to set by hand.

use crate::ha::{self, Vip};
use crate::lan;
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use std::collections::BTreeMap;

pub const SITE_FILE: &str = "/etc/patronus/ha-fence.site";
pub const PEER_STATUS: &str = "/run/patronus/ha-peer";
const BACKUP: &str = "ha.v1_backup.";
const TOUCHED: &str = "ha.v1_backup.keys";
const VIP_BACKUP: &str = "ha.v1_backup.vips";
pub const USED_AT: &str = "ha.v2.used_at";

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub set: BTreeMap<String, String>,
    pub notes: Vec<String>,
    /// virtual IPs whose VRID changes: (id, name, old, new); filled by `with_vips`
    pub vips: Vec<(i64, String, u8, u8)>,
}

/// Pure. The VRID changes that give a pair one shared identity (see the module text). Err: the virtual IPs sit on different interfaces.
pub fn vip_unify(vips: &[Vip]) -> Result<Vec<(i64, String, u8, u8)>> {
    let mut carp: Vec<&Vip> = vips
        .iter()
        .filter(|v| v.enabled && v.mode == "carp")
        .collect();
    carp.sort_by(|a, b| a.name.cmp(&b.name));
    let Some(first) = carp.first() else {
        return Ok(vec![]);
    };
    if let Some(o) = carp.iter().find(|v| v.interface != first.interface) {
        return Err(Error::Config(format!(
            "virtual IPs {:?} ({}) and {:?} ({}) are on different interfaces: HA v2 needs one interface with one VRID; move them to one interface first",
            first.name, first.interface, o.name, o.interface
        )));
    }
    let is_v4 = |v: &Vip| !v.address.contains(':');
    let target = carp.iter().find(|v| is_v4(v)).unwrap_or(first).vrid;
    Ok(carp
        .iter()
        .filter(|v| v.vrid != target)
        .map(|v| (v.id, v.name.clone(), v.vrid, target))
        .collect())
}

impl Plan {
    /// Add the virtual IP unification (reads the store's virtual IPs).
    pub async fn with_vips(mut self, store: &ConfigStore) -> Result<Plan> {
        let changes = vip_unify(&ha::list_vips(store).await?)?;
        for (_, n, o, t) in &changes {
            self.notes.push(format!(
                "virtual IP {n}: VRID {o} -> {t} (one shared identity)"
            ));
        }
        self.vips = changes;
        Ok(self)
    }
}

fn kv_lines(text: &str, sep: Option<char>) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match sep {
            Some(c) => {
                if let Some((k, v)) = l.split_once(c) {
                    m.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            None => {
                for w in l.split_whitespace() {
                    if let Some((k, v)) = w.split_once('=') {
                        m.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
    }
    m
}

/// Pure. `Ok(None)`: nothing to migrate (HA off, or `ha.v2` already decided). `Err`: v1 stays as it is, the text says what is missing.
pub fn plan(
    kv: &BTreeMap<String, String>,
    site: Option<&str>,
    peer_status: Option<&str>,
    peer_node_override: Option<&str>,
    hostname: &str,
) -> Result<Option<Plan>> {
    if kv.contains_key("ha.v2") || !kv.get("ha.enabled").is_some_and(|v| lan::flag(v)) {
        return Ok(None);
    }
    let mut set = BTreeMap::new();
    let mut notes = Vec::new();
    set.insert("ha.v2".to_string(), "1".to_string());
    match site {
        None => notes
            .push("no fence site file: HA v2 without the WAN gate (v1 had no WAN binding)".into()),
        Some(text) => {
            let s = kv_lines(text, Some('='));
            let get = |k: &str| {
                s.get(k)
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .ok_or_else(|| Error::Config(format!("fence site file: {k} is not set")))
            };
            let node = get("node")?;
            if !hostname.is_empty() && node != hostname {
                return Err(Error::Config(format!(
                    "fence site file names this member {node:?} but the host name is {hostname:?}: the gate ranks the members by host name; make them equal first"
                )));
            }
            let peer = match peer_node_override.map(str::trim).filter(|v| !v.is_empty()) {
                Some(p) => p.to_string(),
                None => peer_status
                    .map(|t| kv_lines(t, None))
                    .and_then(|m| m.get("node").cloned())
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        Error::Config(
                            "the peer's node name is not known (no fresh /run/patronus/ha-peer): start the pair on v1 and run again, or pass --peer-node NAME".into(),
                        )
                    })?,
            };
            if peer == node {
                return Err(Error::Config(
                    "the peer's node name equals this member's".into(),
                ));
            }
            set.insert("ha.gate".into(), "1".into());
            set.insert("ha.gate.shared_mac".into(), get("wan_mac")?);
            set.insert("ha.gate.secret".into(), get("secret")?);
            set.insert("ha.gate.peer_node".into(), peer);
            notes.push("WAN gate derived from the fence site file and the peer status".into());
        }
    }
    Ok(Some(Plan {
        set,
        notes,
        vips: vec![],
    }))
}

/// Write the plan and the backup of what it replaces. Returns the keys written.
pub async fn apply(store: &ConfigStore, p: &Plan) -> Result<Vec<String>> {
    let cur = lan::settings_with_prefix(store, "ha.").await?;
    let mut touched = Vec::new();
    for (k, v) in &p.set {
        if let Some(old) = cur.get(k) {
            lan::set_setting(store, &format!("{BACKUP}{k}"), old).await?;
        }
        touched.push(k.clone());
        lan::set_setting(store, k, v).await?;
    }
    lan::set_setting(store, TOUCHED, &touched.join(",")).await?;
    if !p.vips.is_empty() {
        let saved: Vec<String> = p
            .vips
            .iter()
            .map(|(i, _, o, _)| format!("{i}:{o}"))
            .collect();
        lan::set_setting(store, VIP_BACKUP, &saved.join(",")).await?;
        for (id, _, _, new) in &p.vips {
            set_vrid(store, *id, *new).await?;
        }
    }
    Ok(touched)
}

async fn set_vrid(store: &ConfigStore, id: i64, vrid: u8) -> Result<()> {
    sqlx::query("UPDATE ha_vips SET vrid = ? WHERE id = ?")
        .bind(vrid as i64)
        .bind(id)
        .execute(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("set the VRID of virtual IP {id}: {e}")))?;
    Ok(())
}

/// Put the keys back as they were. Refused once v2 has been applied on this member.
pub async fn revert(store: &ConfigStore) -> Result<Vec<String>> {
    let cur = lan::settings_with_prefix(store, "ha.").await?;
    if let Some(t) = cur.get(USED_AT) {
        return Err(Error::Config(format!(
            "HA v2 has been in use on this member since {t}: the way back is the previous package, not this command"
        )));
    }
    let touched = cur
        .get(TOUCHED)
        .ok_or_else(|| Error::Config("there is no migration to take back".into()))?
        .clone();
    let mut back = Vec::new();
    for k in touched.split(',').filter(|k| !k.is_empty()) {
        match cur.get(&format!("{BACKUP}{k}")) {
            Some(old) => lan::set_setting(store, k, old).await?,
            None => lan::delete_setting(store, k).await?,
        }
        lan::delete_setting(store, &format!("{BACKUP}{k}")).await?;
        back.push(k.to_string());
    }
    lan::delete_setting(store, TOUCHED).await?;
    if let Some(v) = cur.get(VIP_BACKUP) {
        for it in v.split(',').filter(|x| !x.is_empty()) {
            if let Some((id, old)) = it.split_once(':') {
                if let (Ok(id), Ok(old)) = (id.parse::<i64>(), old.parse::<u8>()) {
                    set_vrid(store, id, old).await?;
                }
            }
        }
        lan::delete_setting(store, VIP_BACKUP).await?;
    }
    // decided: the next update does not migrate this member again behind the administrator's back
    lan::set_setting(store, "ha.v2", "0").await?;
    Ok(back)
}

/// Called by the v2 applier after a successful apply: the first time starts the clock that ends the way back.
pub async fn mark_used(store: &ConfigStore) {
    if lan::get_setting(store, USED_AT)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        let _ = lan::set_setting(store, USED_AT, &lan::now().to_string()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "# v1\nnode=alpha\nwan_dev=wan0\nlan_dev=lan0\nwan_mac=02:00:00:00:00:01\nlan_mac=02:00:00:00:00:02\nsecret=0123456789abcdef0123456789abcdef\n";
    const PEER: &str = "node=bravo gen=3 phase=backup master=0 wan_down=0 wan_fail=0\n";

    fn kv(p: &[(&str, &str)]) -> BTreeMap<String, String> {
        p.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn a_v1_pair_gets_its_gate_keys_from_the_site_file_and_the_peer_status() {
        let p = plan(
            &kv(&[("ha.enabled", "1")]),
            Some(SITE),
            Some(PEER),
            None,
            "alpha",
        )
        .unwrap()
        .unwrap();
        assert_eq!(p.set["ha.v2"], "1");
        assert_eq!(p.set["ha.gate"], "1");
        assert_eq!(p.set["ha.gate.shared_mac"], "02:00:00:00:00:01");
        assert_eq!(p.set["ha.gate.secret"], "0123456789abcdef0123456789abcdef");
        assert_eq!(p.set["ha.gate.peer_node"], "bravo");
    }

    #[test]
    fn the_migrated_keys_are_what_the_v2_gate_accepts() {
        let p = plan(
            &kv(&[("ha.enabled", "1")]),
            Some(SITE),
            Some(PEER),
            None,
            "alpha",
        )
        .unwrap()
        .unwrap();
        let g = crate::ha_v2::gate_settings(
            &p.set,
            "alpha",
            Some("wan0"),
            Some("02:00:00:00:00:09"),
            None,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(g.peer_node, "bravo");
        assert_eq!(g.shared_mac, "02:00:00:00:00:01");
    }

    #[test]
    fn nothing_happens_when_ha_is_off_or_v2_was_decided() {
        assert!(plan(&kv(&[]), Some(SITE), Some(PEER), None, "alpha")
            .unwrap()
            .is_none());
        assert!(plan(
            &kv(&[("ha.enabled", "1"), ("ha.v2", "0")]),
            Some(SITE),
            Some(PEER),
            None,
            "alpha"
        )
        .unwrap()
        .is_none());
        assert!(plan(
            &kv(&[("ha.enabled", "1"), ("ha.v2", "1")]),
            Some(SITE),
            Some(PEER),
            None,
            "alpha"
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn what_cannot_be_derived_is_an_error_that_names_it() {
        let e = plan(&kv(&[("ha.enabled", "1")]), Some(SITE), None, None, "alpha").unwrap_err();
        assert!(format!("{e}").contains("peer's node name"), "{e}");
        let ok = plan(
            &kv(&[("ha.enabled", "1")]),
            Some(SITE),
            None,
            Some("bravo"),
            "alpha",
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.set["ha.gate.peer_node"], "bravo");
        let e = plan(
            &kv(&[("ha.enabled", "1")]),
            Some(SITE),
            Some(PEER),
            None,
            "charlie",
        )
        .unwrap_err();
        assert!(format!("{e}").contains("host name"), "{e}");
        let e = plan(
            &kv(&[("ha.enabled", "1")]),
            Some("node=alpha\nwan_mac=02:00:00:00:00:01\n"),
            Some(PEER),
            None,
            "alpha",
        )
        .unwrap_err();
        assert!(format!("{e}").contains("secret"), "{e}");
        let e = plan(
            &kv(&[("ha.enabled", "1")]),
            Some(SITE),
            Some("node=alpha gen=1"),
            None,
            "alpha",
        )
        .unwrap_err();
        assert!(format!("{e}").contains("equals"), "{e}");
    }

    #[test]
    fn a_pair_without_a_site_file_gets_v2_without_the_gate() {
        let p = plan(&kv(&[("ha.enabled", "1")]), None, None, None, "alpha")
            .unwrap()
            .unwrap();
        assert_eq!(p.set.len(), 1);
        assert_eq!(p.set["ha.v2"], "1");
    }

    #[tokio::test]
    async fn the_way_back_restores_every_key_until_v2_has_been_used() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, "ha.enabled", "1").await.unwrap();
        lan::set_setting(&s, "ha.gate.secret", "old").await.unwrap();
        let before = lan::settings_with_prefix(&s, "ha.").await.unwrap();
        let kvs = before.clone();
        let p = plan(&kvs, Some(SITE), Some(PEER), None, "alpha")
            .unwrap()
            .unwrap();
        apply(&s, &p).await.unwrap();
        let during = lan::settings_with_prefix(&s, "ha.").await.unwrap();
        assert_eq!(during["ha.v2"], "1");
        assert_eq!(during["ha.v1_backup.ha.gate.secret"], "old");
        // a second run does nothing: ha.v2 is decided
        assert!(plan(&during, Some(SITE), Some(PEER), None, "alpha")
            .unwrap()
            .is_none());
        revert(&s).await.unwrap();
        let mut want = before.clone();
        want.insert("ha.v2".into(), "0".into());
        assert_eq!(lan::settings_with_prefix(&s, "ha.").await.unwrap(), want);
        assert!(plan(&want, Some(SITE), Some(PEER), None, "alpha")
            .unwrap()
            .is_none());
        lan::delete_setting(&s, "ha.v2").await.unwrap();

        apply(&s, &p).await.unwrap();
        mark_used(&s).await;
        let e = revert(&s).await.unwrap_err();
        assert!(format!("{e}").contains("previous package"), "{e}");
        assert_eq!(
            lan::get_setting(&s, "ha.v2").await.unwrap().as_deref(),
            Some("1")
        );
    }

    fn vip(id: i64, name: &str, addr: &str, vrid: u8, iface: &str) -> Vip {
        Vip {
            id,
            name: name.into(),
            interface: iface.into(),
            address: addr.into(),
            vrid,
            mode: "carp".into(),
            enabled: true,
            description: None,
        }
    }

    #[test]
    fn a_v1_pair_with_one_vrid_per_family_gets_one_identity() {
        let v = vec![
            vip(1, "gateway4", "10.0.0.1/24", 51, "@lan"),
            vip(2, "gateway6", "fda7::1/64", 52, "@lan"),
        ];
        assert_eq!(
            vip_unify(&v).unwrap(),
            vec![(2, "gateway6".to_string(), 52, 51)]
        );
        // already one identity: nothing
        let ok = vec![
            vip(1, "gateway4", "10.0.0.1/24", 51, "@lan"),
            vip(2, "gateway6", "fda7::1/64", 51, "@lan"),
        ];
        assert!(vip_unify(&ok).unwrap().is_empty());
        // different interfaces cannot be unified by a program: refused, naming both
        let bad = vec![
            vip(1, "gateway4", "10.0.0.1/24", 51, "@lan"),
            vip(2, "gateway6", "fda7::1/64", 52, "@wan"),
        ];
        let e = vip_unify(&bad).unwrap_err().to_string();
        assert!(
            e.contains("different interfaces") && e.contains("gateway6"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn the_unified_vrids_are_what_v2_accepts_and_the_way_back_restores_them() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, "ha.enabled", "1").await.unwrap();
        for (n, a, r) in [
            ("gateway4", "10.0.0.1/24", 51u8),
            ("gateway6", "fda7::1/64", 52u8),
        ] {
            ha::save_vip(
                &s,
                None,
                &ha::VipInput {
                    name: Some(n.into()),
                    interface: Some("@lan".into()),
                    address: Some(a.into()),
                    vrid: Some(r),
                    mode: Some("carp".into()),
                    enabled: Some(true),
                    description: None,
                },
            )
            .await
            .unwrap();
        }
        let kvs = lan::settings_with_prefix(&s, "ha.").await.unwrap();
        let p = plan(&kvs, None, None, None, "alpha")
            .unwrap()
            .unwrap()
            .with_vips(&s)
            .await
            .unwrap();
        assert_eq!(p.vips.len(), 1);
        apply(&s, &p).await.unwrap();
        let after = ha::list_vips(&s).await.unwrap();
        assert!(after.iter().all(|v| v.vrid == 51), "{after:?}");
        revert(&s).await.unwrap();
        let back = ha::list_vips(&s).await.unwrap();
        assert_eq!(back.iter().find(|v| v.name == "gateway6").unwrap().vrid, 52);
        assert_eq!(back.iter().find(|v| v.name == "gateway4").unwrap().vrid, 51);
    }
}
