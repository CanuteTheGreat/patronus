//! NIC offload tunables (pfSense System > Advanced > Networking, OPNsense Interfaces > Settings):
//! checksum, TCP segmentation, generic segmentation/receive, large receive, VLAN offload per interface.
//!
//! What is stored: one row per (interface, feature, on|off) in `nic_offload`. A row is a wish, absent
//! means "leave the driver default". The interface is a device name or a role (`@wan`, `@lan`, `@optN`).
//!
//! How it is made real: `ethtool -K DEV FEATURE on|off` from the `offload` applier (root, through
//! applyd), at every boot (Phase::Interfaces, after NIC identity has put the pinned names back and the
//! interfaces applier has run) and again by [`spawn`], a drift watcher that notices a driver reset or
//! link up that put a feature back and applies the stored wish again.
//!
//! Safety:
//! * the feature name is looked up in [`FEATURES`] (fixed list); only the fixed short name from that
//!   list is ever handed to ethtool, never user text; device names pass [`valid_dev`] and are always
//!   separate arguments (no shell),
//! * a feature the NIC marks `[fixed]` (or does not list at all) is refused when it is saved and
//!   never touched by the applier,
//! * every feature of every device is tried; failures are collected and reported together
//!   (the applier returns them as one error after it has done the rest).

use crate::lan::{self, invalid};
use crate::svc::{self, Coll, Field, Kind, Spec, Svc};
use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// (name for `ethtool -K`, name `ethtool -k` prints, what it is). The ONLY features that can be set.
pub const FEATURES: &[(&str, &str, &str)] = &[
    ("rx", "rx-checksumming", "receive checksum offload"),
    ("tx", "tx-checksumming", "transmit checksum offload"),
    ("sg", "scatter-gather", "scatter-gather"),
    (
        "tso",
        "tcp-segmentation-offload",
        "TCP segmentation offload (TSO)",
    ),
    (
        "gso",
        "generic-segmentation-offload",
        "generic segmentation offload (GSO)",
    ),
    (
        "gro",
        "generic-receive-offload",
        "generic receive offload (GRO)",
    ),
    (
        "lro",
        "large-receive-offload",
        "large receive offload (LRO)",
    ),
    ("rxvlan", "rx-vlan-offload", "VLAN receive offload"),
    ("txvlan", "tx-vlan-offload", "VLAN transmit offload"),
    ("rxhash", "receive-hashing", "receive hashing"),
];

const NAMES: [&str; 10] = [
    "rx", "tx", "sg", "tso", "gso", "gro", "lro", "rxvlan", "txvlan", "rxhash",
];

static FIELDS: [Field; 3] = [
    Field::new("interface", "Interface", Kind::Iface)
        .req()
        .help("device name (enp0s3) or role (@wan, @lan, @opt1)"),
    Field::new("feature", "Feature", Kind::Select(&NAMES))
        .req()
        .help("rx tx sg tso gso gro lro rxvlan txvlan rxhash (see the table below for what this NIC can change)"),
    Field::new("state", "State", Kind::Select(&["on", "off"])).req(),
];

static SPEC: Spec = Spec {
    slug: "offload",
    title: "NIC offload",
    blurb: "Switch hardware offload features of a network card on or off (checksum, TCP segmentation, \
            generic segmentation and receive, large receive, VLAN offload). Features the card marks as \
            fixed cannot be changed. The settings are applied at every start and again after a link \
            or driver reset.",
    applier: "offload",
    fields: &[],
    colls: &[Coll {
        key: "settings",
        title: "Offload settings",
        table: "nic_offload",
        fields: &FIELDS,
        unique: None,
    }],
    actions: &[("features", "Read NIC features")],
};

/// Device name as the kernel allows and nothing that could be an option or a path.
pub fn valid_dev(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 15
        && !d.starts_with('-')
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@'))
}

/// Short name from the allowlist (`gro`), also accepts the long name `ethtool -k` prints; None = not allowed.
pub fn feature_short(name: &str) -> Option<&'static str> {
    FEATURES
        .iter()
        .find(|(s, l, _)| *s == name || *l == name)
        .map(|(s, _, _)| *s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feat {
    pub on: bool,
    pub fixed: bool,
}

/// Parse `ethtool -k`: the features of [`FEATURES`] by short name. Sub-features (indented) are ignored.
pub fn parse_features(text: &str) -> BTreeMap<&'static str, Feat> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((short, _, _)) = FEATURES.iter().find(|(_, l, _)| *l == name.trim()) else {
            continue;
        };
        let rest = rest.trim();
        let on = rest.starts_with("on");
        if !on && !rest.starts_with("off") {
            continue;
        }
        out.insert(
            *short,
            Feat {
                on,
                fixed: rest.contains("[fixed]"),
            },
        );
    }
    out
}

/// The ethtool boundary (a fake in tests).
pub trait Ethtool: Send + Sync {
    /// `ethtool -k DEV` output.
    fn show(&self, dev: &str) -> Result<String>;
    /// `ethtool -K DEV FEATURE on|off` (FEATURE already from the allowlist).
    fn set(&self, dev: &str, feature: &str, on: bool) -> Result<()>;
}

pub struct SystemEthtool;

impl SystemEthtool {
    fn bin() -> Result<std::path::PathBuf> {
        crate::supervise::which("ethtool").ok_or_else(|| {
            Error::Service(
                "NIC offload needs ethtool, which is not installed (emerge sys-apps/ethtool)"
                    .into(),
            )
            .tag_missing("ethtool")
        })
    }
}

impl Ethtool for SystemEthtool {
    fn show(&self, dev: &str) -> Result<String> {
        if !valid_dev(dev) {
            return Err(invalid(format!("interface {dev:?}: not a device name")));
        }
        let o = std::process::Command::new(Self::bin()?)
            .env("LC_ALL", "C")
            .arg("-k")
            .arg(dev)
            .output()
            .map_err(|e| Error::Network(format!("ethtool: {e}")))?;
        if !o.status.success() {
            return Err(Error::Network(format!(
                "ethtool -k {dev}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }

    fn set(&self, dev: &str, feature: &str, on: bool) -> Result<()> {
        if !valid_dev(dev) || !NAMES.contains(&feature) {
            return Err(invalid(format!("offload {dev:?} {feature:?}")));
        }
        let o = std::process::Command::new(Self::bin()?)
            .env("LC_ALL", "C")
            .arg("-K")
            .arg(dev)
            .arg(feature)
            .arg(if on { "on" } else { "off" })
            .output()
            .map_err(|e| Error::Network(format!("ethtool: {e}")))?;
        if !o.status.success() {
            let e = String::from_utf8_lossy(&o.stderr);
            return Err(Error::Network(format!(
                "ethtool -K {dev} {feature} {}: {}",
                if on { "on" } else { "off" },
                e.trim()
            )));
        }
        Ok(())
    }
}

/// Physical and virtual devices ethtool could talk to (everything in /sys/class/net but `lo`).
pub fn live_devices() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n != "lo" && valid_dev(n))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.truncate(64);
    v
}

/// What is wanted: device -> short feature -> on. Roles resolve to their devices; a role with no
/// device contributes nothing. The row order wins when a device is named twice (later row).
pub async fn desired(store: &ConfigStore) -> Result<BTreeMap<String, BTreeMap<String, bool>>> {
    let mut out: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
    for r in svc::raw_rows(store, &SPEC.colls[0]).await? {
        let feature = r["feature"].as_str().unwrap_or("");
        let iface = r["interface"].as_str().unwrap_or("");
        let Some(short) = feature_short(feature) else {
            continue; // not on the list (a hand-edited store): never passed on
        };
        let on = r["state"].as_str() == Some("on");
        for dev in lan::resolve_iface(store, iface).await? {
            if valid_dev(&dev) {
                out.entry(dev).or_default().insert(short.into(), on);
            }
        }
    }
    Ok(out)
}

/// Make the kernel match `want` (device -> feature -> on). Returns what was done, what was skipped
/// with a warning, and the failures. Every device and feature is tried whatever happened before.
pub fn apply_with(
    eth: &dyn Ethtool,
    want: &BTreeMap<String, BTreeMap<String, bool>>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mut done, mut warn, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    for (dev, feats) in want {
        let text = match eth.show(dev) {
            Ok(t) => t,
            Err(e) => {
                warn.push(format!("offload: {dev}: not changed ({e})"));
                continue;
            }
        };
        let have = parse_features(&text);
        // switch features OFF first: turning checksum off drags TSO/GSO off with it, and a wish to
        // keep one of those on is then reported instead of being silently undone afterwards
        let mut order: Vec<(&String, &bool)> = feats.iter().collect();
        order.sort_by_key(|(_, on)| **on);
        for (f, on) in order {
            let Some(cur) = have.get(f.as_str()) else {
                failed.push(format!("{dev}: {f} is not offered by this card"));
                continue;
            };
            if cur.fixed {
                if cur.on != *on {
                    failed.push(format!(
                        "{dev}: {f} is fixed {} on this card and cannot be changed",
                        if cur.on { "on" } else { "off" }
                    ));
                }
                continue;
            }
            if cur.on == *on {
                continue;
            }
            let state = if *on { "on" } else { "off" };
            match eth.set(dev, f, *on) {
                Ok(()) => done.push(format!("{dev}: {f} {state}")),
                Err(e) => failed.push(format!("{dev}: {f} {state} failed ({e})")),
            }
        }
        // read back: what the kernel says now is the truth (ethtool exits 0 for some no-ops)
        if let Ok(t) = eth.show(dev) {
            let now = parse_features(&t);
            for (f, on) in feats {
                if let (Some(c), Some(b)) = (now.get(f.as_str()), have.get(f.as_str())) {
                    if !b.fixed
                        && c.on != *on
                        && !failed
                            .iter()
                            .any(|x| x.starts_with(&format!("{dev}: {f} ")))
                    {
                        failed.push(format!(
                            "{dev}: {f} stays {} (the driver did not accept {})",
                            if c.on { "on" } else { "off" },
                            if *on { "on" } else { "off" }
                        ));
                    }
                }
            }
        }
    }
    (done, warn, failed)
}

/// The live table: every device with the features of [`FEATURES`] it lists, the state, whether it is
/// fixed, and what is wished (`want`).
pub fn live_view(
    eth: &dyn Ethtool,
    devs: &[String],
    want: &BTreeMap<String, BTreeMap<String, bool>>,
) -> Value {
    let mut out = Vec::new();
    for d in devs {
        let Ok(t) = eth.show(d) else { continue };
        let have = parse_features(&t);
        if have.is_empty() {
            continue;
        }
        let feats: Vec<Value> = FEATURES
            .iter()
            .filter_map(|(s, _, what)| {
                have.get(s).map(|f| {
                    json!({
                        "name": s, "what": what, "on": f.on, "fixed": f.fixed,
                        "changeable": !f.fixed,
                        "wanted": want.get(d).and_then(|m| m.get(*s)).map(|b| if *b { "on" } else { "off" }),
                    })
                })
            })
            .collect();
        out.push(json!({"device": d, "features": feats}));
    }
    Value::Array(out)
}

pub struct OffloadSvc;

#[async_trait]
impl Svc for OffloadSvc {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    async fn save_row(
        &self,
        store: &ConfigStore,
        coll: &str,
        id: Option<i64>,
        body: &Value,
    ) -> Result<i64> {
        let c = svc::find_coll(&SPEC, coll)?;
        let rows = svc::raw_rows(store, c).await?;
        let cur = id.and_then(|i| rows.iter().find(|r| r["id"].as_i64() == Some(i)));
        let pick = |k: &str| -> String {
            body.get(k)
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .or_else(|| cur.and_then(|r| r[k].as_str().map(String::from)))
                .unwrap_or_default()
        };
        let (iface, feature) = (pick("interface"), pick("feature"));
        // names first: these are the errors a typo gets
        if !feature.is_empty() && !NAMES.contains(&feature.as_str()) {
            return Err(invalid(format!(
                "feature {feature:?} is not one that can be set (allowed: {})",
                NAMES.join(", ")
            )));
        }
        if !iface.is_empty() && !feature.is_empty() {
            let spec = lan::check_iface_spec(&iface)?;
            let devs = lan::resolve_iface(store, &spec).await?;
            let eth = SystemEthtool;
            let live = live_devices();
            for dev in &devs {
                if !valid_dev(dev) || !live.contains(dev) {
                    if spec.starts_with('@') {
                        continue; // the role names a device that is not plugged in right now
                    }
                    return Err(invalid(format!("interface {dev}: no such device here")));
                }
                let have = parse_features(&eth.show(dev)?);
                match have.get(feature.as_str()) {
                    None => {
                        return Err(invalid(format!(
                            "{feature} is not offered by {dev}: this card does not list it"
                        )))
                    }
                    Some(f) if f.fixed => {
                        return Err(invalid(format!(
                            "{feature} is fixed {} on {dev}: this card cannot change it",
                            if f.on { "on" } else { "off" }
                        )))
                    }
                    _ => {}
                }
            }
            if rows.iter().any(|r| {
                r["id"].as_i64() != id
                    && r["interface"].as_str() == Some(spec.as_str())
                    && r["feature"].as_str() == Some(feature.as_str())
            }) {
                return Err(invalid(format!(
                    "{spec} already has a setting for {feature}: change that one"
                )));
            }
        }
        svc::save_row(store, c, id, body).await
    }

    async fn action(&self, store: &ConfigStore, name: &str, _body: &Value) -> Result<Value> {
        if name != "features" {
            return Err(Error::Config(format!(
                "Invalid request: no action {name:?}"
            )));
        }
        let want = desired(store).await?;
        Ok(json!({"devices": live_view(&SystemEthtool, &live_devices(), &want)}))
    }
}

/// Applier: full state, idempotent; a failed feature does not stop the others.
pub struct OffloadApplier {
    eth: Arc<dyn Ethtool>,
}

impl Default for OffloadApplier {
    fn default() -> Self {
        Self {
            eth: Arc::new(SystemEthtool),
        }
    }
}

impl OffloadApplier {
    pub fn with_ethtool(eth: Arc<dyn Ethtool>) -> Self {
        Self { eth }
    }
}

#[async_trait]
impl Applier for OffloadApplier {
    fn name(&self) -> &'static str {
        "offload"
    }

    fn phase(&self) -> Phase {
        Phase::Interfaces
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let mut rep = ApplyReport::default();
        let want = desired(store).await?;
        if want.is_empty() {
            rep.applied("NIC offload: nothing set, drivers keep their defaults");
            return Ok(rep);
        }
        let eth = self.eth.clone();
        let (done, warn, failed) = tokio::task::spawn_blocking(move || apply_with(&*eth, &want))
            .await
            .map_err(|e| Error::Network(format!("offload: {e}")))?;
        for d in done {
            rep.applied(format!("NIC offload: {d}"));
        }
        if rep.applied.is_empty() {
            rep.applied("NIC offload: already as set");
        }
        for w in warn {
            rep.warn(w);
        }
        if !failed.is_empty() {
            return Err(Error::Network(format!(
                "NIC offload: {}",
                failed.join("; ")
            )));
        }
        Ok(rep)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        let mut s = String::new();
        for (dev, feats) in desired(store).await? {
            for (f, on) in feats {
                s.push_str(&format!(
                    "ethtool -K {dev} {f} {}\n",
                    if on { "on" } else { "off" }
                ));
            }
        }
        Ok(s)
    }

    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        let want = desired(store).await?;
        let n: usize = want.values().map(|m| m.len()).sum();
        Ok(json!({"settings_applied_to": want.keys().collect::<Vec<_>>(), "features_set": n}))
    }
}

/// Drift watcher (applyd): a driver reset or link up puts features back; look every `secs` and apply
/// the stored wish again when the kernel differs. Quiet when nothing is configured.
pub fn spawn(store: Arc<ConfigStore>, secs: u64) {
    tokio::spawn(async move {
        let a = OffloadApplier::default();
        let mut last = String::new();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            match a.apply(&store).await {
                Ok(r) => {
                    let s = r.applied.join("; ");
                    if s != last && !s.contains("nothing set") && !s.contains("already as set") {
                        tracing::info!("{s}");
                    }
                    last = s;
                }
                Err(e) => {
                    let s = e.to_string();
                    if s != last {
                        tracing::warn!("{s}");
                    }
                    last = s;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const SHOW: &str = "Features for enp0s3:\n\
rx-checksumming: on\n\
tx-checksumming: on\n\
\ttx-checksum-ipv4: off [fixed]\n\
scatter-gather: on\n\
tcp-segmentation-offload: on\n\
generic-segmentation-offload: on\n\
generic-receive-offload: on\n\
large-receive-offload: off [fixed]\n\
rx-vlan-offload: on\n\
tx-vlan-offload: off [fixed]\n\
receive-hashing: off\n";

    struct Fake {
        text: Mutex<String>,
        calls: Mutex<Vec<String>>,
        fail: Vec<&'static str>,
        stick: Vec<&'static str>,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                text: Mutex::new(SHOW.into()),
                calls: Mutex::new(vec![]),
                fail: vec![],
                stick: vec![],
            }
        }
    }
    impl Ethtool for Fake {
        fn show(&self, dev: &str) -> Result<String> {
            if dev == "gone0" {
                return Err(Error::Network(
                    "Cannot get device features: No such device".into(),
                ));
            }
            Ok(self.text.lock().unwrap().clone())
        }
        fn set(&self, dev: &str, f: &str, on: bool) -> Result<()> {
            self.calls.lock().unwrap().push(format!("{dev} {f} {on}"));
            if self.fail.contains(&f) {
                return Err(Error::Network("Operation not supported".into()));
            }
            if self.stick.contains(&f) {
                return Ok(());
            }
            let long = FEATURES.iter().find(|x| x.0 == f).unwrap().1;
            let mut t = self.text.lock().unwrap();
            *t = t
                .lines()
                .map(|l| {
                    if l.starts_with(&format!("{long}:")) {
                        format!("{long}: {}", if on { "on" } else { "off" })
                    } else {
                        l.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            Ok(())
        }
    }

    fn want(items: &[(&str, &str, bool)]) -> BTreeMap<String, BTreeMap<String, bool>> {
        let mut m: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
        for (d, f, on) in items {
            m.entry((*d).into()).or_default().insert((*f).into(), *on);
        }
        m
    }

    #[test]
    fn parses_state_and_fixed_and_ignores_subfeatures() {
        let p = parse_features(SHOW);
        assert_eq!(
            p["gro"],
            Feat {
                on: true,
                fixed: false
            }
        );
        assert_eq!(
            p["lro"],
            Feat {
                on: false,
                fixed: true
            }
        );
        assert_eq!(
            p["tx"],
            Feat {
                on: true,
                fixed: false
            }
        );
        assert_eq!(p.len(), 10);
        assert!(parse_features("requested: on\n").is_empty());
    }

    #[test]
    fn names_and_devices_are_allowlisted() {
        assert_eq!(feature_short("gro"), Some("gro"));
        assert_eq!(feature_short("generic-receive-offload"), Some("gro"));
        assert_eq!(feature_short("gro; reboot"), None);
        assert_eq!(feature_short("--change"), None);
        assert!(valid_dev("enp0s3") && valid_dev("eth0.100"));
        assert!(
            !valid_dev("-K")
                && !valid_dev("a b")
                && !valid_dev("")
                && !valid_dev("0123456789abcdef")
        );
        assert!(!valid_dev("a;b") && !valid_dev("../x"));
    }

    #[test]
    fn sets_only_what_differs_and_is_idempotent() {
        let f = Fake::new();
        let w = want(&[("enp0s3", "gro", false), ("enp0s3", "tso", true)]);
        let (done, warn, failed) = apply_with(&f, &w);
        assert_eq!(done, vec!["enp0s3: gro off"]);
        assert!(warn.is_empty() && failed.is_empty());
        let (done, _, failed) = apply_with(&f, &w);
        assert!(done.is_empty() && failed.is_empty());
        assert_eq!(f.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn fixed_and_unknown_features_are_reported_not_touched() {
        let f = Fake::new();
        let w = want(&[
            ("enp0s3", "lro", true),
            ("enp0s3", "gro", false),
            ("enp0s3", "txvlan", true),
        ]);
        let (done, _, failed) = apply_with(&f, &w);
        assert_eq!(done, vec!["enp0s3: gro off"]);
        assert_eq!(failed.len(), 2, "{failed:?}");
        assert!(failed.iter().any(|x| x.contains("lro is fixed off")));
        assert!(!f
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("lro") || c.contains("txvlan")));
        // wishing for what a fixed feature already is: nothing to report
        let (_, _, failed) = apply_with(&f, &want(&[("enp0s3", "lro", false)]));
        assert!(failed.is_empty());
    }

    #[test]
    fn one_failure_does_not_stop_the_rest() {
        let mut f = Fake::new();
        f.fail = vec!["tso"];
        let w = want(&[
            ("gone0", "gro", false),
            ("enp0s3", "tso", false),
            ("enp0s3", "gro", false),
            ("enp0s3", "rxhash", true),
        ]);
        let (done, warn, failed) = apply_with(&f, &w);
        assert_eq!(done, vec!["enp0s3: gro off", "enp0s3: rxhash on"]);
        assert_eq!(warn.len(), 1);
        assert!(warn[0].contains("gone0"));
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("tso off failed"), "{failed:?}");
    }

    #[test]
    fn a_driver_that_ignores_the_change_is_reported() {
        let mut f = Fake::new();
        f.stick = vec!["gro"];
        let (_, _, failed) = apply_with(&f, &want(&[("enp0s3", "gro", false)]));
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("stays on"), "{failed:?}");
    }

    #[test]
    fn switching_off_runs_before_switching_on() {
        let f = Fake::new();
        let _ = apply_with(
            &f,
            &want(&[("enp0s3", "rxhash", true), ("enp0s3", "gro", false)]),
        );
        let c = f.calls.lock().unwrap().clone();
        assert_eq!(c, vec!["enp0s3 gro false", "enp0s3 rxhash true"]);
    }

    #[test]
    fn live_view_lists_changeable_and_wanted() {
        let f = Fake::new();
        let v = live_view(
            &f,
            &["enp0s3".into(), "gone0".into()],
            &want(&[("enp0s3", "gro", false)]),
        );
        let d = &v[0];
        assert_eq!(d["device"], "enp0s3");
        let gro = d["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "gro")
            .unwrap();
        assert_eq!(gro["wanted"], "off");
        let lro = d["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "lro")
            .unwrap();
        assert_eq!(lro["changeable"], false);
        assert_eq!(v.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn applier_reads_the_store_and_reports_failures_after_doing_the_rest() {
        let s = crate::lan::testutil::store().await;
        let c = &SPEC.colls[0];
        for (f, st) in [("gro", "off"), ("tso", "off")] {
            svc::save_row(
                &s,
                c,
                None,
                &json!({"interface": "enp0s3", "feature": f, "state": st}),
            )
            .await
            .unwrap();
        }
        assert!(svc::save_row(
            &s,
            c,
            None,
            &json!({"interface": "enp0s3", "feature": "gro; x", "state": "off"})
        )
        .await
        .is_err());
        let mut f = Fake::new();
        f.fail = vec!["tso"];
        let f = Arc::new(f);
        let a = OffloadApplier::with_ethtool(f.clone());
        let e = a.apply(&s).await.unwrap_err().to_string();
        assert!(e.contains("tso off failed"), "{e}");
        assert!(f
            .text
            .lock()
            .unwrap()
            .contains("generic-receive-offload: off"));
    }
}
