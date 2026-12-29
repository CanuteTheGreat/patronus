//! HA passive standby (`ha.standby = passive`).
//!
//! A passive member receives the synchronised configuration (the normal HA sync receive path:
//! `SystemManager::restore` then `apply_all`, the rows are stored atomically and the revision is
//! kept) but serves nothing to clients and can never take over by accident. It is a mode of the HA
//! member: later steps (VRRP-driven takeover) leave the mode and let the same appliers run.
//!
//! How the hold works: every applier whose subsystem serves clients or could take over (the names
//! in [`HELD`]) is wrapped in [`Held`]. While the store says `passive`, `apply` runs the inner
//! applier against an EMPTY configuration (a store with all migrations and no rows, plus the few
//! settings whose default would switch something on), so each applier takes its own, well tested
//! "nothing configured" path: stop and disable its daemon, write its idle config file, remove the
//! interfaces it manages. The real store is never touched, so the received configuration stays
//! complete and leaving passive mode applies it unchanged. When the node is not passive the
//! wrapper is a pure pass-through.
//!
//! Also held, outside the appliers: IP forwarding (the sysctl applier forces
//! `net.ipv4.ip_forward=0` and `net.ipv6.conf.all.forwarding=0`) and the periodic DDNS refresh of
//! `patronus applyd` (it runs the wrapped `ddns` applier, which does nothing while held).

use crate::lan::{self, LanEnv, ServiceControl};
use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::declarative::{DeclarativeConfig, ResourceKind};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use std::sync::Arc;

/// keepalived atomically replaces this file on each notification.
pub const STATE_FILE: &str = "/run/patronus/ha-state";

/// The `lan_settings` key.
pub const KEY: &str = "ha.standby";
pub const VRRP: &str = "vrrp";
pub const OFF: &str = "off";
pub const PASSIVE: &str = "passive";

/// First line of every held applier's report.
pub const HELD_REPORT: &str = "held (HA passive standby)";

/// Appliers that serve clients or could take over: held while the node is a passive standby.
/// Not held: sysctl (forced to no forwarding instead), interfaces, routes, firewall (a closed
/// firewall protects the standby), general, ssh, ntp, qos, syslog, netflow, ids, segmentation,
/// vrf, wifi-client, plugins (the node stays manageable and monitored).
pub const HELD: &[&str] = &[
    "dhcp",
    "dns",
    "wireguard",
    "ha",
    "ddns",
    "ipsec",
    "openvpn",
    "l2tp",
    "upnp",
    "igmp",
    "mdns",
    "udp-relay",
    "frr",
    "guest",
    "revproxy",
    "proxy",
    "edge",
    "wifi",
    "nat64",
    "kea-ddns",
];

/// Human names of what is held, for the HA page (same order as [`HELD`] is not needed).
pub const HELD_LABELS: &[&str] = &[
    "DHCP",
    "DNS",
    "router advertisements",
    "VPN (WireGuard, IPsec, OpenVPN, L2TP)",
    "VRRP and connection-state sync",
    "dynamic DNS",
    "UPnP",
    "IGMP proxy, mDNS repeater, UDP broadcast relay",
    "dynamic routing (FRR)",
    "guest network",
    "reverse proxy, web proxy",
    "SD-WAN edge",
    "Wi-Fi access point",
    "NAT64",
    "Kea DDNS",
    "IP forwarding",
];

/// Sysctls a passive standby forces to 0.
pub const FORWARDING_KEYS: &[&str] = &["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"];

pub fn is_held(name: &str) -> bool {
    HELD.contains(&name)
}

/// Is this node a passive HA standby?
pub async fn passive(store: &ConfigStore) -> bool {
    // one statement for both keys (it was two pool connections)
    match mode_and_v2(store).await {
        // warm standby: nothing is "passive"; the owner-only publishers are checked per applier by `held_for`
        Ok((_, true)) => false,
        Ok((Some(v), false)) => v.trim() == PASSIVE,
        _ => false,
    }
}

/// `ha.standby` and whether `ha.v2` is on, read in one statement.
async fn mode_and_v2(store: &ConfigStore) -> Result<(Option<String>, bool)> {
    let v = lan::get_settings_many(store, &[KEY.to_string(), "ha.v2".to_string()]).await?;
    let v2 = cfg!(feature = "ha") && v[1].as_deref().is_some_and(lan::flag);
    Ok((v[0].clone(), v2))
}

#[cfg(not(feature = "ha"))]
pub async fn owns_vips(_store: &ConfigStore, _env: &LanEnv) -> bool {
    false
}

/// A notification alone is insufficient after a crash or a partial VIP move.
#[cfg(feature = "ha")]
pub async fn owns_vips(store: &ConfigStore, env: &LanEnv) -> bool {
    let Ok(settings) = crate::ha::settings(store).await else {
        return false;
    };
    let fenced = env.path(crate::ha_fence_ctl::CONF_FILE).exists();
    let active = if fenced {
        env.services.is_running("patronus-ha-fence")
            && env.path(crate::ha_fence_ctl::READY).is_file()
    } else {
        env.services.is_running("keepalived")
    };
    // A member in maintenance has priority 1 and only ever owns the WAN when the peer could not (its WAN proof failed, the peer is gone): the fence
    // controller made it the owner (MASTER, READY, the VIPs), and then the household must be served. Without the fence a maintenance member stays held.
    if !settings.enabled
        || (settings.maintenance && !fenced)
        || !active
        || !std::fs::read_to_string(env.path(crate::ha::STATE_FILE))
            .is_ok_and(|s| s.split_whitespace().next() == Some("MASTER"))
    {
        return false;
    }
    let Ok((vips, _, warnings)) = crate::ha::resolve_vips(store).await else {
        return false;
    };
    let Ok(addrs) = env.addrs() else { return false };
    warnings.is_empty()
        && !vips.is_empty()
        && vips.iter().all(|v| {
            addrs
                .iter()
                .any(|a| a.ifname == v.dev && a.addr == v.net.ip())
        })
}

/// Read the mode once per WAN plan. Use the same normalization as the service
/// wrappers and propagate store errors instead of planning an active interface.
pub(crate) async fn hold_vrrp_wan(store: &ConfigStore) -> Result<bool> {
    let mode = lan::get_setting(store, KEY).await?;
    Ok(mode.as_deref().map(str::trim) == Some(VRRP) && !owns_vips(store, &LanEnv::system()).await)
}

/// True while the ha-fence controller has made this member the WAN owner and its egress gate is
/// installed. The owner's WAN must come up through the product's own interface plan (the DHCP
/// client instance, the MAC and the IAID are created by the applier, not by a site hook), before
/// the VIPs, READY and the services that depend on its lease can exist. A stale owner record
/// without the gate (a reboot) never counts: the gate tables only exist while a controller
/// installed them.
#[cfg(not(feature = "ha"))]
pub fn fence_owner_behind_gate() -> bool {
    false
}

#[cfg(feature = "ha")]
pub fn fence_owner_behind_gate() -> bool {
    let owner = std::fs::read_to_string(crate::ha_fence::FENCE_FILE)
        .map(|t| crate::ha_fence::State::parse(&t).phase == crate::ha_fence::Phase::Owner)
        .unwrap_or(false);
    owner
        && std::process::Command::new("nft")
            .args(["list", "table", "netdev", "patronus_ha_fence"])
            .output()
            .is_ok_and(|o| o.status.success())
}

/// HA v2 (design-v2.md 2.2.B): the standby is WARM. Every service runs with the real configuration, bound to the identity
/// devices, which carry no address while this member is not the owner, so nothing answers; nothing is started at the switch.
/// Only what PUBLISHES this router's WAN address or opens a port on it stays held until the member is the owner:
/// dynamic DNS (it would publish the standby's empty/shared WAN state) and UPnP (it would map ports on a gate that is closed).
pub const V2_OWNER_ONLY: &[&str] = &["ddns", "kea-ddns", "upnp"];

/// Pure: is `name` held on an HA v2 member? `master` = the member's last role change was to MASTER.
pub fn v2_held(name: &str, master: bool) -> bool {
    !master && V2_OWNER_ONLY.contains(&name)
}

/// First word of the state file (`MASTER`, `BACKUP`, `FAULT`), upper-cased; the v2 notify script writes it atomically.
pub fn v2_is_master(env: &LanEnv) -> bool {
    std::fs::read_to_string(env.path(STATE_FILE))
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .map(|w| w.eq_ignore_ascii_case("master"))
        })
        .unwrap_or(false)
}

pub async fn held_for(store: &ConfigStore, name: &str) -> bool {
    let mode = match mode_and_v2(store).await {
        // the old modes (`passive`, `vrrp`) belong to the old controller; with v2 on they are ignored
        Ok((_, true)) => return v2_held(name, v2_is_master(&LanEnv::system())),
        Ok((m, false)) => Ok(m),
        Err(e) => Err(e),
    };
    match mode {
        Err(_) => true,
        Ok(Some(mode)) if mode.trim() == VRRP => {
            name != "ha" && !owns_vips(store, &LanEnv::system()).await
        }
        Ok(Some(mode)) => mode.trim() == PASSIVE,
        Ok(None) => false,
    }
}

/// Settings an applier's empty configuration needs so that its default does not switch something
/// on (the DNS mode defaults to `auto`, which starts Unbound when it is installed).
fn hold_settings(name: &str) -> &'static [(&'static str, &'static str)] {
    match name {
        "dns" => &[("dns.mode", "disabled")],
        _ => &[],
    }
}

/// The configuration a held applier is applied against: no rows, the defaults of every
/// subsystem, and [`hold_settings`].
pub async fn empty_store(name: &str) -> Result<ConfigStore> {
    let s = ConfigStore::open_in_memory().await?;
    for (k, v) in hold_settings(name) {
        lan::set_setting(&s, k, v).await?;
    }
    Ok(s)
}

/// [`empty_store`] built on a blocking thread: rustc cannot prove the sqlx futures `Send` ("not
/// general enough") inside an `async_trait` method, and a spawned task needs exactly that.
async fn empty_store_task(name: &'static str) -> Result<ConfigStore> {
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || rt.block_on(empty_store(name)))
        .await
        .map_err(|e| Error::Config(format!("HA standby: empty configuration: {e}")))?
}

/// Services stopped explicitly because the applier's "nothing configured" path leaves them
/// running: FRR is restarted without a routing protocol (zebra keeps running) rather than stopped.
fn extra_stops(name: &str) -> &'static [&'static str] {
    match name {
        "frr" => &["frr"],
        _ => &[],
    }
}

/// An applier that does nothing but the idle path while the node is a passive standby.
pub struct Held {
    inner: Arc<dyn Applier>,
    services: Arc<dyn ServiceControl>,
}

impl Held {
    pub fn new(inner: Arc<dyn Applier>) -> Self {
        Self::with_services(inner, LanEnv::system().services)
    }

    pub fn with_services(inner: Arc<dyn Applier>, services: Arc<dyn ServiceControl>) -> Self {
        Self { inner, services }
    }
}

/// Wrap one applier when its name is in [`HELD`].
pub fn hold(a: Arc<dyn Applier>, services: &Arc<dyn ServiceControl>) -> Arc<dyn Applier> {
    if is_held(a.name()) {
        Arc::new(Held::with_services(a, services.clone()))
    } else {
        a
    }
}

/// Wrap every applier of `v` that is in [`HELD`].
pub fn hold_all(
    v: Vec<Arc<dyn Applier>>,
    services: &Arc<dyn ServiceControl>,
) -> Vec<Arc<dyn Applier>> {
    v.into_iter().map(|a| hold(a, services)).collect()
}

#[async_trait]
impl Applier for Held {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn phase(&self) -> Phase {
        self.inner.phase()
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        if !held_for(store, self.inner.name()).await {
            return self.inner.apply(store).await;
        }
        let name = self.inner.name();
        let empty = empty_store_task(name).await?;
        let mut rep = ApplyReport::default();
        rep.applied(HELD_REPORT);
        // before the inner applier: its idle path would RESTART a running daemon (FRR is restarted
        // without a routing protocol, which leaves zebra running)
        for svc in extra_stops(name) {
            if self.services.is_running(svc) {
                self.services.stop(svc)?;
                rep.applied(format!("{svc} stopped (HA passive standby)"));
            }
            let _ = self.services.disable(svc);
        }
        let inner = self.inner.apply(&empty).await?;
        rep.applied
            .extend(inner.applied.into_iter().map(|l| format!("  {l}")));
        rep.warnings = inner.warnings;
        Ok(rep)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        if held_for(store, self.inner.name()).await {
            Ok(format!("# {HELD_REPORT}\n"))
        } else {
            self.inner.render(store).await
        }
    }

    async fn status(&self, store: &ConfigStore) -> Result<serde_json::Value> {
        self.inner.status(store).await
    }

    async fn teardown(&self) -> Result<()> {
        self.inner.teardown().await
    }

    fn resource_kinds(&self) -> &'static [ResourceKind] {
        self.inner.resource_kinds()
    }

    async fn upsert_resource(&self, store: &ConfigStore, config: &DeclarativeConfig) -> Result<()> {
        self.inner.upsert_resource(store, config).await
    }

    async fn delete_resource(
        &self,
        store: &ConfigStore,
        kind: &ResourceKind,
        name: &str,
    ) -> Result<()> {
        self.inner.delete_resource(store, kind, name).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lan::testutil;
    use crate::lan::{RecordingServices, ServiceControl};
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn set_passive(s: &ConfigStore, on: bool) {
        lan::set_setting(s, KEY, if on { PASSIVE } else { OFF })
            .await
            .unwrap();
    }

    /// Records what it sees: how many times it ran and the value of the `probe` setting.
    struct Probe {
        name: &'static str,
        runs: AtomicUsize,
        seen: std::sync::Mutex<Vec<Option<String>>>,
    }

    impl Probe {
        fn new(name: &'static str) -> Arc<Self> {
            Arc::new(Self {
                name,
                runs: AtomicUsize::new(0),
                seen: Default::default(),
            })
        }
    }

    #[async_trait]
    impl Applier for Probe {
        fn name(&self) -> &'static str {
            self.name
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            let v = lan::get_setting(store, "probe").await?;
            self.seen.lock().unwrap().push(v);
            let mut r = ApplyReport::default();
            r.applied("probe ran");
            Ok(r)
        }
        async fn render(&self, _store: &ConfigStore) -> Result<String> {
            Ok("probe render".into())
        }
        async fn status(&self, _store: &ConfigStore) -> Result<serde_json::Value> {
            Ok(serde_json::json!({"probe": true}))
        }
    }

    fn services() -> Arc<dyn ServiceControl> {
        Arc::new(RecordingServices::default())
    }

    #[tokio::test]
    async fn vrrp_wan_hold_matches_services_without_local_ownership() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        assert!(!hold_vrrp_wan(&s).await.unwrap());
        for mode in [VRRP, " vrrp "] {
            lan::set_setting(&s, KEY, mode).await.unwrap();
            assert!(held_for(&s, "dhcp").await);
            assert!(hold_vrrp_wan(&s).await.unwrap());
        }
        lan::set_setting(&s, KEY, OFF).await.unwrap();
        assert!(!hold_vrrp_wan(&s).await.unwrap());
    }

    #[tokio::test]
    async fn election_without_ownership_keeps_only_control_plane() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, KEY, VRRP).await.unwrap();
        assert!(!held_for(&s, "ha").await);
        for name in ["dhcp", "dns", "wireguard", "sysctl"] {
            assert!(held_for(&s, name).await);
        }
        set_passive(&s, true).await;
        assert!(held_for(&s, "ha").await);
    }

    #[tokio::test]
    async fn not_passive_is_a_pure_pass_through() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, "probe", "real").await.unwrap();
        let p = Probe::new("dhcp");
        let h = Held::with_services(p.clone(), services());
        for standby in [None, Some(OFF), Some("garbage")] {
            if let Some(v) = standby {
                lan::set_setting(&s, KEY, v).await.unwrap();
            }
            let r = h.apply(&s).await.unwrap();
            assert_eq!(r.applied, vec!["probe ran".to_string()], "{standby:?}");
            assert_eq!(h.render(&s).await.unwrap(), "probe render");
        }
        assert_eq!(p.runs.load(Ordering::SeqCst), 3);
        assert!(p
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|v| v.as_deref() == Some("real")));
        assert_eq!(h.name(), "dhcp");
        assert_eq!(h.phase(), Phase::Services);
        assert_eq!(h.status(&s).await.unwrap()["probe"], true);
    }

    #[tokio::test]
    async fn passive_runs_the_inner_applier_against_an_empty_configuration() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, "probe", "real").await.unwrap();
        set_passive(&s, true).await;
        let p = Probe::new("dhcp");
        let h = Held::with_services(p.clone(), services());
        let r = h.apply(&s).await.unwrap();
        assert_eq!(r.applied[0], HELD_REPORT, "{r:?}");
        assert!(r.applied[1].contains("probe ran"));
        assert_eq!(p.seen.lock().unwrap().as_slice(), &[None]);
        // render says so, status still tells the truth, and the real store is untouched
        assert!(h
            .render(&s)
            .await
            .unwrap()
            .starts_with("# held (HA passive standby)"));
        assert_eq!(h.status(&s).await.unwrap()["probe"], true);
        assert_eq!(
            lan::get_setting(&s, "probe").await.unwrap().as_deref(),
            Some("real")
        );
        // leaving passive: the very same applier sees the real configuration again
        set_passive(&s, false).await;
        h.apply(&s).await.unwrap();
        assert_eq!(
            p.seen.lock().unwrap().last().unwrap().as_deref(),
            Some("real")
        );
    }

    #[tokio::test]
    async fn only_the_held_names_are_wrapped() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        set_passive(&s, true).await;
        let svc = services();
        for name in ["dhcp", "dns", "wireguard", "ha", "frr", "wifi", "kea-ddns"] {
            let a = hold(Probe::new(name), &svc);
            let r = a.apply(&s).await.unwrap();
            assert_eq!(r.applied[0], HELD_REPORT, "{name}");
        }
        for name in [
            "firewall",
            "sysctl",
            "interfaces",
            "routes",
            "ntp",
            "ssh",
            "general",
            "ids",
        ] {
            assert!(!is_held(name), "{name}");
            let a = hold(Probe::new(name), &svc);
            let r = a.apply(&s).await.unwrap();
            assert_eq!(r.applied, vec!["probe ran".to_string()], "{name}");
        }
    }

    #[tokio::test]
    async fn the_empty_store_has_no_rows_and_only_the_dns_hold_setting() {
        let e = empty_store("dhcp").await.unwrap();
        assert!(lan::settings_with_prefix(&e, "").await.unwrap().is_empty());
        let e = empty_store("dns").await.unwrap();
        let m = lan::settings_with_prefix(&e, "").await.unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m["dns.mode"], "disabled");
        assert!(!passive(&e).await);
    }

    // ---- every held applier: its empty-configuration path stops the daemon and starts nothing ----

    #[allow(dead_code)]
    fn log(t: &testutil::TestEnv) -> Vec<String> {
        t.services.log.lock().unwrap().clone()
    }

    #[allow(dead_code)]
    fn assert_starts_nothing(t: &testutil::TestEnv, what: &str) {
        let l = log(t);
        assert!(
            !l.iter()
                .any(|x| x.starts_with("restart ") || x.starts_with("reload ")),
            "{what} started something while held: {l:?}"
        );
        assert!(
            t.services.enabled.lock().unwrap().is_empty(),
            "{what} enabled a daemon at boot while held: {:?}",
            t.services.enabled.lock().unwrap()
        );
    }

    #[cfg(all(feature = "dhcp", feature = "dns", feature = "ha"))]
    #[tokio::test]
    async fn dhcp_dns_and_ha_go_idle_and_start_nothing() {
        use crate::dhcp::{self, DhcpApplier};
        use crate::dns::{DnsApplier, UNBOUND_ANCHOR, UNBOUND_BIN, UNBOUND_CONF};
        use crate::ha::{self, HaApplier};
        let t = testutil::env(&[
            UNBOUND_BIN,
            "/usr/sbin/unbound-checkconf",
            lan::DNSMASQ_BIN,
            ha::KEEPALIVED_BIN,
            ha::CONNTRACKD_BIN,
        ]);
        std::fs::create_dir_all(t.env.path("/var/lib/unbound")).unwrap();
        std::fs::write(t.env.path(UNBOUND_ANCHOR), "x").unwrap();
        let s = testutil::store().await;
        // a working router: a DHCP pool, DNS resolver, HA with a VIP and state sync
        let pool = dhcp::PoolInput {
            interface: "@lan".into(),
            enabled: true,
            range_start: "192.168.50.100".into(),
            range_end: "192.168.50.199".into(),
            ..Default::default()
        }
        .validate()
        .unwrap();
        dhcp::upsert_pool(&s, None, &pool).await.unwrap();
        lan::set_setting(&s, "dns.mode", "resolver").await.unwrap();
        ha::save_vip(
            &s,
            None,
            &ha::VipInput {
                name: Some("gw".into()),
                interface: Some("@lan".into()),
                address: Some("192.168.50.254/24".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        ha::save_settings(
            &s,
            &ha::SettingsInput {
                enabled: Some(true),
                sync: Some(true),
                sync_interface: Some("rtr-lan".into()),
                sync_peer: Some("192.168.50.2".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let live: Vec<Arc<dyn Applier>> = vec![
            Arc::new(DnsApplier::new(t.env.clone())),
            Arc::new(DhcpApplier::new(t.env.clone())),
            Arc::new(HaApplier::new(t.env.clone())),
        ];
        let svc: Arc<dyn ServiceControl> = t.services.clone();
        let held: Vec<Arc<dyn Applier>> = live.iter().map(|a| hold(a.clone(), &svc)).collect();
        // not passive: the held wrappers behave exactly like the appliers
        for a in &held {
            a.apply(&s).await.unwrap();
        }
        for d in ["dnsmasq", "unbound", "keepalived", "conntrackd"] {
            assert!(t.services.is_running(d), "{d} should run: {:?}", log(&t));
        }
        assert!(testutil::read(&t, lan::DNSMASQ_CONF).contains("dhcp-range"));
        assert!(testutil::read(&t, UNBOUND_CONF).contains("interface: 192.168.50.1"));

        // passive: everything stops, the config files go idle, nothing is started again
        set_passive(&s, true).await;
        t.services.log.lock().unwrap().clear();
        t.services.enabled.lock().unwrap().clear();
        for a in &held {
            let r = a.apply(&s).await.unwrap();
            assert_eq!(r.applied[0], HELD_REPORT, "{}: {r:?}", a.name());
        }
        for d in ["dnsmasq", "unbound", "keepalived", "conntrackd"] {
            assert!(!t.services.is_running(d), "{d} still runs: {:?}", log(&t));
        }
        assert_starts_nothing(&t, "dhcp/dns/ha");
        assert_eq!(testutil::read(&t, lan::DNSMASQ_CONF), lan::idle_dnsmasq());
        assert!(!testutil::read(&t, ha::KEEPALIVED_CONF).contains("vrrp_instance"));
        assert!(!testutil::read(&t, ha::CONNTRACKD_CONF).contains("Sync"));
        // the received configuration is intact in the store
        assert_eq!(dhcp::list_pools(&s).await.unwrap().len(), 1);
        assert_eq!(ha::list_vips(&s).await.unwrap().len(), 1);

        // leaving passive brings the same configuration up again
        set_passive(&s, false).await;
        for a in &held {
            a.apply(&s).await.unwrap();
        }
        for d in ["dnsmasq", "unbound", "keepalived", "conntrackd"] {
            assert!(
                t.services.is_running(d),
                "{d} should be back: {:?}",
                log(&t)
            );
        }
    }

    #[cfg(all(feature = "dns", feature = "dhcp"))]
    #[tokio::test]
    async fn the_dns_default_would_start_unbound_but_the_hold_does_not() {
        use crate::dns::{DnsApplier, UNBOUND_ANCHOR, UNBOUND_BIN};
        let t = testutil::env(&[UNBOUND_BIN, "/usr/sbin/unbound-checkconf", lan::DNSMASQ_BIN]);
        std::fs::create_dir_all(t.env.path("/var/lib/unbound")).unwrap();
        std::fs::write(t.env.path(UNBOUND_ANCHOR), "x").unwrap();
        let s = testutil::store().await;
        // an empty store with Unbound installed: dns.mode=auto resolves to the resolver and starts it
        DnsApplier::new(t.env.clone())
            .apply(&ConfigStore::open_in_memory().await.unwrap())
            .await
            .unwrap();
        assert!(t.services.is_running("unbound"));
        t.services.stop("unbound").unwrap();
        t.services.log.lock().unwrap().clear();
        // held: nothing starts, although the real store says nothing about the DNS mode either
        set_passive(&s, true).await;
        let svc: Arc<dyn ServiceControl> = t.services.clone();
        hold(Arc::new(DnsApplier::new(t.env.clone())), &svc)
            .apply(&s)
            .await
            .unwrap();
        assert!(!t.services.is_running("unbound"));
        assert_starts_nothing(&t, "dns");
    }

    #[cfg(feature = "dynamic-routing")]
    #[tokio::test]
    async fn frr_is_stopped_not_restarted() {
        use crate::frr::{FrrApplier, FrrSvc};
        use crate::svc::{self, Svc};
        let t = testutil::env(&["/usr/lib/frr/zebra"]);
        let s = testutil::store().await;
        let a = FrrApplier::new(t.env.clone());
        let spec = FrrSvc.spec();
        svc::put_settings(
            &s,
            spec,
            &serde_json::json!({"bgp_enabled": true, "router_id": "10.0.0.1"}),
        )
        .await
        .unwrap();
        svc::save_row(
            &s,
            &spec.colls[0],
            None,
            &serde_json::json!({"address": "203.0.113.1", "remote_as": 65000}),
        )
        .await
        .unwrap();
        a.apply(&s).await.unwrap();
        assert!(t.services.is_running("frr"));
        set_passive(&s, true).await;
        t.services.log.lock().unwrap().clear();
        let svc: Arc<dyn ServiceControl> = t.services.clone();
        let r = hold(Arc::new(a), &svc).apply(&s).await.unwrap();
        assert_eq!(r.applied[0], HELD_REPORT);
        assert!(!t.services.is_running("frr"), "{:?} {r:?}", log(&t));
        assert_starts_nothing(&t, "frr");
    }

    #[cfg(feature = "wireguard")]
    #[tokio::test]
    async fn wireguard_interfaces_are_removed_and_none_is_created() {
        use crate::linkstate::Cmd;
        use crate::wireguard::{self, WireGuardApplier, WG_ALIAS};
        struct Fake {
            links: String,
            calls: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait]
        impl Cmd for Fake {
            async fn run(&self, prog: &str, args: &[String]) -> Result<String> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("{prog} {}", args.join(" ")));
                let a: Vec<&str> = args.iter().map(String::as_str).collect();
                Ok(match a.as_slice() {
                    ["-j", "-d", "-s", "link", "show"] => self.links.clone(),
                    ["-j", "addr", "show"] => "[]".into(),
                    _ => String::new(),
                })
            }
        }
        let fake = Arc::new(Fake {
            links: format!(
                r#"[{{"ifindex":1,"ifname":"lo","flags":["UP"],"mtu":65536,"operstate":"UNKNOWN"}},
                    {{"ifindex":5,"ifname":"wg0","flags":["UP"],"mtu":1420,"operstate":"UNKNOWN","ifalias":"{WG_ALIAS}","linkinfo":{{"info_kind":"wireguard"}}}},
                    {{"ifindex":9,"ifname":"wg9","flags":["UP"],"mtu":1420,"operstate":"UNKNOWN","linkinfo":{{"info_kind":"wireguard"}}}}]"#
            ),
            calls: Default::default(),
        });
        let dir = tempfile::tempdir().unwrap();
        let s = ConfigStore::open_in_memory().await.unwrap();
        wireguard::save_interface(
            &s,
            None,
            &wireguard::InterfaceInput {
                addresses: Some("10.99.0.1/24".into()),
                endpoint: Some("vpn.example.net".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        set_passive(&s, true).await;
        let a = Arc::new(WireGuardApplier::new(
            fake.clone(),
            dir.path().to_path_buf(),
        ));
        let svc = services();
        let r = hold(a, &svc).apply(&s).await.unwrap();
        assert_eq!(r.applied[0], HELD_REPORT);
        let calls = fake.calls.lock().unwrap().clone();
        assert!(
            calls.iter().any(|c| c == "ip link del dev wg0"),
            "a Patronus tunnel is removed: {calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("wg9") && !c.starts_with("ip -j")),
            "a foreign tunnel is left alone: {calls:?}"
        );
        assert!(
            !calls.iter().any(|c| c.starts_with("ip link add")
                || c.contains("syncconf")
                || c.contains("set dev")),
            "nothing is created or brought up: {calls:?}"
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "no wg config file is written"
        );
        // the tunnel stays configured in the store
        assert_eq!(wireguard::list_interfaces(&s).await.unwrap().len(), 1);
    }

    #[cfg(feature = "ipsec")]
    #[tokio::test]
    async fn ipsec_unloads_and_stops_charon() {
        use crate::ipsec::{self, IpsecApplier, Swanctl};
        struct Fake(Arc<RecordingServices>, &'static str);
        impl Swanctl for Fake {
            fn run(&self, _args: &[&str]) -> Result<String> {
                if self.0.is_running(self.1) {
                    Ok(String::new())
                } else {
                    Err(Error::Service("charon is not running".into()))
                }
            }
        }
        let t = testutil::env(&[ipsec::SWANCTL_BIN]);
        let svc_name = ipsec::service_name(&t.env);
        // an earlier Patronus run left a managed swanctl.conf and charon up
        let conf = t.env.path(ipsec::SWANCTL_CONF);
        std::fs::create_dir_all(conf.parent().unwrap()).unwrap();
        std::fs::write(&conf, format!("# {} (IPsec)\n", lan::MARKER)).unwrap();
        t.services.restart(svc_name).unwrap();
        t.services.log.lock().unwrap().clear();
        let s = testutil::store().await;
        set_passive(&s, true).await;
        let a = IpsecApplier::new(t.env.clone(), Arc::new(Fake(t.services.clone(), svc_name)));
        let svc: Arc<dyn ServiceControl> = t.services.clone();
        let r = hold(Arc::new(a), &svc).apply(&s).await.unwrap();
        assert_eq!(r.applied[0], HELD_REPORT, "{r:?}");
        assert!(!t.services.is_running(svc_name), "{:?} {r:?}", log(&t));
        assert_starts_nothing(&t, "ipsec");
    }

    // ---- the daemons run through the supervisor: stop the running one, start nothing ----

    #[cfg(all(
        feature = "igmp",
        feature = "mdns",
        feature = "udp-relay",
        feature = "l2tp",
        feature = "upnp",
        feature = "nat64",
        feature = "reverse-proxy",
        feature = "web-proxy",
        feature = "openvpn",
        feature = "sdwan-edge",
        feature = "kea-ddns",
        feature = "wifi-ap"
    ))]
    #[tokio::test]
    async fn supervised_daemons_are_stopped_and_none_is_started() {
        use crate::supervise::{DaemonSpec, InitMode, NetPaths, Supervisor};
        use crate::svc::DAEMON_SERVICE;
        let dir = tempfile::tempdir().unwrap();
        let sup = Supervisor::new(InitMode::Direct, NetPaths::under(dir.path()));
        let t = testutil::env(&[]);
        let secrets = dir.path().join("chap-secrets");
        let bin = Some(std::path::PathBuf::from("/bin/true"));
        let cases: Vec<(&str, Arc<dyn Applier>, &str, &str)> = vec![
            (
                "igmp",
                Arc::new(crate::igmp::IgmpApplier::with_supervisor(sup.clone())),
                DAEMON_SERVICE,
                crate::igmp::INSTANCE,
            ),
            (
                "mdns",
                Arc::new(crate::mdns::MdnsApplier::with_supervisor(sup.clone())),
                DAEMON_SERVICE,
                crate::mdns::INSTANCE,
            ),
            (
                "udp-relay",
                Arc::new(crate::udprelay::UdpRelayApplier::with(
                    sup.clone(),
                    bin.clone(),
                )),
                DAEMON_SERVICE,
                crate::udprelay::INSTANCE,
            ),
            (
                "l2tp",
                Arc::new(crate::l2tp::L2tpApplier::with_supervisor(
                    sup.clone(),
                    secrets,
                )),
                DAEMON_SERVICE,
                crate::l2tp::INSTANCE,
            ),
            (
                "upnp",
                Arc::new(crate::upnp::UpnpApplier::with_supervisor(sup.clone())),
                DAEMON_SERVICE,
                crate::upnp::INSTANCE,
            ),
            (
                "nat64",
                Arc::new(crate::nat64::Nat64Applier::with_supervisor(
                    sup.clone(),
                    false,
                )),
                DAEMON_SERVICE,
                crate::nat64::INSTANCE,
            ),
            (
                "revproxy",
                Arc::new(crate::revproxy::RevProxyApplier::with_supervisor(
                    sup.clone(),
                )),
                DAEMON_SERVICE,
                crate::revproxy::INSTANCE,
            ),
            (
                "proxy",
                Arc::new(crate::proxy::ProxyApplier::with_supervisor(sup.clone())),
                DAEMON_SERVICE,
                crate::proxy::INSTANCE,
            ),
            (
                "openvpn",
                Arc::new(crate::openvpn_server::OpenVpnApplier::with_supervisor(
                    sup.clone(),
                )),
                DAEMON_SERVICE,
                crate::openvpn_server::INSTANCE,
            ),
            (
                "edge",
                Arc::new(crate::edge::EdgeApplier::with(sup.clone(), bin.clone())),
                DAEMON_SERVICE,
                crate::edge::INSTANCE,
            ),
            (
                "kea-ddns",
                Arc::new(crate::keaddns::KeaDdnsApplier::with(
                    t.env.clone(),
                    sup.clone(),
                    bin.clone(),
                )),
                DAEMON_SERVICE,
                crate::keaddns::SINK_INSTANCE,
            ),
            (
                "wifi",
                Arc::new(crate::wireless::WifiApplier::with_parts(
                    sup.clone(),
                    Arc::new(crate::wireless::SystemCtl),
                    dir.path().join("hostapd"),
                    dir.path().join("hostapd-ctrl"),
                )),
                crate::wireless::SVC_HOSTAPD,
                "lan-wifi",
            ),
        ];
        let s = testutil::store().await;
        set_passive(&s, true).await;
        let svc = services();
        for (name, applier, service, inst) in cases {
            assert_eq!(applier.name(), name);
            assert!(is_held(name));
            // nothing configured and nothing running: nothing is started
            let held = hold(applier, &svc);
            held.apply(&s).await.unwrap();
            assert!(!sup.is_running(service, inst), "{name} was started");
            assert!(sup.instances(service).is_empty(), "{name} left an instance");
            // something running: it is stopped
            sup.ensure(&DaemonSpec {
                service,
                instance: inst.to_string(),
                argv: vec!["sleep".into(), "300".into()],
                files: vec![],
            })
            .await
            .unwrap();
            assert!(sup.is_running(service, inst), "{name}: fake daemon not up");
            let r = held.apply(&s).await.unwrap();
            assert_eq!(r.applied[0], HELD_REPORT, "{name}");
            assert!(!sup.is_running(service, inst), "{name} still runs: {r:?}");
        }
    }
}

#[cfg(test)]
mod v2_warm_tests {
    use super::*;

    #[test]
    fn v2_standby_holds_only_the_owner_only_publishers() {
        for name in HELD {
            let owner_only = V2_OWNER_ONLY.contains(name);
            assert_eq!(v2_held(name, false), owner_only, "{name} on a v2 standby");
            assert!(!v2_held(name, true), "{name} on a v2 owner");
        }
        for name in [
            "dhcp",
            "dns",
            "wireguard",
            "ipsec",
            "frr",
            "guest",
            "sysctl",
        ] {
            assert!(!v2_held(name, false), "{name} must run warm");
        }
    }

    #[tokio::test]
    async fn v2_ignores_the_old_modes_and_runs_the_real_config() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, KEY, PASSIVE).await.unwrap();
        assert!(held_for(&s, "dhcp").await, "old passive mode holds");
        lan::set_setting(&s, "ha.v2", "true").await.unwrap();
        for name in ["dhcp", "dns", "wireguard", "sysctl", "ha"] {
            assert!(!held_for(&s, name).await, "{name}: warm under v2");
        }
        assert!(!passive(&s).await);
        // no state file on this machine's /run/patronus/ha-state in a unit test run: not master, publishers held
        if !v2_is_master(&LanEnv::system()) {
            assert!(held_for(&s, "ddns").await);
        }
    }

    #[test]
    fn master_state_is_read_case_insensitively() {
        let d = tempfile::tempdir().unwrap();
        let mut env = LanEnv::system();
        env.root = d.path().to_path_buf();
        assert!(!v2_is_master(&env));
        std::fs::create_dir_all(env.path("/run/patronus")).unwrap();
        std::fs::write(env.path(STATE_FILE), "MASTER 5\n").unwrap();
        assert!(v2_is_master(&env));
        std::fs::write(env.path(STATE_FILE), "backup 6\n").unwrap();
        assert!(!v2_is_master(&env));
    }
}
