//! HA v2 applier (design-v2.md): renders the shared LAN identity from the store. **Off by default**: with `ha.v2` unset it does nothing,
//! and the legacy `ha::HaApplier` (which skips itself when `ha.v2` is on) keeps running exactly as before.
//!
//! What it writes: keepalived.conf of [`crate::ha_identity::render_keepalived`], the notify script, `ha-identity.conf` for the
//! `patronus-ha-identity` unit (egress filter, member sysctls, closed standby guard, keepalived supervisor). It starts the identity
//! unit BEFORE keepalived: the egress filter must exist before the first advertisement leaves (R1).
//!
//! The role change itself never goes through this applier. keepalived's notify script is the whole of it (see `ha_identity`).

use crate::ha::{self, ResolvedVip, KEEPALIVED_BIN, KEEPALIVED_CONF};
use crate::ha_identity as id;
use crate::lan::{self, LanEnv, ManagedFile};
use async_trait::async_trait;
use ipnetwork::IpNetwork;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};

const IDENTITY_UNIT: &str = "patronus-ha-identity";
const GATE_UNIT: &str = "patronus-ha-gate";
const LINK_UNIT: &str = "patronus-ha-link";
/// One `key=value` per line, read by `patronus ha-gate @FILE` (see `haidentity::run_gate`).
pub const GATE_ARGS_FILE: &str = "/etc/patronus-ha/gate.args";
/// this member's own (non-shared) WAN MAC, remembered while it carries the shared one as owner
pub const OWN_MAC_FILE: &str = "/var/lib/patronus-ha/wan-own-mac";
/// The pair's shared secret for beacon authentication (`ha.gate.secret`, the same on both members), mode 0600.
pub const GATE_SECRET_FILE: &str = "/etc/patronus-ha/gate.secret";
const GATE_CTL: &str = "/run/patronus-ha/gate";
const GATE_STATE: &str = "/var/lib/patronus-ha/ha-gate.state";
/// Default advert interval in ms (`ha.advert_ms` overrides it, 10..=40950). Measured in the lab (namespaces, 20 runs per cell,
/// collision-stagger gate): at 100 ms every unplanned case stayed under 2.0 s (kill max 1.35 s, pause max 1.79 s); at 150 ms one
/// kill run took 2.19 s. The price is stall tolerance: a master that stalls longer than about 250 ms (dead interval 361 ms)
/// is replaced (22 of 50 at 300 ms; 150 ms tolerates about 400 ms). A slow target that stalls that long should raise
/// `ha.advert_ms`; the gate keeps a false takeover safe (never two owners) but clients see about a second of pause.
pub const DEFAULT_ADVERT_MS: u32 = 100;

/// Is HA v2 switched on (`ha.v2`)?
pub async fn enabled(store: &ConfigStore) -> bool {
    lan::settings_with_prefix(store, "ha.")
        .await
        .ok()
        .and_then(|m| m.get("ha.v2").cloned())
        .is_some_and(|v| lan::flag(&v))
}

/// Pure: under v2 the router advertisements of an identity NIC go out on its `hav6_<vrid>` device from the shared link-local
/// `fe80::1` only (radvd `AdvRASrcAddress`; the standby has no `fe80::1`, so it sends none). Otherwise both members advertise
/// from their own link-local next to the shared one and clients hold a 3-way ECMP default (`own_address_router`). `router` (the
/// RDNSS address) becomes the first global v6 virtual IP of the NIC, never a member's own address.
#[cfg(feature = "dhcp")]
pub fn remap_ras(
    ras: Vec<crate::ra::ResolvedRa>,
    vips: &[(String, i64)],
    v6_vips: &[(String, std::net::Ipv6Addr)],
) -> Vec<crate::ra::ResolvedRa> {
    ras.into_iter()
        .map(|mut r| {
            if let Some((_, vrid)) = vips.iter().find(|(nic, _)| *nic == r.dev) {
                let nic = std::mem::replace(&mut r.dev, id::vmac_ifname(*vrid as u8, true));
                r.src = Some(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
                r.router = v6_vips.iter().find(|(d, _)| *d == nic).map(|(_, a)| *a);
            }
            r
        })
        .collect()
}

/// Pure: add the identity devices of every NIC in `ifaces` that has HA VIPs (`vips` = (NIC, vrid)). With the shared
/// identity on macvlan children, a client that uses the virtual IP talks to `hav4_<vrid>`/`hav6_<vrid>`, so a daemon that
/// binds per interface (dnsmasq `bind-dynamic`) must list them or it never sees those clients. Sorted, no duplicates.
pub fn with_identity_devices(ifaces: &[String], vips: &[(String, i64)]) -> Vec<String> {
    let mut out: Vec<String> = ifaces.to_vec();
    for (nic, vrid) in vips {
        if ifaces.contains(nic) {
            out.push(id::vmac_ifname(*vrid as u8, false));
            out.push(id::vmac_ifname(*vrid as u8, true));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Pure: the NICs of `ifaces` that carry an HA identity. dnsmasq must not serve DHCP or router advertisements on them from the
/// member's own address (the warm standby would answer next to the owner); the identity devices serve the clients. Sorted.
pub fn no_dhcp_nics(ifaces: &[String], vips: &[(String, i64)]) -> Vec<String> {
    let mut out: Vec<String> = ifaces
        .iter()
        .filter(|i| vips.iter().any(|(nic, _)| nic == *i))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The (NIC, vrid) pairs of the enabled, non-alias HA VIPs when `ha.v2` is on; empty otherwise.
pub async fn identity_vips(store: &ConfigStore) -> Vec<(String, i64)> {
    use sqlx::Row;
    if !enabled(store).await {
        return Vec::new();
    }
    let Ok(pool) = store.pool() else {
        return Vec::new();
    };
    let Ok(rows) = sqlx::query(
        "SELECT interface, vrid FROM ha_vips WHERE enabled != 0 AND mode != 'alias' ORDER BY name",
    )
    .fetch_all(pool)
    .await
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in rows {
        let spec: String = r.get(0);
        let vrid = r.get::<i64, _>(1);
        let devs = match spec.strip_prefix('@') {
            Some(role) => store.interfaces_with_role(role).await.unwrap_or_default(),
            None => vec![spec],
        };
        out.extend(devs.into_iter().map(|d| (d, vrid)));
    }
    out
}

/// Where the advert interval came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvertSource {
    /// `ha.advert_ms`, set by the operator: always wins
    Operator,
    /// measured on this machine at its first start ([`crate::ha_calibrate`], stored as [`MEASURED_KEY`])
    Measured,
    /// nothing set and nothing measured yet
    Default,
}

/// The stored measurement of this member (`key=value` summary of [`crate::ha_calibrate::summary`]). Never synced: `ha.*` is
/// member-specific, and each member's interval is about its own scheduler.
pub const MEASURED_KEY: &str = "ha.advert_ms.measured";
/// Length of the first-start measurement.
pub const MEASURE_SECS: u64 = 15;

/// Pure: the interval and its source from the `ha.*` settings.
pub fn advert_from_settings(m: &std::collections::BTreeMap<String, String>) -> (u32, AdvertSource) {
    if let Some(v) = m
        .get("ha.advert_ms")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|v| (10..=40_950).contains(v))
    {
        return (v, AdvertSource::Operator);
    }
    if let Some(v) = m
        .get(MEASURED_KEY)
        .and_then(|s| crate::ha_calibrate::parse_advert(s))
    {
        return (v, AdvertSource::Measured);
    }
    (DEFAULT_ADVERT_MS, AdvertSource::Default)
}

async fn advert_ms(store: &ConfigStore) -> u32 {
    let m = lan::settings_with_prefix(store, "ha.")
        .await
        .unwrap_or_default();
    advert_from_settings(&m).0
}

/// First start: when the operator set no interval and none was measured, sample this machine's scheduler for
/// [`MEASURE_SECS`] seconds and store the interval it needs. Returns the report line, or `None` when nothing was to do.
pub async fn ensure_measured(store: &ConfigStore) -> Option<String> {
    let m = lan::settings_with_prefix(store, "ha.")
        .await
        .unwrap_or_default();
    if advert_from_settings(&m).1 != AdvertSource::Default {
        return None;
    }
    let stats = tokio::task::spawn_blocking(|| {
        crate::ha_calibrate::measure(
            std::time::Duration::from_secs(MEASURE_SECS),
            std::time::Duration::from_millis(10),
            crate::ha_calibrate::tick_work,
        )
    })
    .await
    .ok()?;
    let c = crate::ha_calibrate::choose(&stats);
    let line = crate::ha_calibrate::summary(&stats, &c);
    lan::set_setting(store, MEASURED_KEY, &line).await.ok()?;
    Some(format!(
        "HA v2: advert interval {} ms by measurement ({})",
        c.advert_ms, c.reason
    ))
}

/// Pure: the identity of the pair from the resolved virtual IPs. All carp VIPs must sit on one device with one VRID.
pub fn derive_params(
    s: &ha::Settings,
    vips: &[ResolvedVip],
    router_id: &str,
    own_v4: Option<Ipv4Addr>,
    advert_ms: u32,
    track: &[String],
) -> Result<id::Params> {
    let first = vips
        .first()
        .ok_or_else(|| Error::Config("HA v2: no virtual IP".into()))?;
    if vips
        .iter()
        .any(|v| v.dev != first.dev || v.vrid != first.vrid)
    {
        return Err(Error::Config(
            "HA v2: all virtual IPs must be on one interface with one VRID (one shared identity)"
                .into(),
        ));
    }
    let (mut v4, mut v6) = (vec![], vec![]);
    for v in vips {
        match v.net {
            IpNetwork::V4(n) => v4.push((n.ip(), n.prefix())),
            IpNetwork::V6(n) => {
                // fe80::1 is the identity's own; a configured one is the same thing
                if n.ip() != id::ROUTER_LL {
                    v6.push((n.ip(), n.prefix()))
                }
            }
        }
    }
    let unicast = match (
        own_v4,
        s.peer.as_deref().and_then(|p| p.parse::<Ipv4Addr>().ok()),
    ) {
        (Some(src), Some(peer)) => Some((src, peer)),
        _ => None,
    };
    Ok(id::Params {
        base_dev: first.dev.clone(),
        vrid: first.vrid,
        priority: if s.maintenance {
            ha::MAINTENANCE_PRIORITY
        } else {
            s.priority
        },
        advert_ms,
        preempt: s.preempt,
        unicast,
        v4,
        v6,
        track: track.iter().filter(|t| **t == first.dev).cloned().collect(),
        router_id: router_id.to_string(),
        notify_script: id::NOTIFY_PATH.to_string(),
    })
}

/// What the WAN ownership gate (`ha_gate_run`) needs from the store and the machine.
#[derive(Debug, Clone, PartialEq)]
pub struct GateSettings {
    pub node: String,
    pub peer_node: String,
    pub wan: String,
    pub shared_mac: String,
    pub member_mac: String,
    /// this member's own (non-shared) WAN MAC, restored when it is not the owner; `None` when the NIC only ever had the shared one
    pub own_mac: Option<String>,
    pub own_lan: Option<Ipv4Addr>,
    pub peer_lan: Option<Ipv4Addr>,
    pub sync_local: Option<String>,
    pub sync_peer: Option<String>,
    pub collision_stagger: bool,
    /// the gate's beat in ms (`ha.gate_beat_ms`, 20-100): `refresh_ms` and `probe_period_ms`
    pub beat_ms: u64,
    pub secret: String,
}

/// Pure: this member's own WAN MAC (the one it has when it is NOT the owner): the NIC's current address unless that is the shared
/// MAC (this member is the owner right now, or both NICs were given it), then the one remembered from before.
pub fn own_wan_mac(current: &str, shared: &str, remembered: Option<&str>) -> Option<String> {
    let cur = current.trim().to_ascii_lowercase();
    let sh = shared.trim().to_ascii_lowercase();
    if cur != sh {
        return Some(cur);
    }
    remembered
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty() && *r != sh)
}

/// Pure: the MAC the gate sends its beacons from. The NIC's own address, unless that is the shared MAC (then a locally administered
/// address derived from the node name: stable across restarts, different on the two members, never the shared one).
pub fn beacon_mac(nic: &str, shared: &str, node: &str) -> String {
    if !nic.eq_ignore_ascii_case(shared) {
        return nic.to_string();
    }
    let mut h: u32 = 0x811c_9dc5;
    for b in node.bytes() {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    let m = format!(
        "02:48:47:{:02x}:{:02x}:{:02x}",
        (h >> 16) as u8,
        (h >> 8) as u8,
        h as u8
    );
    if m.eq_ignore_ascii_case(shared) {
        "02:48:47:00:00:01".to_string()
    } else {
        m
    }
}

/// Pure: the gate's settings from the `ha.*` store keys; `None` when `ha.gate` is off. The machine facts (hostname,
/// WAN device and its MAC, own and peer LAN address) are passed in. Errors name the missing key.
pub fn gate_settings(
    kv: &std::collections::BTreeMap<String, String>,
    hostname: &str,
    wan: Option<&str>,
    member_mac: Option<&str>,
    own_lan: Option<Ipv4Addr>,
    peer_lan: Option<Ipv4Addr>,
) -> Result<Option<GateSettings>> {
    if !kv.get("ha.gate").is_some_and(|v| lan::flag(v)) {
        return Ok(None);
    }
    let need = |k: &str| {
        kv.get(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::Config(format!("HA gate: {k} is not set")))
    };
    let shared_mac = need("ha.gate.shared_mac")?;
    if crate::ha_gate_run::parse_mac(&shared_mac).is_none() {
        return Err(Error::Config(format!(
            "HA gate: ha.gate.shared_mac {shared_mac} is not a MAC address"
        )));
    }
    let peer_node = need("ha.gate.peer_node")?;
    if peer_node == hostname {
        return Err(Error::Config(
            "HA gate: ha.gate.peer_node is this machine's own host name".into(),
        ));
    }
    let wan = wan
        .ok_or_else(|| Error::Config("HA gate: no interface has the wan role".into()))?
        .to_string();
    let member_mac = member_mac
        .ok_or_else(|| Error::Config(format!("HA gate: cannot read the MAC of {wan}")))?
        .to_string();
    // the beacon source must never be the shared MAC (HA-GATE.md rule 2): when the NIC carries the shared MAC (both members were
    // given it through the interface's `mac` field, the supported setup) the beacons use a stable per-node MAC instead
    let member_mac = beacon_mac(&member_mac, &shared_mac, hostname);
    // the gate binds/sends to these as `ip:port`; a bare address made it exit at start with "invalid socket address"
    let sync_addr = |k: &str| -> Result<Option<String>> {
        match kv.get(k).map(|v| v.trim()).filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(v) if v.parse::<std::net::SocketAddr>().is_ok() => Ok(Some(v.to_string())),
            Some(v) => Err(Error::Config(format!(
                "HA gate: {k} {v:?} is not ip:port (for example 10.9.0.1:7002, [fd00::1]:7002)"
            ))),
        }
    };
    let sync_local = sync_addr("ha.gate.sync_local")?;
    let sync_peer = sync_addr("ha.gate.sync_peer")?;
    Ok(Some(GateSettings {
        node: hostname.to_string(),
        peer_node,
        wan,
        shared_mac,
        member_mac,
        own_mac: None,
        own_lan,
        peer_lan,
        sync_local,
        sync_peer,
        // the collision-only stagger passed the gate's safety suite (simulator 3000 schedules x 2 modes, netns SIGSTOP/partition/random);
        // `ha.gate.collision_stagger=0` restores the rank stagger on every start
        collision_stagger: kv
            .get("ha.gate.collision_stagger")
            .map(|v| lan::flag(v))
            .unwrap_or(true),
        beat_ms: kv
            .get("ha.gate_beat_ms")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|v| crate::ha::gate_beat_ok(*v))
            .map(u64::from)
            .unwrap_or(crate::ha_gate::BEAT_DEFAULT_MS),
        secret: need("ha.gate.secret")?,
    }))
}

/// Pure: what the lease sync link (`ha_link_run`) needs: `(own, peer, secret)`. On by default under v2 as soon as both members' LAN
/// addresses and a shared secret (`ha.link.secret`, else the gate's `ha.gate.secret`) are known; `ha.link=false` turns it off.
pub fn link_settings(
    kv: &std::collections::BTreeMap<String, String>,
    own: Option<Ipv4Addr>,
    peer: Option<Ipv4Addr>,
) -> Option<(Ipv4Addr, Ipv4Addr, String)> {
    if kv.get("ha.link").is_some_and(|v| !lan::flag(v)) {
        return None;
    }
    let secret = ["ha.link.secret", "ha.gate.secret"].iter().find_map(|k| {
        kv.get(*k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })?;
    Some((own?, peer?, secret))
}

/// Pure: the `key=value` lines of [`GATE_ARGS_FILE`] (the `wan=` line is the first; `install` runs for it before the gate starts).
pub fn gate_args(g: &GateSettings) -> String {
    let mut o = vec![
        format!("wan={}", g.wan),
        format!("node={}", g.node),
        format!("peer={}", g.peer_node),
        format!("secret_file={GATE_SECRET_FILE}"),
        format!("shared_mac={}", g.shared_mac),
        format!("member_mac={}", g.member_mac),
        format!("ctl={GATE_CTL}"),
        format!("state={GATE_STATE}"),
    ];
    if let Some(m) = &g.own_mac {
        o.push(format!("own_mac={m}"));
    }
    if let (Some(l), Some(p)) = (&g.sync_local, &g.sync_peer) {
        o.push(format!("sync_local={l}"));
        o.push(format!("sync_peer={p}"));
    }
    if let (Some(l), Some(p)) = (g.own_lan, g.peer_lan) {
        o.push(format!("lan_local={l}:7001"));
        o.push(format!("lan_peer={p}:7001"));
    }
    if g.collision_stagger {
        o.push("collision_stagger=1".into());
    }
    o.push(format!("refresh_ms={}", g.beat_ms));
    o.push(format!("probe_period_ms={}", g.beat_ms));
    o.join("\n") + "\n"
}

pub struct HaV2Applier {
    env: LanEnv,
}

impl HaV2Applier {
    pub fn new(env: LanEnv) -> Self {
        Self { env }
    }

    /// Is the link administratively up (IFF_UP in /sys/class/net/DEV/flags)? Unknown counts as up (nothing is touched).
    fn link_is_up(&self, dev: &str) -> bool {
        std::fs::read_to_string(self.env.path(&format!("/sys/class/net/{dev}/flags")))
            .ok()
            .and_then(|t| u32::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok())
            .map(|f| f & 1 == 1)
            .unwrap_or(true)
    }

    fn own_v4(&self, dev: &str, vips: &[ResolvedVip]) -> Option<Ipv4Addr> {
        self.env
            .addrs()
            .ok()?
            .into_iter()
            .filter(|a| a.ifname == dev)
            .filter_map(|a| match a.addr {
                IpAddr::V4(x) if !x.is_loopback() => Some(x),
                _ => None,
            })
            .find(|a| {
                !vips
                    .iter()
                    .any(|v| v.dev == dev && v.net.ip() == IpAddr::V4(*a))
            })
    }

    /// The HA services run as their own account `patronus-ha` with a few capabilities (PRIVILEGES.md), so they read their files through its group (the web UI account has no access to the gate secret).
    fn file(path: &'static str, content: String, mode: u32) -> ManagedFile {
        ManagedFile {
            path,
            content,
            mode,
            group: Some("patronus-ha"),
            check: None,
        }
    }
}

#[async_trait]
impl Applier for HaV2Applier {
    fn name(&self) -> &'static str {
        "ha-v2"
    }

    fn phase(&self) -> Phase {
        Phase::Services
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let mut rep = ApplyReport::default();
        if !enabled(store).await {
            // v2 is off: nothing of ours exists, nothing to do. The identity unit is retired only if we ever installed its conf.
            if lan::is_managed(&self.env, id::CONF_FILE) {
                self.env.services.disable(IDENTITY_UNIT)?;
                if self.env.services.is_running(IDENTITY_UNIT) {
                    self.env.services.stop(IDENTITY_UNIT)?;
                }
                let _ = std::fs::remove_file(self.env.path(id::CONF_FILE));
                rep.applied("HA v2 off: identity unit stopped");
            }
            return Ok(rep);
        }
        let s = ha::settings(store).await?;
        let (carp, _alias, warnings) = ha::resolve_vips(store).await?;
        for w in warnings {
            rep.warn(w);
        }
        if !s.enabled || carp.is_empty() {
            rep.applied("HA v2 is on but HA is off or has no virtual IP");
            return Ok(rep);
        }
        if !self.env.has_binary(KEEPALIVED_BIN) {
            return Err(Error::Service(
                "HA v2 needs keepalived but /usr/sbin/keepalived is not installed".into(),
            )
            .tag_missing("keepalived"));
        }
        let hostname = std::fs::read_to_string(self.env.path("/etc/hostname"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut track = vec![];
        for role in ["lan"] {
            if let Ok(v) = store.interfaces_with_role(role).await {
                track.extend(v);
            }
        }
        let dev = carp[0].dev.clone();
        let own = self.own_v4(&dev, &carp);
        if let Some(line) = ensure_measured(store).await {
            rep.applied(line);
        }
        let p = derive_params(
            &s,
            &carp,
            if hostname.is_empty() {
                "patronus"
            } else {
                &hostname
            },
            own,
            advert_ms(store).await,
            &track,
        )?;
        let ka = id::render_keepalived(&p).map_err(Error::Config)?;
        lan::ensure_dir(&self.env, "/etc/patronus", 0o750, None);
        lan::ensure_dir(
            &self.env,
            "/etc/patronus-ha",
            0o750,
            Some(("root", "patronus-ha")),
        );
        lan::ensure_dir(&self.env, "/etc/keepalived", 0o755, None);
        lan::ensure_dir(&self.env, "/usr/libexec/patronus", 0o755, None);
        let notify = lan::install(
            &self.env,
            &Self::file(id::NOTIFY_PATH, id::render_notify(&p), 0o750),
        )?;
        let conf = lan::install(
            &self.env,
            &Self::file(id::CONF_FILE, id::render_conf(&p.base_dev, p.vrid), 0o640),
        )?;
        let kchanged = lan::install(&self.env, &Self::file(KEEPALIVED_CONF, ka, 0o644))?;
        if notify || conf || kchanged {
            rep.applied("wrote the HA v2 identity files");
        }
        // 1. the identity unit (egress filter, sysctls, closed guard, supervisor) BEFORE keepalived
        self.env.services.enable(IDENTITY_UNIT)?;
        if conf || !self.env.services.is_running(IDENTITY_UNIT) {
            self.env.services.restart(IDENTITY_UNIT)?;
            rep.applied("started the HA v2 identity unit");
        }
        // 1b. the WAN ownership gate (opt-in: ha.gate), after the identity unit and before keepalived tells it what VRRP says
        let kv = lan::settings_with_prefix(store, "ha.")
            .await
            .unwrap_or_default();
        let wan = store
            .interfaces_with_role("wan")
            .await
            .ok()
            .and_then(|v| v.into_iter().next());
        let member_mac = wan.as_ref().and_then(|w| {
            std::fs::read_to_string(self.env.path(&format!("/sys/class/net/{w}/address")))
                .ok()
                .map(|m| m.trim().to_string())
        });
        let peer_lan = s.peer.as_deref().and_then(|x| x.parse::<Ipv4Addr>().ok());
        match gate_settings(
            &kv,
            if hostname.is_empty() {
                "patronus"
            } else {
                &hostname
            },
            wan.as_deref(),
            member_mac.as_deref(),
            own,
            peer_lan,
        ) {
            Ok(Some(mut g)) => {
                lan::ensure_dir(
                    &self.env,
                    "/var/lib/patronus-ha",
                    0o750,
                    Some(("patronus-ha", "patronus-ha")),
                );
                // This member's own WAN MAC: the owner carries the shared one (the provider binds its lease to ONE MAC), the standby its
                // own. The notify script moves it at a role change (`ha-identity wan-mac`); the gate's beacons always come from the own one.
                if let Some(nic) = member_mac.as_deref() {
                    let remembered = std::fs::read_to_string(self.env.path(OWN_MAC_FILE)).ok();
                    g.own_mac = own_wan_mac(nic, &g.shared_mac, remembered.as_deref());
                    if let Some(m) = &g.own_mac {
                        if remembered.as_deref().map(str::trim) != Some(m.as_str()) {
                            let _ = std::fs::write(self.env.path(OWN_MAC_FILE), format!("{m}\n"));
                        }
                    }
                    g.member_mac =
                        beacon_mac(g.own_mac.as_deref().unwrap_or(nic), &g.shared_mac, &g.node);
                }
                let sec = lan::install(
                    &self.env,
                    &Self::file(GATE_SECRET_FILE, format!("{}\n", g.secret), 0o640),
                )?;
                let args =
                    lan::install(&self.env, &Self::file(GATE_ARGS_FILE, gate_args(&g), 0o640))?;
                // The old (v1) failover kept the WAN link DOWN on a standby (and leaves it down when it is switched off): the gate cannot open its
                // receive socket on a link that is down and exits ("rx socket: Network is down"). v2 keeps the link up and holds the line
                // with the closed gate, so: closed gate first, then the link.
                if let Some(w) = wan.as_deref() {
                    if !self.link_is_up(w) {
                        let _ = crate::ha_gate_run::install_ruleset_if_missing(w);
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", w, "up"])
                            .status();
                        rep.applied(format!(
                            "WAN {w} was down (the old failover left it down): brought up behind the closed gate"
                        ));
                    }
                }
                self.env.services.enable(GATE_UNIT)?;
                if sec || args || !self.env.services.is_running(GATE_UNIT) {
                    self.env.services.restart(GATE_UNIT)?;
                    rep.applied("started the HA WAN gate unit");
                }
            }
            Ok(None) => {
                if lan::is_managed(&self.env, GATE_ARGS_FILE) {
                    self.env.services.disable(GATE_UNIT)?;
                    if self.env.services.is_running(GATE_UNIT) {
                        self.env.services.stop(GATE_UNIT)?;
                    }
                    let _ = std::fs::remove_file(self.env.path(GATE_ARGS_FILE));
                    let _ = std::fs::remove_file(self.env.path(GATE_SECRET_FILE));
                    rep.applied("HA gate off: gate unit stopped");
                }
            }
            Err(e) => rep.warn(format!("{e}")),
        }
        // 1c. the lease sync link: the owner's DHCP leases reach the standby, which turns them into reservations for its own dnsmasq
        // the lease sync runs on the sync link when the pair has one (the firewall opens 7003 there, from the peer only)
        let sync_ip = |k: &str| {
            kv.get(k)
                .and_then(|v| v.trim().parse::<std::net::SocketAddr>().ok())
                .and_then(|a| match a.ip() {
                    IpAddr::V4(x) => Some(x),
                    _ => None,
                })
        };
        let (link_own, link_peer) =
            match (sync_ip("ha.gate.sync_local"), sync_ip("ha.gate.sync_peer")) {
                (Some(o), Some(p)) => (Some(o), Some(p)),
                _ => (own, peer_lan),
            };
        match link_settings(&kv, link_own, link_peer) {
            Some((o, pe, secret)) => {
                lan::ensure_dir(
                    &self.env,
                    "/var/lib/patronus-ha",
                    0o750,
                    Some(("patronus-ha", "patronus-ha")),
                );
                // dnsmasq (root) reads this directory; the unit's account fills it
                lan::ensure_dir(
                    &self.env,
                    crate::ha_link_run::HOSTS_DIR,
                    0o755,
                    Some(("patronus-ha", "patronus-ha")),
                );
                let sec = lan::install(
                    &self.env,
                    &Self::file(
                        crate::ha_link_run::SECRET_FILE,
                        format!("{secret}\n"),
                        0o640,
                    ),
                )?;
                let args = lan::install(
                    &self.env,
                    &Self::file(
                        crate::ha_link_run::ARGS_FILE,
                        crate::ha_link_run::args_text(o.into(), pe.into(), None),
                        0o640,
                    ),
                )?;
                self.env.services.enable(LINK_UNIT)?;
                if sec || args || !self.env.services.is_running(LINK_UNIT) {
                    self.env.services.restart(LINK_UNIT)?;
                    rep.applied("started the HA lease sync unit");
                }
            }
            None => {
                if lan::is_managed(&self.env, crate::ha_link_run::ARGS_FILE) {
                    self.env.services.disable(LINK_UNIT)?;
                    if self.env.services.is_running(LINK_UNIT) {
                        self.env.services.stop(LINK_UNIT)?;
                    }
                    let _ = std::fs::remove_file(self.env.path(crate::ha_link_run::ARGS_FILE));
                    let _ = std::fs::remove_file(self.env.path(crate::ha_link_run::SECRET_FILE));
                    rep.applied("HA lease sync off: unit stopped");
                }
            }
        }
        // 1d. connection-state sync (conntrackd, FTFW over UDP on the sync link): the new owner commits the table the old one sent
        // (the notify script does the commit/flush/resync; it touches conntrackd only when the conf has a Sync stanza)
        let ct = if s.sync {
            let spec = s.sync_interface.clone().unwrap_or_default();
            let devs = lan::resolve_iface(store, &spec).await.unwrap_or_default();
            match (devs.first(), s.sync_peer.as_deref()) {
                (Some(d), Some(peer)) => match self.own_v4(d, &[]) {
                    Some(local) => Some(ha::render_conntrackd(IpAddr::V4(local), peer, d)),
                    None => {
                        rep.warn(format!("HA state sync: {d} has no IPv4 address"));
                        None
                    }
                },
                _ => {
                    rep.warn(
                        "HA state sync: needs the sync interface and the peer's address on it",
                    );
                    None
                }
            }
        } else {
            None
        };
        lan::ensure_dir(&self.env, "/etc/conntrackd", 0o755, None);
        match &ct {
            Some(c) => {
                if !self.env.has_binary(ha::CONNTRACKD_BIN) {
                    rep.warn("HA state sync needs conntrackd but it is not installed");
                } else {
                    let changed = lan::install(
                        &self.env,
                        &Self::file(ha::CONNTRACKD_CONF, c.clone(), 0o644),
                    )?;
                    if changed {
                        rep.applied(format!("wrote {}", ha::CONNTRACKD_CONF));
                    }
                    lan::reconcile(
                        &self.env,
                        "conntrackd",
                        true,
                        changed,
                        ha::CONNTRACKD_CONF,
                        &mut rep,
                    )?;
                }
            }
            None => {
                lan::retire(
                    &self.env,
                    "conntrackd",
                    Self::file(ha::CONNTRACKD_CONF, ha::idle_conntrackd(), 0o644),
                    &mut rep,
                )?;
            }
        }
        // keepalived 2.3.4 stays in FAULT for good when it starts while the link-local is tentative: wait for DAD
        if !id::wait_link_local(&p.base_dev, 10_000).await {
            rep.warn(format!(
                "{} has no usable IPv6 link-local address after 10 s: keepalived's IPv6 instance may stay in FAULT",
                p.base_dev
            ));
        }
        // 2. keepalived: a config change is a reload (SIGHUP keeps the addresses), never a restart of a running one
        if kchanged && self.env.services.is_running("keepalived") {
            // keepalived re-initialises a changed instance (BACKUP, then MASTER again): tell the notify script that this is no role change
            if crate::ha_standby::v2_is_master(&self.env) {
                let mark = self.env.path(id::RELOAD_MARK);
                if let Some(dir) = mark.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                let _ = std::fs::write(
                    &mark,
                    format!(
                        "{}\n",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0)
                    ),
                );
            }
            let reloaded = ["/run/keepalived.pid", "/var/run/keepalived.pid"]
                .iter()
                .any(|f| {
                    std::fs::read_to_string(self.env.path(f))
                        .ok()
                        .and_then(|t| t.trim().parse::<i32>().ok())
                        .is_some_and(|pid| {
                            nix::sys::signal::kill(
                                nix::unistd::Pid::from_raw(pid),
                                nix::sys::signal::Signal::SIGHUP,
                            )
                            .is_ok()
                        })
                });
            if reloaded {
                rep.applied("keepalived reloaded (SIGHUP, no address flap)");
            } else {
                self.env.services.restart("keepalived")?;
                rep.applied("keepalived restarted with the new config");
            }
        } else {
            lan::reconcile(
                &self.env,
                "keepalived",
                true,
                false,
                KEEPALIVED_CONF,
                &mut rep,
            )?;
        }
        Ok(rep)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        if !enabled(store).await {
            return Ok("# HA v2 is off\n".into());
        }
        let s = ha::settings(store).await?;
        let (carp, _, _) = ha::resolve_vips(store).await?;
        if !s.enabled || carp.is_empty() {
            return Ok("# HA v2: HA is off or has no virtual IP\n".into());
        }
        let dev = carp[0].dev.clone();
        let own = self.own_v4(&dev, &carp);
        let p = derive_params(&s, &carp, "patronus", own, advert_ms(store).await, &[])?;
        Ok(format!(
            "## {KEEPALIVED_CONF}\n{}\n## {}\n{}",
            id::render_keepalived(&p).map_err(Error::Config)?,
            id::NOTIFY_PATH,
            id::render_notify(&p)
        ))
    }

    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        Ok(
            json!({"v2": enabled(store).await, "identity_unit": self.env.services.is_running(IDENTITY_UNIT)}),
        )
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "dhcp")]
    #[test]
    fn ra_moves_to_the_identity_device_from_the_shared_link_local() {
        let ra = |dev: &str| crate::ra::ResolvedRa {
            ra: crate::ra::RaInput {
                interface: "@lan".into(),
                ..Default::default()
            }
            .validate()
            .unwrap(),
            dev: dev.into(),
            router: Some("2001:db8::77".parse().unwrap()),
            prefixes: Vec::new(),
            src: None,
        };
        let vips = vec![("lan0".to_string(), 51)];
        let v6 = vec![("lan0".to_string(), "2001:db8::1".parse().unwrap())];
        let out = remap_ras(vec![ra("lan0"), ra("wan0")], &vips, &v6);
        assert_eq!(out[0].dev, "hav6_51");
        assert_eq!(out[0].src, Some("fe80::1".parse().unwrap()));
        assert_eq!(out[0].router, Some("2001:db8::1".parse().unwrap()));
        // a NIC without an identity is left alone
        assert_eq!(out[1].dev, "wan0");
        assert!(out[1].src.is_none() && out[1].router.is_some());
        let none = remap_ras(vec![ra("lan0")], &vips, &[]);
        assert!(none[0].router.is_none(), "never a member's own address");
    }

    use super::*;

    #[test]
    fn the_default_advert_keeps_the_unplanned_budget() {
        // 3 x advert + skew (about 3.75 x) for master-down, plus the gate's listen 0.2 s and probe 0.75 s, stays under 2.0 s.
        let master_down = f64::from(DEFAULT_ADVERT_MS) * 3.75 / 1000.0;
        assert!(master_down + 0.2 + 0.75 < 2.0, "{master_down}");
    }

    #[test]
    fn the_advert_comes_from_the_operator_then_the_measurement_then_the_default() {
        let mut m = std::collections::BTreeMap::new();
        assert_eq!(
            advert_from_settings(&m),
            (DEFAULT_ADVERT_MS, AdvertSource::Default)
        );
        m.insert(MEASURED_KEY.into(), "advert_ms=240 stall_ms=300".into());
        assert_eq!(advert_from_settings(&m), (240, AdvertSource::Measured));
        m.insert("ha.advert_ms".into(), "120".into());
        assert_eq!(advert_from_settings(&m), (120, AdvertSource::Operator));
        m.insert("ha.advert_ms".into(), "5".into());
        assert_eq!(
            advert_from_settings(&m),
            (240, AdvertSource::Measured),
            "an invalid operator value is ignored"
        );
        m.insert(MEASURED_KEY.into(), "garbage".into());
        assert_eq!(advert_from_settings(&m).1, AdvertSource::Default);
    }

    #[tokio::test]
    async fn an_operator_value_or_a_stored_measurement_is_never_measured_again() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, "ha.advert_ms", "150").await.unwrap();
        assert!(ensure_measured(&s).await.is_none());
        let s = ConfigStore::open_in_memory().await.unwrap();
        lan::set_setting(&s, MEASURED_KEY, "advert_ms=200")
            .await
            .unwrap();
        assert!(ensure_measured(&s).await.is_none());
    }

    #[test]
    fn dnsmasq_listens_on_the_identity_devices_of_its_nics_only() {
        let ifs = vec!["rtr-lan".to_string(), "rtr-opt1".to_string()];
        let vips = vec![("rtr-lan".to_string(), 7), ("other".to_string(), 9)];
        let out = with_identity_devices(&ifs, &vips);
        assert_eq!(out, ["hav4_7", "hav6_7", "rtr-lan", "rtr-opt1"]);
        assert_eq!(with_identity_devices(&ifs, &[]), ["rtr-lan", "rtr-opt1"]);
        assert_eq!(with_identity_devices(&out, &vips), out, "idempotent");
    }

    #[test]
    fn the_standby_never_serves_dhcp_from_the_members_own_address() {
        let ifs = vec!["rtr-lan".to_string(), "rtr-opt1".to_string()];
        let vips = vec![("rtr-lan".to_string(), 7), ("other".to_string(), 9)];
        assert_eq!(no_dhcp_nics(&ifs, &vips), ["rtr-lan"]);
        assert!(
            no_dhcp_nics(&ifs, &[]).is_empty(),
            "no identity, nothing changes"
        );
    }

    fn vip(addr: &str, dev: &str, vrid: u8) -> ResolvedVip {
        ResolvedVip {
            name: "v".into(),
            dev: dev.into(),
            net: addr.parse().unwrap(),
            vrid,
        }
    }

    #[test]
    fn params_split_the_families_and_drop_the_identitys_own_link_local() {
        let s = ha::Settings {
            peer: Some("10.0.0.3".into()),
            ..Default::default()
        };
        let vips = [
            vip("10.0.0.1/24", "lan0", 51),
            vip("fd00::1/64", "lan0", 51),
            vip("fe80::1/64", "lan0", 51),
        ];
        let p = derive_params(
            &s,
            &vips,
            "r",
            Some("10.0.0.2".parse().unwrap()),
            150,
            &["lan0".into(), "wan0".into()],
        )
        .unwrap();
        assert_eq!(p.v4, vec![("10.0.0.1".parse().unwrap(), 24)]);
        assert_eq!(
            p.v6,
            vec![("fd00::1".parse().unwrap(), 64)],
            "fe80::1 is rendered by the identity itself"
        );
        assert_eq!(
            p.unicast,
            Some(("10.0.0.2".parse().unwrap(), "10.0.0.3".parse().unwrap()))
        );
        assert_eq!(
            p.track,
            vec!["lan0".to_string()],
            "the WAN is the gate's business, not VRRP's"
        );
        assert_eq!(p.notify_script, id::NOTIFY_PATH);
        assert!(id::render_keepalived(&p).is_ok());
    }

    #[test]
    fn two_devices_or_two_vrids_are_refused() {
        let s = ha::Settings::default();
        assert!(derive_params(
            &s,
            &[
                vip("10.0.0.1/24", "lan0", 51),
                vip("10.1.0.1/24", "lan1", 51)
            ],
            "r",
            None,
            150,
            &[]
        )
        .is_err());
        assert!(derive_params(
            &s,
            &[
                vip("10.0.0.1/24", "lan0", 51),
                vip("10.0.1.1/24", "lan0", 52)
            ],
            "r",
            None,
            150,
            &[]
        )
        .is_err());
        assert!(derive_params(&s, &[], "r", None, 150, &[]).is_err());
    }

    #[test]
    fn maintenance_advertises_the_lowest_priority() {
        let s = ha::Settings {
            maintenance: true,
            ..Default::default()
        };
        let p = derive_params(&s, &[vip("10.0.0.1/24", "lan0", 51)], "r", None, 150, &[]).unwrap();
        assert_eq!(p.priority, ha::MAINTENANCE_PRIORITY);
    }

    fn kv(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_own_wan_mac_survives_being_the_owner() {
        let sh = "aa:01:99:8b:4c:6f";
        assert_eq!(
            own_wan_mac("F2:35:F0:CE:99:83", sh, None).as_deref(),
            Some("f2:35:f0:ce:99:83")
        );
        // carrying the shared MAC as owner: the remembered own one
        assert_eq!(
            own_wan_mac(sh, sh, Some("f2:35:f0:ce:99:83\n")).as_deref(),
            Some("f2:35:f0:ce:99:83")
        );
        // a NIC that only ever had the shared MAC has no other
        assert_eq!(own_wan_mac(sh, sh, None), None);
        assert_eq!(own_wan_mac(sh, sh, Some(sh)), None);
    }

    #[test]
    fn the_beacon_never_comes_from_the_shared_mac() {
        let sh = "aa:01:99:8b:4c:6f";
        assert_eq!(
            beacon_mac("f2:35:f0:ce:99:83", sh, "a"),
            "f2:35:f0:ce:99:83"
        );
        let a = beacon_mac(sh, sh, "habench-alpha");
        let b = beacon_mac(&sh.to_uppercase(), sh, "habench-bravo");
        assert_ne!(a, sh);
        assert_ne!(b, sh);
        assert_ne!(a, b, "the two members differ");
        assert_eq!(a, beacon_mac(sh, sh, "habench-alpha"), "stable");
        assert!(a.starts_with("02:48:47:"), "{a}");
        assert!(crate::ha_gate_run::parse_mac(&a).is_some());
    }

    #[test]
    fn gate_sync_addresses_must_be_ip_and_port() {
        let kvs = |l: &str, p: &str| {
            kv(&[
                ("ha.gate", "true"),
                ("ha.gate.shared_mac", "02:00:00:ca:fe:01"),
                ("ha.gate.peer_node", "b"),
                ("ha.gate.secret", "s"),
                ("ha.gate.sync_local", l),
                ("ha.gate.sync_peer", p),
            ])
        };
        let (own, peer) = (
            Some("10.0.0.2".parse().unwrap()),
            Some("10.0.0.3".parse().unwrap()),
        );
        let go = |k| gate_settings(&k, "a", Some("wan0"), Some("02:00:00:00:00:01"), own, peer);
        assert!(go(kvs("10.9.0.1:7002", "[fd00::2]:7002")).is_ok());
        let e = go(kvs("10.9.0.1", "10.9.0.2:7002")).unwrap_err();
        assert!(format!("{e}").contains("ha.gate.sync_local"), "{e}");
        assert!(go(kvs("10.9.0.1:7002", "nope")).is_err());
    }

    #[test]
    fn the_link_needs_both_addresses_and_a_secret_and_can_be_switched_off() {
        let (o, p) = (
            Some("10.0.0.2".parse().unwrap()),
            Some("10.0.0.3".parse().unwrap()),
        );
        assert!(link_settings(&kv(&[]), o, p).is_none(), "no secret");
        let k = kv(&[("ha.gate.secret", "g")]);
        assert_eq!(link_settings(&k, o, p).unwrap().2, "g");
        let k = kv(&[("ha.gate.secret", "g"), ("ha.link.secret", "l")]);
        assert_eq!(link_settings(&k, o, p).unwrap().2, "l");
        assert!(link_settings(&k, None, p).is_none());
        assert!(link_settings(&k, o, None).is_none());
        let off = kv(&[("ha.link.secret", "l"), ("ha.link", "false")]);
        assert!(link_settings(&off, o, p).is_none());
    }

    #[test]
    fn the_gate_is_off_unless_asked_and_says_what_is_missing() {
        // a single router (no partner, no `ha.gate`) has no gate settings at all, so no gate unit and no refresh runs on it
        let own = Some("10.0.0.2".parse().unwrap());
        let peer = Some("10.0.0.3".parse().unwrap());
        assert_eq!(
            gate_settings(
                &kv(&[]),
                "a",
                Some("wan0"),
                Some("02:00:00:00:00:01"),
                own,
                peer
            )
            .unwrap(),
            None
        );
        let on = kv(&[("ha.gate", "true")]);
        let e = gate_settings(&on, "a", Some("wan0"), Some("02:00:00:00:00:01"), own, peer)
            .unwrap_err();
        assert!(format!("{e}").contains("ha.gate.shared_mac"), "{e}");
        let full = kv(&[
            ("ha.gate", "true"),
            ("ha.gate.shared_mac", "02:00:00:ca:fe:01"),
            ("ha.gate.peer_node", "b"),
            ("ha.gate.secret", "s3cret"),
        ]);
        let g = gate_settings(
            &full,
            "a",
            Some("wan0"),
            Some("02:00:00:00:00:01"),
            own,
            peer,
        )
        .unwrap()
        .unwrap();
        assert!(
            g.collision_stagger,
            "on by default once the safety suite passed"
        );
        assert!(gate_settings(
            &full,
            "b",
            Some("wan0"),
            Some("02:00:00:00:00:01"),
            own,
            peer
        )
        .is_err());
        assert!(gate_settings(&full, "a", None, None, own, peer).is_err());
        let mut bad = full.clone();
        bad.insert("ha.gate.shared_mac".into(), "nope".into());
        assert!(gate_settings(
            &bad,
            "a",
            Some("wan0"),
            Some("02:00:00:00:00:01"),
            own,
            peer
        )
        .is_err());
        let args = gate_args(&g);
        assert!(args.starts_with("wan=wan0\n"), "wan= first: {args}");
        for want in [
            "node=a",
            "peer=b",
            "shared_mac=02:00:00:ca:fe:01",
            "member_mac=02:00:00:00:00:01",
            "lan_local=10.0.0.2:7001",
            "lan_peer=10.0.0.3:7001",
            "collision_stagger=1",
            "refresh_ms=100",
            "probe_period_ms=100",
        ] {
            assert!(args.lines().any(|l| l == want), "{want} in {args}");
        }
        // the beat is a setting (web page, `patronus ha-sync gate-beat`); a value outside 20-100 ms is ignored, not trusted
        for (v, want) in [
            ("25", 25u64),
            ("100", 100),
            ("19", 100),
            ("101", 100),
            ("fast", 100),
        ] {
            let mut k = full.clone();
            k.insert("ha.gate_beat_ms".into(), v.into());
            let g = gate_settings(&k, "a", Some("wan0"), Some("02:00:00:00:00:01"), own, peer)
                .unwrap()
                .unwrap();
            assert_eq!(g.beat_ms, want, "ha.gate_beat_ms={v}");
            let a = gate_args(&g);
            assert!(a.lines().any(|l| l == format!("refresh_ms={want}")), "{a}");
            assert!(
                a.lines().any(|l| l == format!("probe_period_ms={want}")),
                "{a}"
            );
        }
        assert!(
            !args.contains("s3cret"),
            "the secret lives in its own 0600 file"
        );
        let mut off = full;
        off.insert("ha.gate.collision_stagger".into(), "0".into());
        let g = gate_settings(
            &off,
            "a",
            Some("wan0"),
            Some("02:00:00:00:00:01"),
            own,
            peer,
        )
        .unwrap()
        .unwrap();
        assert!(!gate_args(&g).contains("collision_stagger"));
    }
}
