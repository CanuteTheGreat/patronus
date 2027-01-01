//! Application state, one adapter per subsystem.
//!
//! Convention (see AGENTS.md "Web UI"): every subsystem has its own
//! `state/<subsystem>.rs` holding a thin manager over the config store
//! ([`patronus_config::ConfigStore`]) plus that subsystem's
//! [`patronus_config::Applier`]: a mutation writes the store, runs the
//! applier, and undoes the store write if the applier fails, so the UI, the
//! store and the kernel never disagree. Lanes only touch their own file
//! here plus one field in [`AppState`].
//!
//! `firewall`, `interfaces`, `routing` and `lan` are store-backed. `vpn`, `network`,
//! `system` and `monitoring` read live system state (wg/swanctl, ip route,
//! systemd/OpenRC, /proc, backup files); their lanes add the store-backed
//! configuration. No subsystem may show fixture rows: an empty system shows
//! an empty list (see tests/no_fixtures.rs).

pub mod activity;
#[cfg(test)]
mod alert_delivery_tests;
#[cfg(feature = "certs")]
pub mod certs;
#[cfg(not(feature = "certs"))]
pub mod certs {
    /// No certificate manager in this build: nothing to renew or warn about.
    pub fn spawn_task(_state: crate::state::AppState) {}
}
#[cfg(feature = "dns")]
pub mod dnsfilter;
pub mod firewall;
pub mod fwexpiry;
pub mod fwfeeds;
pub mod fwhits;
pub mod fwlog;
pub mod fwtrace;
#[cfg(feature = "ha")]
pub mod ha_maint;
#[cfg(feature = "ha")]
pub mod ha_sync;
pub mod host;
pub mod insight;
pub mod interfaces;
pub mod lan;
pub mod monitoring;
pub mod network;
pub mod routing;
#[cfg(feature = "segmentation")]
pub mod seg;
#[cfg(feature = "wifi-ap")]
pub mod segmentation_wifi;
pub mod speedtest;
pub mod staged;
pub mod stats;
pub mod system;
pub mod telemetry;
pub mod tunnels;
pub mod uplink;
pub mod vpn;

pub use firewall::FirewallManager;
pub use interfaces::InterfacesManager;
pub use lan::LanManager;
pub use monitoring::MonitoringManager;
pub use network::NetworkManager;
pub use routing::RoutingManager;
pub use system::SystemManager;
pub use tunnels::TunnelsManager;
pub use vpn::VpnManager;

use crate::auth::AuthState;
use patronus_config::{Applier, ConfigStore};
use patronus_secrets::SecretManager;
use std::sync::Arc;

/// Shared application state
#[derive(Clone)]
pub struct AppState {
    pub firewall: Arc<FirewallManager>,
    /// Interfaces & L2 (lane C): roles, addressing, VLAN/bond/bridge/PPPoE.
    pub interfaces: Arc<InterfacesManager>,
    /// DHCP / DNS / NTP / DDNS (lane D).
    pub lan: Arc<LanManager>,
    /// Gateways, gateway groups, default gateway, static routes (lane E).
    pub routing: Arc<RoutingManager>,
    /// Live VPN state (wg show / swanctl --list-sas).
    pub vpn: Arc<VpnManager>,
    /// WireGuard tunnels/peers and IPsec tunnels (lane F).
    pub tunnels: Arc<TunnelsManager>,
    pub network: Arc<NetworkManager>,
    pub system: Arc<SystemManager>,
    pub monitoring: Arc<MonitoringManager>,
    /// The persistent config store every subsystem adapter reads/writes.
    pub config_store: Arc<ConfigStore>,
    pub auth: AuthState,
    /// Secret storage + rotation. Backed by an in-memory store for now;
    /// swapping in `patronus_secrets::store::FileStore` plus a real
    /// master-key strategy is lane A/H follow-up work.
    pub secrets: Arc<SecretManager>,
    /// Remote / encrypted automatic backups.
    pub backup_targets: crate::backup_remote::BackupTargets,
}

impl AppState {
    /// Build the state over an opened store. `firewall_applier` is the
    /// applier firewall/NAT edits are pushed through
    /// (`patronus_firewall::FirewallApplier` in the shipped binary).
    pub async fn new(
        config_store: Arc<ConfigStore>,
        firewall_applier: Arc<dyn Applier>,
    ) -> anyhow::Result<Self> {
        Self::with_monitoring(config_store, firewall_applier, MonitoringManager::new()).await
    }

    /// [`new`](Self::new) with the monitoring state given (the command line passes the idle one).
    pub async fn with_monitoring(
        config_store: Arc<ConfigStore>,
        firewall_applier: Arc<dyn Applier>,
        monitoring: MonitoringManager,
    ) -> anyhow::Result<Self> {
        // a dry-run scope (staged-change review) reaches no applier, whatever was passed in
        let firewall_applier: Arc<dyn Applier> =
            Arc::new(patronus_config::DryGuard(firewall_applier));
        let tunnels = Arc::new(TunnelsManager::new(
            config_store.clone(),
            firewall_applier.clone(),
        ));
        Ok(Self {
            interfaces: Arc::new(InterfacesManager::system(
                config_store.clone(),
                firewall_applier.clone(),
            )),
            firewall: Arc::new(FirewallManager::new(
                config_store.clone(),
                firewall_applier.clone(),
            )),
            lan: Arc::new(
                LanManager::new(config_store.clone()).with_firewall(firewall_applier.clone()),
            ),
            routing: Arc::new(RoutingManager::new(
                config_store.clone(),
                firewall_applier.clone(),
            )),
            vpn: Arc::new(VpnManager::with_ipsec(
                config_store.clone(),
                tunnels.ipsec_applier(),
            )),
            tunnels,
            network: Arc::new(NetworkManager::new()),
            system: Arc::new(
                SystemManager::new(system::backup_dir_for(config_store.path()))
                    .with_appliers(all_appliers(firewall_applier.clone())),
            ),
            monitoring: Arc::new(monitoring),
            auth: AuthState::new(config_store.clone()),
            backup_targets: crate::backup_remote::BackupTargets::new(config_store.clone()),
            config_store,
            secrets: Arc::new(SecretManager::new(Arc::new(
                patronus_secrets::store::MemoryStore::new(),
            ))),
        })
    }
}

/// The state the command line works through (`patronus backup`, `patronus system ...`): the same managers
/// the pages use, over an opened store, with the real firewall applier.
pub async fn for_cli(store: Arc<ConfigStore>) -> anyhow::Result<AppState> {
    let fw: Arc<dyn Applier> = Arc::new(patronus_firewall::FirewallApplier);
    let mut st =
        AppState::with_monitoring(store.clone(), fw.clone(), MonitoringManager::idle()).await?;
    // what the command changes is recorded as the command's, not the web interface's
    st.lan = Arc::new(LanManager::new(store).with_firewall(fw).as_actor("cli"));
    Ok(st)
}

/// Every subsystem applier patronus-web can drive (each through `patronus
/// applyd` when its socket exists), for applying a restored backup to the
/// whole system. `firewall` is the firewall applier the state uses.
pub fn all_appliers(firewall: Arc<dyn Applier>) -> Vec<Arc<dyn Applier>> {
    use patronus_network::applyd::RemoteApplier;
    let mut v: Vec<Arc<dyn Applier>> = vec![
        RemoteApplier::wrap(Arc::new(patronus_network::SysctlApplier::default())),
        RemoteApplier::wrap(Arc::new(patronus_network::InterfacesApplier::default())),
        RemoteApplier::wrap(Arc::new(patronus_network::RoutesApplier::default())),
        firewall,
    ];
    #[cfg(feature = "segmentation")]
    v.push(RemoteApplier::wrap(Arc::new(
        patronus_firewall::seg_time::SegTimeApplier,
    )));
    v.extend(
        patronus_network::lan::appliers()
            .into_iter()
            .chain(patronus_network::vpn_appliers())
            .map(RemoteApplier::wrap),
    );
    v
}

/// What the shipped `patronus-web` (and `patronus web`) do at startup:
/// open the store, seed first-boot defaults if no boot unit ran yet (e.g.
/// in a container), push the stored firewall to the kernel, build state.
pub async fn startup(db: Option<std::path::PathBuf>) -> anyhow::Result<AppState> {
    let path = db.unwrap_or_else(patronus_config::store::default_db_path);
    let store = Arc::new(
        ConfigStore::open(&path)
            .await
            .map_err(|e| anyhow::anyhow!("config store {}: {e}", path.display()))?,
    );
    let bootstrap =
        patronus_config::Bootstrap::load(&patronus_config::defaults::default_bootstrap_path())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    let seeded = patronus_config::ensure_defaults(
        &store,
        bootstrap.as_ref(),
        &patronus_config::defaults::existing_interfaces(),
    )
    .await
    .map_err(|e| anyhow::anyhow!("seeding defaults: {e}"))?;
    for w in &seeded.warnings {
        tracing::warn!("{w}");
    }
    // router tier: management access from the upstream LAN lives in the store (the boot unit
    // normally seeded it already; this covers a web start that came first)
    let mgmt =
        patronus_config::ensure_management(&store, &patronus_config::ManagementSpec::from_env())
            .await
            .map_err(|e| anyhow::anyhow!("seeding upstream management rules: {e}"))?;
    for w in &mgmt.warnings {
        tracing::warn!("{w}");
    }
    let applier: Arc<dyn Applier> = Arc::new(patronus_firewall::FirewallApplier);
    let state = AppState::new(store.clone(), applier.clone()).await?;
    // Interfaces before the firewall (boot phase order). A failure here is
    // logged, not fatal: the UI must come up to fix it.
    match state.interfaces.apply().await {
        Ok(r) => tracing::info!(
            "interfaces applied from the store: {}",
            r.applied.join("; ")
        ),
        Err(e) => tracing::error!("{e}"),
    }
    // then static routes / the default gateway (lane E), likewise not fatal
    match state.routing.apply().await {
        Ok(r) => tracing::info!("routes applied from the store: {}", r.join("; ")),
        Err(e) => tracing::error!("routes: {e}"),
    }
    state.routing.spawn_local_monitor();
    // WireGuard tunnels (lane F, interfaces phase), likewise not fatal
    if state.tunnels.has(tunnels::Kind::WireGuard) {
        match state.tunnels.reapply(tunnels::Kind::WireGuard).await {
            Ok(r) => tracing::info!("WireGuard applied from the store: {}", r.join("; ")),
            Err(e) => tracing::error!("WireGuard: {e}"),
        }
    }
    let report = applier
        .apply(&store)
        .await
        .map_err(|e| anyhow::anyhow!("failed to apply the stored firewall to nftables: {e}"))?;
    tracing::info!(
        "firewall applied from the store: {}",
        report.applied.join("; ")
    );
    // IPsec (lane F, services phase): only when tunnels exist -- with none
    // configured the applier leaves strongSwan alone anyway
    if state.tunnels.has(tunnels::Kind::Ipsec) {
        if let Err(e) = state.tunnels.reapply(tunnels::Kind::Ipsec).await {
            tracing::error!("IPsec: {e}");
        }
    }
    // scheduled rules switch on/off on time (re-apply on a window edge)
    firewall::spawn_schedule_task(state.firewall.clone());
    // URL tables, GeoIP sets and threat feeds refresh themselves
    fwfeeds::spawn_feed_task(state.firewall.clone());
    // NFLOG collector behind the firewall log viewer
    fwlog::spawn_collector(state.firewall.clone());
    // hit counters per rule (cumulative, with the time of the last hit)
    fwhits::spawn_sampler(state.config_store.clone());
    // rules that remove themselves after a time
    fwexpiry::spawn(state.clone());
    // device segmentation: parental time limits + the time's-up page, DNS query log
    #[cfg(feature = "segmentation")]
    {
        seg::spawn_time_ticker(store.clone());
        seg::spawn_timeup_portal(store.clone());
        #[cfg(feature = "dns")]
        {
            seg::spawn_dns_log_collector(store.clone());
            seg::spawn_dns_client_mapper(store.clone(), state.lan.clone());
        }
    }
    // DNS filter lists: scheduled refresh, per-list counters and the DNS query log
    #[cfg(feature = "dns")]
    dnsfilter::spawn_filter_task(store.clone(), state.lan.clone());
    // gateway / tunnel / HA / configuration events for the event log and webhooks
    telemetry::spawn_watcher(state.clone());
    // a node that went into maintenance before a restart / upgrade leaves it once healthy again
    #[cfg(feature = "ha")]
    ha_maint::resume_at_start(state.clone());
    // the source node of an HA pair pushes its configuration to the peer when it changed
    #[cfg(feature = "ha")]
    ha_sync::spawn_pusher(state.clone());
    #[cfg(feature = "ha")]
    ha_sync::spawn_selftest(state.clone());
    // scheduled internet speed tests (off unless an interval is set)
    speedtest::spawn_scheduler(state.config_store.clone());
    // CPU / memory / throughput history and monthly data accounting
    stats::spawn_sampler(state.config_store.clone());
    // traffic insight history (conntrack deltas by country/ASN) and uplink health history
    insight::spawn_collector(state.config_store.clone());
    insight::spawn_db_refresh(state.config_store.clone());
    uplink::spawn_recorder(state.clone());
    Ok(state)
}
