//! The Applier contract: how a subsystem turns store rows into kernel /
//! daemon state.
//!
//! Every subsystem (sysctl, interfaces, VLANs, routes, firewall/NAT, DHCP,
//! DNS, VPN, HA, ...) implements [`Applier`] once, in the crate that owns
//! the subsystem (`patronus-firewall`, `patronus-network`, ...). The same
//! implementation is used by
//! - `patronus apply` at boot (all appliers, in [`Phase`] order),
//! - the web UI / API after every change (just that subsystem's applier),
//! - the declarative/GitOps engine ([`crate::apply::ApplyEngine`]), which
//!   dispatches resources to the applier that claims their kind.
//!
//! Rules for implementers (also in AGENTS.md):
//! 1. `apply` is **full-state and idempotent**: read everything the
//!    subsystem owns from the store and make the system match it. Never
//!    apply deltas; running it twice in a row must be a no-op.
//! 2. Be **atomic where the backend allows it** (one `nft -f` transaction,
//!    write config to a temp file and rename, then reload the daemon).
//! 3. **Fail closed**: on error, leave the previous working state (or a
//!    safe lockdown state), never a half-applied or wide-open one.
//! 4. Return what was done in an [`ApplyReport`]; return `Err` only when the
//!    subsystem could not be brought to the desired state.

use crate::declarative::{DeclarativeConfig, ResourceKind};
use crate::store::ConfigStore;
use async_trait::async_trait;
use patronus_core::{Error, Result};
use serde::Serialize;
use std::sync::Arc;

/// Boot/apply order. Lower phases are applied first; within a phase,
/// appliers run in registration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Kernel sysctls (ip_forward v4/v6, rp_filter, ...). Lane A.
    Sysctl = 10,
    /// Interfaces, addresses, VLANs, bonds, bridges, PPPoE. Lane C.
    Interfaces = 20,
    /// Static routes, gateways, gateway groups, policy routing. Lane E.
    Routes = 30,
    /// nftables filter + NAT (and sets fed by aliases/threat intel). Lane B.
    Firewall = 40,
    /// Daemons: DHCP, DNS, VPN, HA, IDS, ... Lanes D, F, G, J.
    Services = 50,
}

impl Phase {
    pub const ALL: [Phase; 5] = [
        Phase::Sysctl,
        Phase::Interfaces,
        Phase::Routes,
        Phase::Firewall,
        Phase::Services,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Phase::Sysctl => "sysctl",
            Phase::Interfaces => "interfaces",
            Phase::Routes => "routes",
            Phase::Firewall => "firewall",
            Phase::Services => "services",
        }
    }

    pub fn parse(s: &str) -> Option<Phase> {
        Phase::ALL.into_iter().find(|p| p.as_str() == s)
    }
}

/// What one applier did.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
pub struct ApplyReport {
    /// Human-readable lines describing what was applied.
    pub applied: Vec<String>,
    /// Non-fatal problems (a rule skipped because its interface role is
    /// unassigned, a per-interface sysctl for a device that doesn't exist).
    pub warnings: Vec<String>,
}

impl ApplyReport {
    pub fn applied(&mut self, s: impl Into<String>) {
        self.applied.push(s.into());
    }
    pub fn warn(&mut self, s: impl Into<String>) {
        let s = s.into();
        tracing::warn!("{s}");
        self.warnings.push(s);
    }
}

/// Wraps an applier so that it does nothing inside a dry-run scope
/// (`patronus_core::dryrun`): staged-change review replays edits against a
/// scratch store and must never reach the kernel or a daemon.
pub struct DryGuard(pub Arc<dyn Applier>);

#[async_trait]
impl Applier for DryGuard {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn phase(&self) -> Phase {
        self.0.phase()
    }
    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        if patronus_core::dryrun::active() {
            let mut r = ApplyReport::default();
            r.applied(format!("{}: dry run, nothing applied", self.0.name()));
            return Ok(r);
        }
        self.0.apply(store).await
    }
    async fn render(&self, store: &ConfigStore) -> Result<String> {
        self.0.render(store).await
    }
    async fn status(&self, store: &ConfigStore) -> Result<serde_json::Value> {
        self.0.status(store).await
    }
    async fn teardown(&self) -> Result<()> {
        if patronus_core::dryrun::active() {
            return Ok(());
        }
        self.0.teardown().await
    }
    fn resource_kinds(&self) -> &'static [ResourceKind] {
        self.0.resource_kinds()
    }
    async fn upsert_resource(&self, store: &ConfigStore, c: &DeclarativeConfig) -> Result<()> {
        self.0.upsert_resource(store, c).await
    }
    async fn delete_resource(&self, store: &ConfigStore, k: &ResourceKind, n: &str) -> Result<()> {
        self.0.delete_resource(store, k, n).await
    }
}

/// A subsystem that can bring the system in line with the store.
#[async_trait]
pub trait Applier: Send + Sync {
    /// Short stable name (`"sysctl"`, `"firewall"`, `"dhcp"`, ...).
    fn name(&self) -> &'static str;

    /// Which boot phase this applier belongs to.
    fn phase(&self) -> Phase;

    /// Make the system match the store for this subsystem (full state,
    /// idempotent, atomic where possible, fail closed).
    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport>;

    /// Show what `apply` would do without touching the system (the
    /// rendered nft script, the sysctl list, the daemon config file...).
    async fn render(&self, store: &ConfigStore) -> Result<String>;

    /// Live state for the UI (daemon running, DHCP leases, ...), read with
    /// the applier's privileges (via `patronus applyd` when the caller is
    /// the unprivileged web UI). Default: nothing to report.
    async fn status(&self, _store: &ConfigStore) -> Result<serde_json::Value> {
        Ok(serde_json::Value::Null)
    }

    /// Remove everything this applier manages (e.g. `patronus firewall
    /// flush`). Default: nothing to tear down.
    async fn teardown(&self) -> Result<()> {
        Ok(())
    }

    /// Declarative resource kinds this applier owns (GitOps dispatch).
    fn resource_kinds(&self) -> &'static [ResourceKind] {
        &[]
    }

    /// Store a declarative resource (create or replace by name). Only
    /// called for kinds listed in [`resource_kinds`](Self::resource_kinds);
    /// the engine calls [`apply`](Self::apply) once afterwards.
    async fn upsert_resource(
        &self,
        _store: &ConfigStore,
        config: &DeclarativeConfig,
    ) -> Result<()> {
        Err(Error::Config(format!(
            "{} does not handle declarative {:?} resources",
            self.name(),
            config.kind
        )))
    }

    /// Delete a declarative resource by name.
    async fn delete_resource(
        &self,
        _store: &ConfigStore,
        kind: &ResourceKind,
        _name: &str,
    ) -> Result<()> {
        Err(Error::Config(format!(
            "{} does not handle declarative {kind:?} resources",
            self.name()
        )))
    }
}

/// Outcome of one applier inside [`ApplierRegistry::apply_all`].
#[derive(Debug, Clone, Serialize)]
pub struct ApplierOutcome {
    pub applier: &'static str,
    pub phase: Phase,
    pub report: Option<ApplyReport>,
    pub error: Option<String>,
}

/// Outcome of a whole apply run.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ApplyRunReport {
    pub outcomes: Vec<ApplierOutcome>,
}

impl ApplyRunReport {
    pub fn ok(&self) -> bool {
        self.outcomes.iter().all(|o| o.error.is_none())
    }
    pub fn failures(&self) -> Vec<&ApplierOutcome> {
        self.outcomes.iter().filter(|o| o.error.is_some()).collect()
    }
}

/// A check every apply through a registry passes first (NIC identity: never configure a port
/// that is carried by the wrong NIC). `Some(reason)` refuses the whole apply.
#[async_trait]
pub trait ApplyGuard: Send + Sync {
    async fn refuse(&self, store: &ConfigStore) -> Option<String>;
}

/// The set of appliers a binary knows about. Built once per binary (see
/// `patronus-cli/src/commands/apply.rs::registry`).
#[derive(Default, Clone)]
pub struct ApplierRegistry {
    appliers: Vec<Arc<dyn Applier>>,
    guard: Option<Arc<dyn ApplyGuard>>,
}

impl ApplierRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an applier (builder style).
    pub fn with(mut self, a: impl Applier + 'static) -> Self {
        self.register(Arc::new(a));
        self
    }

    /// Every apply through this registry ([`apply_all`](Self::apply_all), GitOps, the root
    /// broker) asks `g` first.
    pub fn with_guard(mut self, g: Arc<dyn ApplyGuard>) -> Self {
        self.guard = Some(g);
        self
    }

    /// Why applying is refused right now, if it is.
    pub async fn refusal(&self, store: &ConfigStore) -> Option<String> {
        match &self.guard {
            Some(g) => g.refuse(store).await,
            None => None,
        }
    }

    pub fn register(&mut self, a: Arc<dyn Applier>) {
        self.appliers.push(a);
    }

    /// Add several appliers (builder style), e.g. every LAN service a
    /// feature-gated crate compiled in.
    pub fn with_all(mut self, v: impl IntoIterator<Item = Arc<dyn Applier>>) -> Self {
        for a in v {
            self.register(a);
        }
        self
    }

    /// All appliers in apply order (phase, then registration order).
    pub fn ordered(&self) -> Vec<Arc<dyn Applier>> {
        let mut v: Vec<(usize, Arc<dyn Applier>)> =
            self.appliers.iter().cloned().enumerate().collect();
        v.sort_by_key(|(i, a)| (a.phase(), *i));
        v.into_iter().map(|(_, a)| a).collect()
    }

    pub fn by_name(&self, name: &str) -> Option<Arc<dyn Applier>> {
        self.appliers.iter().find(|a| a.name() == name).cloned()
    }

    /// The applier that owns declarative `kind`, if any.
    pub fn for_kind(&self, kind: &ResourceKind) -> Option<Arc<dyn Applier>> {
        self.appliers
            .iter()
            .find(|a| a.resource_kinds().contains(kind))
            .cloned()
    }

    /// Apply every applier whose phase is in `phases` (all if `None`), in
    /// order. A failing applier does not stop later ones: a broken DHCP
    /// config must not keep the firewall from loading at boot.
    pub async fn apply_all(&self, store: &ConfigStore, phases: Option<&[Phase]>) -> ApplyRunReport {
        let mut run = ApplyRunReport::default();
        let refused = self.refusal(store).await;
        for a in self.ordered() {
            if let Some(p) = phases {
                if !p.contains(&a.phase()) {
                    continue;
                }
            }
            if let Some(why) = &refused {
                run.outcomes.push(ApplierOutcome {
                    applier: a.name(),
                    phase: a.phase(),
                    report: None,
                    error: Some(why.clone()),
                });
                continue;
            }
            tracing::info!("applying {} ({})", a.name(), a.phase().as_str());
            // An applier reads the store, then touches the kernel: it holds no transaction across
            // that. A busy store (a statement that waited out the busy timeout) is retried for the
            // apply patience (PATRONUS_STORE_LOCK_WAIT_SECS, 60 s) before the applier is reported as
            // failed: a boot-time apply must not give up on a store another process holds for a
            // while. Appliers are declarative and repeatable.
            let outcome =
                match crate::db::retry_busy_for(crate::db::apply_patience(), || a.apply(store))
                    .await
                {
                    Ok(report) => ApplierOutcome {
                        applier: a.name(),
                        phase: a.phase(),
                        report: Some(report),
                        error: None,
                    },
                    Err(e) => {
                        tracing::error!("{} failed: {e}", a.name());
                        ApplierOutcome {
                            applier: a.name(),
                            phase: a.phase(),
                            report: None,
                            error: Some(e.to_string()),
                        }
                    }
                };
            run.outcomes.push(outcome);
        }
        run
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Rec {
        name: &'static str,
        phase: Phase,
        log: Arc<Mutex<Vec<&'static str>>>,
        fail: bool,
    }

    #[async_trait]
    impl Applier for Rec {
        fn name(&self) -> &'static str {
            self.name
        }
        fn phase(&self) -> Phase {
            self.phase
        }
        async fn apply(&self, _s: &ConfigStore) -> Result<ApplyReport> {
            self.log.lock().unwrap().push(self.name);
            if self.fail {
                return Err(Error::Config("boom".into()));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> Result<String> {
            Ok(String::new())
        }
    }

    #[test]
    fn phases_round_trip_by_name() {
        let names: Vec<&str> = Phase::ALL.iter().map(|p| p.as_str()).collect();
        assert_eq!(
            names,
            vec!["sysctl", "interfaces", "routes", "firewall", "services"]
        );
        for p in Phase::ALL {
            assert_eq!(Phase::parse(p.as_str()), Some(p));
        }
        assert_eq!(Phase::parse("bogus"), None);
    }

    #[test]
    fn reports_record_applied_and_warnings() {
        let mut r = ApplyReport::default();
        r.applied("a");
        r.warn("w");
        assert_eq!(r.applied, vec!["a"]);
        assert_eq!(r.warnings, vec!["w"]);
    }

    struct Gitops;
    #[async_trait]
    impl Applier for Gitops {
        fn name(&self) -> &'static str {
            "gitops-fw"
        }
        fn phase(&self) -> Phase {
            Phase::Firewall
        }
        async fn apply(&self, _s: &ConfigStore) -> Result<ApplyReport> {
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> Result<String> {
            Ok(String::new())
        }
        fn resource_kinds(&self) -> &'static [ResourceKind] {
            &[ResourceKind::FirewallRule]
        }
    }

    #[tokio::test]
    async fn lookup_by_name_and_kind_and_default_resource_handlers_refuse() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let reg = ApplierRegistry::new()
            .with(Rec {
                name: "sysctl",
                phase: Phase::Sysctl,
                log,
                fail: false,
            })
            .with(Gitops);
        assert_eq!(reg.by_name("gitops-fw").unwrap().name(), "gitops-fw");
        assert_eq!(reg.by_name("sysctl").unwrap().name(), "sysctl");
        assert!(reg.by_name("dhcp").is_none());
        assert_eq!(
            reg.for_kind(&ResourceKind::FirewallRule).unwrap().name(),
            "gitops-fw"
        );
        assert!(reg.for_kind(&ResourceKind::NatRule).is_none());

        // an applier that does not own declarative kinds must refuse them,
        // never pretend to have stored them
        let sysctl = reg.by_name("sysctl").unwrap();
        assert!(sysctl.resource_kinds().is_empty());
        let store = ConfigStore::open_in_memory().await.unwrap();
        let cfg = crate::ConfigParser::parse_yaml(
            "- apiVersion: patronus.firewall/v1\n  kind: FirewallRule\n  metadata:\n    name: x\n  spec:\n    action: allow\n    interface: eth0\n    source: {}\n    destination: {}\n",
        )
        .expect("yaml")
        .remove(0);
        assert!(sysctl.upsert_resource(&store, &cfg).await.is_err());
        assert!(sysctl
            .delete_resource(&store, &ResourceKind::FirewallRule, "x")
            .await
            .is_err());
    }

    /// An applier whose every method returns something recognisable, so a test can tell
    /// that `DryGuard` forwards each call (and which) instead of answering itself.
    struct Probe {
        calls: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl Applier for Probe {
        fn name(&self) -> &'static str {
            "probe"
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, _s: &ConfigStore) -> Result<ApplyReport> {
            self.calls.lock().unwrap().push("apply".into());
            let mut r = ApplyReport::default();
            r.applied("probe-applied");
            Ok(r)
        }
        async fn render(&self, _s: &ConfigStore) -> Result<String> {
            Ok("probe-script".into())
        }
        async fn status(&self, _s: &ConfigStore) -> Result<serde_json::Value> {
            Ok(serde_json::json!({"probe": true}))
        }
        async fn teardown(&self) -> Result<()> {
            self.calls.lock().unwrap().push("teardown".into());
            Err(Error::Config("probe-teardown".into()))
        }
        fn resource_kinds(&self) -> &'static [ResourceKind] {
            &[ResourceKind::NatRule]
        }
        async fn upsert_resource(&self, _s: &ConfigStore, c: &DeclarativeConfig) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("upsert {}", c.metadata.name));
            Err(Error::Config("probe-upsert".into()))
        }
        async fn delete_resource(&self, _s: &ConfigStore, k: &ResourceKind, n: &str) -> Result<()> {
            self.calls.lock().unwrap().push(format!("delete {k:?} {n}"));
            Err(Error::Config("probe-delete".into()))
        }
    }

    #[tokio::test]
    async fn dry_guard_forwards_everything_and_stops_writes_inside_a_dry_run() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let g = DryGuard(Arc::new(Probe {
            calls: calls.clone(),
        }));
        let store = ConfigStore::open_in_memory().await.unwrap();
        let cfg = crate::ConfigParser::parse_yaml(
            "- apiVersion: patronus.firewall/v1\n  kind: FirewallRule\n  metadata:\n    name: x\n  spec:\n    action: allow\n    interface: eth0\n    source: {}\n    destination: {}\n",
        )
        .expect("yaml")
        .remove(0);

        // identity and read-only calls pass straight through, dry run or not
        assert_eq!(g.name(), "probe");
        assert_eq!(g.phase(), Phase::Services);
        assert_eq!(g.render(&store).await.unwrap(), "probe-script");
        assert_eq!(
            g.status(&store).await.unwrap(),
            serde_json::json!({"probe": true})
        );
        assert_eq!(g.resource_kinds(), &[ResourceKind::NatRule]);

        // live: apply / teardown / upsert / delete reach the wrapped applier
        let r = g.apply(&store).await.unwrap();
        assert_eq!(r.applied, vec!["probe-applied"]);
        assert!(g
            .teardown()
            .await
            .unwrap_err()
            .to_string()
            .contains("probe-teardown"));
        assert!(g
            .upsert_resource(&store, &cfg)
            .await
            .unwrap_err()
            .to_string()
            .contains("probe-upsert"));
        assert!(g
            .delete_resource(&store, &ResourceKind::NatRule, "n1")
            .await
            .unwrap_err()
            .to_string()
            .contains("probe-delete"));
        assert_eq!(
            *calls.lock().unwrap(),
            vec!["apply", "teardown", "upsert x", "delete NatRule n1"]
        );
        calls.lock().unwrap().clear();

        // dry run: apply and teardown do nothing (and say so); nothing reaches the wrapped one
        patronus_core::dryrun::scope(async {
            let r = g.apply(&store).await.unwrap();
            assert_eq!(r.applied, vec!["probe: dry run, nothing applied"]);
            g.teardown().await.unwrap();
        })
        .await;
        assert!(
            calls.lock().unwrap().is_empty(),
            "{:?}",
            calls.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn with_all_registers_every_applier_and_status_defaults_to_null() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let rec = |name, phase| -> Arc<dyn Applier> {
            Arc::new(Rec {
                name,
                phase,
                log: log.clone(),
                fail: false,
            })
        };
        let reg = ApplierRegistry::new().with_all(vec![
            rec("dns", Phase::Services),
            rec("dhcp", Phase::Services),
        ]);
        let names: Vec<&str> = reg.ordered().iter().map(|a| a.name()).collect();
        assert_eq!(names, vec!["dns", "dhcp"]);
        let store = ConfigStore::open_in_memory().await.unwrap();
        let st = reg.by_name("dhcp").unwrap().status(&store).await.unwrap();
        assert!(st.is_null(), "{st}");
    }

    #[tokio::test]
    async fn applies_in_dependency_order_and_continues_past_failures() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mk = |name, phase, fail| Rec {
            name,
            phase,
            log: log.clone(),
            fail,
        };
        // Registered out of order on purpose.
        let reg = ApplierRegistry::new()
            .with(mk("dhcp", Phase::Services, false))
            .with(mk("firewall", Phase::Firewall, false))
            .with(mk("routes", Phase::Routes, true))
            .with(mk("sysctl", Phase::Sysctl, false))
            .with(mk("interfaces", Phase::Interfaces, false));
        let store = ConfigStore::open_in_memory().await.unwrap();
        let run = reg.apply_all(&store, None).await;
        assert_eq!(
            *log.lock().unwrap(),
            vec!["sysctl", "interfaces", "routes", "firewall", "dhcp"]
        );
        assert!(!run.ok());
        assert_eq!(run.failures()[0].applier, "routes");

        log.lock().unwrap().clear();
        let run = reg.apply_all(&store, Some(&[Phase::Firewall])).await;
        // a guard refuses every applier, and none of them runs
        struct No;
        #[async_trait]
        impl ApplyGuard for No {
            async fn refuse(&self, _s: &ConfigStore) -> Option<String> {
                Some("ports on the wrong NIC".into())
            }
        }
        let before = log.lock().unwrap().len();
        let guarded = reg.clone().with_guard(Arc::new(No));
        let r = guarded.apply_all(&store, None).await;
        assert!(
            !r.ok()
                && r.outcomes
                    .iter()
                    .all(|o| o.error.as_deref() == Some("ports on the wrong NIC"))
        );
        assert_eq!(log.lock().unwrap().len(), before, "nothing applied");
        assert!(run.ok());
        assert_eq!(*log.lock().unwrap(), vec!["firewall"]);
    }
}
