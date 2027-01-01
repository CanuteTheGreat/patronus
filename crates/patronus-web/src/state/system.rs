//! System state: host facts, configuration backups (real files) and the
//! init-managed services Patronus depends on (real systemd/OpenRC state).
//!
//! This file used to hold fixtures: two backups from January 2024 with
//! made-up sizes, a "Create backup" that only inserted a "0 MB" row, five
//! services "Running" for "15d 8h 42m", an always-available
//! `patronus-core 0.1.1` update and invented users. Users now come from the
//! auth store (`state.auth.user_store`); update checks are not implemented
//! (Gentoo updates through Portage) and the API says so.

use patronus_config::{Applier, ConfigStore};
use patronus_core::service::{InitSystem, ServiceManager, ServiceState};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The last service list and when it was probed (see `list_services`).
static SERVICES_CACHE: tokio::sync::Mutex<
    Option<(std::time::Instant, Vec<crate::templates::Service>)>,
> = tokio::sync::Mutex::const_new(None);
const SERVICES_TTL: std::time::Duration = std::time::Duration::from_secs(2);

pub use patronus_network::services::KNOWN_SERVICES;

/// Whether restoring export document `doc` replaces the web accounts:
/// only a document whose `web_users` has an enabled admin does;
/// [`SystemManager::restore`] keeps the current accounts otherwise, so a
/// restore can never lock everyone out.
pub fn restores_accounts(doc: &Value) -> bool {
    doc.get("tables")
        .and_then(|t| t.get("web_users"))
        .is_some_and(has_enabled_admin)
}

fn has_enabled_admin(users: &Value) -> bool {
    users.as_array().is_some_and(|rows| {
        rows.iter().any(|r| {
            r.get("role").and_then(Value::as_str) == Some("admin")
                && r.get("enabled").and_then(Value::as_i64).unwrap_or(1) != 0
        })
    })
}

/// System management operations.
pub struct SystemManager {
    backup_dir: PathBuf,
    /// Every subsystem applier this process can drive (through applyd when
    /// it runs), used to apply a restored configuration.
    appliers: Vec<Arc<dyn Applier>>,
    /// Tests: whether a commit-confirm timer is "running" (None = ask
    /// `patronus applyd`, which enforces the deadlines).
    watchdog: Option<bool>,
}

/// Where configuration backups live: `$PATRONUS_BACKUP_DIR`, else a
/// `backups` directory next to the config store
/// (`/var/lib/patronus/backups` on an installed box).
pub fn backup_dir_for(db_path: &Path) -> PathBuf {
    if let Some(d) = std::env::var_os("PATRONUS_BACKUP_DIR") {
        return PathBuf::from(d);
    }
    db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("backups")
}

/// A backup name the API accepts: what [`SystemManager::create_backup`]
/// writes, nothing that could leave the backup directory.
pub fn is_backup_name(name: &str) -> bool {
    name.starts_with("patronus-config-")
        && name.ends_with(".json")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && !name.contains("..")
}

#[derive(Debug)]
pub enum ServiceError {
    /// Not one of [`KNOWN_SERVICES`] or not installed on this box.
    NotManaged(String),
    /// The init system refused or failed (e.g. permission denied).
    Failed(String),
}

impl std::error::Error for ServiceError {}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::NotManaged(n) => write!(
                f,
                "{n} is not a Patronus-managed service installed on this system"
            ),
            ServiceError::Failed(e) => f.write_str(e),
        }
    }
}

impl SystemManager {
    pub fn new(backup_dir: PathBuf) -> Self {
        Self {
            backup_dir,
            appliers: Vec::new(),
            watchdog: None,
        }
    }

    /// Pretend the commit-confirm timer is (not) running; for tests that have
    /// no `patronus applyd`.
    pub fn with_watchdog(mut self, running: bool) -> Self {
        self.watchdog = Some(running);
        self
    }

    /// Is something independent of this process ready to enforce a
    /// commit-confirm deadline? A change is never armed without one.
    pub async fn watchdog_available(&self) -> bool {
        match self.watchdog {
            Some(v) => v,
            None => {
                patronus_network::applyd::watchdog_alive(&patronus_network::applyd::socket_path())
                    .await
            }
        }
    }

    /// Revert the pending commit-confirm now (the user pressed "Revert now").
    pub async fn revert_now(
        &self,
        store: &ConfigStore,
        actor: &str,
    ) -> anyhow::Result<Option<i64>> {
        patronus_config::generations::revert_now(store, actor, "reverted by hand", || async {
            self.apply_all(store).await.map(|_| ())
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// What `patronus applyd`'s timer does at the deadline, for tests that
    /// drive the clock.
    pub async fn revert_if_due(&self, store: &ConfigStore) -> anyhow::Result<Option<i64>> {
        patronus_config::generations::revert_if_due(store, "commit-confirm", || async {
            self.apply_all(store).await.map(|_| ())
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// The appliers a restore runs, in any order (sorted by boot phase).
    pub fn with_appliers(mut self, mut v: Vec<Arc<dyn Applier>>) -> Self {
        v.sort_by_key(|a| a.phase());
        self.appliers = v;
        self
    }

    /// Apply what `ha.standby` changes: the sysctls (forwarding) and every held subsystem, in
    /// boot phase order. A failure names the applier.
    pub async fn apply_standby_change(&self, store: &ConfigStore) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for a in &self.appliers {
            if a.name() != "sysctl" && !patronus_network::ha_standby::is_held(a.name()) {
                continue;
            }
            match a.apply(store).await {
                Ok(r) => out.extend(r.applied.into_iter().map(|l| format!("{}: {l}", a.name()))),
                Err(e) => return Err(format!("{}: {e}", a.name())),
            }
        }
        Ok(out)
    }

    /// Apply every subsystem from the store (what a revert does), for staged apply.
    pub async fn apply_all_pub(&self, store: &ConfigStore) -> Result<Vec<String>, String> {
        self.apply_all(store).await
    }

    async fn apply_all(&self, store: &ConfigStore) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for a in &self.appliers {
            // a busy store is retried (bounded) before the restore is undone for it
            match patronus_config::db::retry_busy(|| a.apply(store)).await {
                Ok(r) => {
                    out.extend(r.applied.into_iter().map(|l| format!("{}: {l}", a.name())));
                    out.extend(
                        r.warnings
                            .into_iter()
                            .map(|l| format!("{}: warning: {l}", a.name())),
                    );
                }
                Err(e) => return Err(format!("{}: {e}", a.name())),
            }
        }
        Ok(out)
    }

    /// Replace the configuration with an export document and apply it to
    /// the whole system. The previous configuration is kept as a revision;
    /// if any subsystem refuses the restored configuration it is put back
    /// (and re-applied) and the error says which one. A document without
    /// an enabled admin account keeps the current accounts, so a restore
    /// can never lock everyone out.
    pub async fn restore(
        &self,
        store: &ConfigStore,
        doc: &Value,
        what: &str,
    ) -> anyhow::Result<Vec<String>> {
        self.restore_as(store, doc, what, "web", "change").await
    }

    /// [`restore`](Self::restore) recorded as generation kind `kind`
    /// (`rollback`, `import`, ...) made by `actor`.
    pub async fn restore_as(
        &self,
        store: &ConfigStore,
        doc: &Value,
        what: &str,
        actor: &str,
        kind: &str,
    ) -> anyhow::Result<Vec<String>> {
        let mut doc = doc.clone();
        let tables = doc
            .get_mut("tables")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Invalid backup: not a Patronus configuration export (no \"tables\")"
                )
            })?;
        let mut notes = Vec::new();
        if tables
            .get("web_users")
            .is_some_and(|users| !has_enabled_admin(users))
        {
            tables.remove("web_users");
            notes.push(
                "the backup has no enabled admin account: kept the current web accounts"
                    .to_string(),
            );
        }
        // A generation holds the configuration as it was right AFTER its change (as in pfSense and OPNsense).
        // Restoring the newest one, or one that equals the running configuration, therefore changes nothing:
        // say so, instead of an "ok" that reads like an undo of the change in its label.
        if let Ok(now) = store.export_json().await {
            // the store itself adds `setup.completed` to a restored configuration: not a difference
            let plain = |d: &Value| {
                let mut d = d.clone();
                if let Some(rows) = d
                    .pointer_mut("/tables/lan_settings")
                    .and_then(Value::as_array_mut)
                {
                    rows.retain(|r| {
                        r.get("key").and_then(Value::as_str) != Some("setup.completed")
                    });
                }
                // the once-per-group import markers of the settings database carry a timestamp and are written at
                // the first start after an upgrade: bookkeeping, not configuration
                if let Some(rows) = d
                    .pointer_mut("/tables/system_config")
                    .and_then(Value::as_array_mut)
                {
                    rows.retain(|r| {
                        !r.get("key")
                            .and_then(Value::as_str)
                            .is_some_and(|k| k.starts_with("settings.imported."))
                    });
                }
                // who changed a setting and when is history about the values (which are compared above)
                if let Some(t) = d.pointer_mut("/tables").and_then(Value::as_object_mut) {
                    t.remove("setting_history");
                }
                patronus_config::generations::content_hash(&d)
            };
            if plain(&now) == plain(&doc) {
                notes.push(format!(
                    "{what} is the configuration that is running now, so nothing changed. A generation holds the configuration as it was right after its change: to undo a change, go back to the generation just below it"
                ));
            }
        }
        let message = match kind {
            "rollback" => format!("rollback to {what}"),
            "import" => format!("import of {what}"),
            _ => format!("restore of {what}"),
        };
        let rev = store
            .snapshot_kind(actor, &message, kind)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        store
            .import_checked(&doc)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        match self.apply_all(store).await {
            Ok(lines) => {
                let _ = store
                    .audit(actor, "restore", "config", Some(what), &Value::Null)
                    .await;
                let _ = store.seal().await;
                notes.extend(lines);
                notes.extend(self.restore_access_point(&doc).await);
                notes.extend(self.restore_accounts(&doc).await);
                Ok(notes)
            }
            Err(failed) => {
                if let Err(e) = store.restore_revision(rev, actor).await {
                    tracing::error!(
                        "could not put the configuration back after a failed restore: {e}"
                    );
                }
                if let Err(e) = self.apply_all(store).await {
                    tracing::warn!("re-applying the previous configuration: {e}");
                }
                Err(anyhow::anyhow!(
                    "restore of {what} was undone because it could not be applied: {failed}"
                ))
            }
        }
    }

    /// Put a backup's access-point Wi-Fi file back (when it has one and this unit is an access point). Its own
    /// failure is reported but does not undo the configuration restore: the radios are rolled back to the settings
    /// that worked.
    async fn restore_access_point(&self, doc: &Value) -> Vec<String> {
        let Some(t) = doc.pointer("/access_point/ap_env").and_then(Value::as_str) else {
            return Vec::new();
        };
        let have = self
            .system_op("wifi_export", Value::Null)
            .await
            .ok()
            .and_then(|v| v.get("ap_env").and_then(Value::as_str).map(str::to_string));
        if have.is_none() {
            return vec!["the backup has access-point Wi-Fi settings; this unit has no access-point Wi-Fi, skipped".into()];
        }
        if have.as_deref() == Some(t) {
            return vec!["Wi-Fi: access-point settings unchanged".into()];
        }
        match self
            .system_op("wifi_restore", serde_json::json!({ "ap_env": t }))
            .await
        {
            Ok(_) => vec!["Wi-Fi: access-point settings restored, radios restarted".into()],
            Err(e) => vec![format!("Wi-Fi: access-point settings NOT restored: {e}")],
        }
    }

    /// Put a backup's system login accounts back (router tier: human accounts with their password hashes, groups and
    /// SSH keys, and root's SSH keys), so a restore after a reset brings the administrators' logins back.
    async fn restore_accounts(&self, doc: &Value) -> Vec<String> {
        let Some(a) = doc.get("system_accounts") else {
            return Vec::new();
        };
        if !embedded_tier() {
            return vec!["the backup has system login accounts; this system manages its accounts itself, skipped".into()];
        }
        match self.system_op("accounts_restore", a.clone()).await {
            Ok(v) => v["notes"]
                .as_array()
                .map(|n| {
                    n.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            Err(e) => vec![format!("system accounts NOT restored: {e}")],
        }
    }

    /// Store an uploaded export as a backup file (so it is listed, can be
    /// downloaded again and restored), after checking it is one.
    pub async fn save_upload(
        &self,
        bytes: &[u8],
    ) -> anyhow::Result<(crate::templates::Backup, Value)> {
        let doc: Value = serde_json::from_slice(bytes)
            .map_err(|e| anyhow::anyhow!("Invalid backup file: not JSON ({e})"))?;
        if !doc.get("tables").is_some_and(Value::is_object) {
            anyhow::bail!(
                "Invalid backup file: not a Patronus configuration export (no \"tables\")"
            );
        }
        let text = String::from_utf8_lossy(bytes).into_owned();
        let b = self.write_backup_file(text, "-upload").await?;
        Ok((b, doc))
    }

    /// What the page's "restore from a file" and `patronus backup restore-file` do: decrypt an encrypted
    /// remote backup (`PBK1`) with `passphrase`, keep the file as a backup and restore it. Returns the kept
    /// backup, the document and the lines the appliers reported.
    pub async fn restore_upload(
        &self,
        store: &ConfigStore,
        body: &[u8],
        passphrase: Option<&str>,
        actor: &str,
    ) -> anyhow::Result<(crate::templates::Backup, Value, Vec<String>)> {
        let plain;
        let body = if crate::backup_remote::is_encrypted(body) {
            let Some(p) = passphrase else {
                anyhow::bail!(
                    "Invalid backup: it is encrypted, send the passphrase in the X-Backup-Passphrase header"
                );
            };
            plain = crate::backup_remote::decrypt(body, p)?;
            &plain[..]
        } else {
            body
        };
        let (b, doc) = self.save_upload(body).await?;
        let lines = self
            .restore_as(store, &doc, &b.name, actor, "import")
            .await?;
        Ok((b, doc, lines))
    }

    /// POST /api/system/factory-reset without the confirmation (the caller asks for it): back the configuration
    /// up, then replace it with a first-boot one (interface roles from patronus.toml, the safe default ruleset)
    /// and apply it. Web accounts are kept. Returns the backup's name and what the appliers reported.
    pub async fn factory_reset(
        &self,
        store: &ConfigStore,
    ) -> anyhow::Result<(String, Vec<String>)> {
        let backup = self.create_backup(store).await?;
        // the defaults are built on a scratch store; that future is not Send, so it runs on a blocking thread
        let handle = tokio::runtime::Handle::current();
        let doc = tokio::task::spawn_blocking(move || {
            handle.block_on(async {
                let scratch = patronus_config::ConfigStore::open_in_memory()
                    .await
                    .map_err(|e| e.to_string())?;
                let bootstrap = patronus_config::defaults::Bootstrap::load(
                    &patronus_config::defaults::default_bootstrap_path(),
                )
                .ok()
                .flatten();
                patronus_config::defaults::ensure_defaults(
                    &scratch,
                    bootstrap.as_ref(),
                    &patronus_config::defaults::existing_interfaces(),
                )
                .await
                .map_err(|e| format!("building the defaults: {e}"))?;
                scratch.export_json().await.map_err(|e| e.to_string())
            })
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let lines = self.restore(store, &doc, "factory reset").await?;
        Ok((backup.name, lines))
    }

    /// Read a stored backup as a document.
    pub async fn backup_doc(&self, name: &str) -> anyhow::Result<Option<Value>> {
        match self.read_backup(name).await? {
            None => Ok(None),
            Some(b) => Ok(Some(serde_json::from_slice(&b).map_err(|e| {
                anyhow::anyhow!("Invalid backup {name}: not JSON ({e})")
            })?)),
        }
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// Dashboard / status facts, measured now.
    pub async fn get_info(&self) -> anyhow::Result<crate::templates::SystemInfo> {
        let s = super::host::sample(std::time::Duration::from_millis(250)).await;
        Ok(crate::templates::SystemInfo {
            hostname: super::host::hostname(),
            uptime: super::host::uptime_secs().unwrap_or(0),
            cpu_usage: s.cpu_percent.unwrap_or(0.0),
            memory_usage: super::host::memory().map(|m| m.0).unwrap_or(0.0),
            disk_usage: super::host::disk_percent("/").unwrap_or(0.0),
            load_avg: super::host::load_average().unwrap_or((0.0, 0.0, 0.0)),
        })
    }

    // --- backups ------------------------------------------------------------

    /// The backup files in the backup directory, newest first, with their
    /// real size and whether they parse as a config export.
    pub async fn list_backups(&self) -> anyhow::Result<Vec<crate::templates::Backup>> {
        let dir = self.backup_dir.clone();
        tokio::task::spawn_blocking(move || {
            let rd = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => anyhow::bail!("{}: {e}", dir.display()),
            };
            let mut out = Vec::new();
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !is_backup_name(&name) {
                    continue;
                }
                out.push(describe_backup(&ent.path(), &name)?);
            }
            out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.name.cmp(&a.name)));
            Ok(out)
        })
        .await?
    }

    /// Export the whole config store into a new backup file (0600) and
    /// return what was written.
    pub async fn create_backup(
        &self,
        store: &patronus_config::ConfigStore,
    ) -> anyhow::Result<crate::templates::Backup> {
        let mut doc = store
            .export_json()
            .await
            .map_err(|e| anyhow::anyhow!("exporting the configuration: {e}"))?;
        // an access point's Wi-Fi (networks, passwords, radios) lives in its access-point file, not in the store
        if let Ok(v) = self.system_op("wifi_export", Value::Null).await {
            if let Some(t) = v.get("ap_env").and_then(Value::as_str) {
                doc["access_point"] = serde_json::json!({ "ap_env": t });
            }
        }
        // the router tier's own login accounts (its /etc is Patronus' own): restored by restore_accounts
        if embedded_tier() {
            if let Ok(v) = self.system_op("accounts_export", Value::Null).await {
                doc["system_accounts"] = v;
            }
        }
        let text = serde_json::to_string_pretty(&doc)? + "\n";
        self.write_backup_file(text, "").await
    }

    /// Write `text` to a new 0600 file `patronus-config-<time><suffix>.json`.
    async fn write_backup_file(
        &self,
        text: String,
        suffix: &'static str,
    ) -> anyhow::Result<crate::templates::Backup> {
        let dir = self.backup_dir.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
            let now = chrono::Utc::now();
            let base = format!(
                "patronus-config-{}-{:03}{suffix}",
                now.format("%Y%m%d-%H%M%S"),
                now.timestamp_subsec_millis()
            );
            for n in 0..100 {
                let name = if n == 0 {
                    format!("{base}.json")
                } else {
                    format!("{base}-{n}.json")
                };
                let path = dir.join(&name);
                let mut f = match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => anyhow::bail!("{}: {e}", path.display()),
                };
                f.write_all(text.as_bytes())?;
                f.sync_all()?;
                return describe_backup(&path, &name);
            }
            anyhow::bail!(
                "could not pick a free backup file name in {}",
                dir.display()
            )
        })
        .await?
    }

    fn backup_path(&self, name: &str) -> anyhow::Result<PathBuf> {
        if !is_backup_name(name) {
            anyhow::bail!("not a backup name: {name:?}");
        }
        Ok(self.backup_dir.join(name))
    }

    /// The bytes of one backup (for download). `Ok(None)` if absent.
    pub async fn read_backup(&self, name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let path = self.backup_path(name)?;
        match tokio::fs::read(&path).await {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow::anyhow!("{}: {e}", path.display())),
        }
    }

    /// Delete one backup. `Ok(false)` if it did not exist.
    pub async fn delete_backup(&self, name: &str) -> anyhow::Result<bool> {
        let path = self.backup_path(name)?;
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(anyhow::anyhow!("{}: {e}", path.display())),
        }
    }

    // --- services -----------------------------------------------------------

    /// The installed [`KNOWN_SERVICES`] with their real init-system state.
    pub async fn list_services(&self) -> anyhow::Result<Vec<crate::templates::Service>> {
        // One probe at a time and at most one per SERVICES_TTL: every probe starts a process per installed service, and
        // each open dashboard asks every few seconds (live widget, page refresh) - on a small router that alone kept a
        // core busy and made every other page slower. `control_service` drops the cache, so a restart shows at once.
        let mut cache = SERVICES_CACHE.lock().await;
        if let Some((at, list)) = cache.as_ref() {
            if at.elapsed() < SERVICES_TTL {
                return Ok(list.clone());
            }
        }
        let list: Vec<crate::templates::Service> = tokio::task::spawn_blocking(|| {
            let mgr = ServiceManager::new();
            installed_services(mgr.init_system())
                .into_iter()
                .map(|(name, description)| probe_service(&mgr, name, description))
                .collect()
        })
        .await?;
        *cache = Some((std::time::Instant::now(), list.clone()));
        Ok(list)
    }

    /// start / stop / restart through systemd or OpenRC. Only installed
    /// [`KNOWN_SERVICES`] can be controlled. patronus-web runs unprivileged,
    /// so the request goes to `patronus applyd` (root) whenever its socket
    /// exists; as root (containers) it runs here.
    pub async fn control_service(&self, name: &str, action: &str) -> Result<(), ServiceError> {
        let r = self.control_service_now(name, action).await;
        *SERVICES_CACHE.lock().await = None;
        r
    }

    async fn control_service_now(&self, name: &str, action: &str) -> Result<(), ServiceError> {
        let mgr = ServiceManager::new();
        let installed = installed_services(mgr.init_system());
        if !installed.iter().any(|(n, _)| *n == name) {
            return Err(ServiceError::NotManaged(name.to_string()));
        }
        patronus_network::services::check(name, action, &installed)
            .map_err(|e| ServiceError::Failed(e.to_string()))?;
        let socket = patronus_network::applyd::socket_path();
        if !nix::unistd::geteuid().is_root() && socket.exists() {
            return patronus_network::applyd::request_service(&socket, name, action)
                .await
                .map_err(|e| ServiceError::Failed(e.to_string()));
        }
        let name = name.to_string();
        let action = action.to_string();
        tokio::task::spawn_blocking(move || {
            patronus_network::services::control(&name, &action)
                .map_err(|e| ServiceError::Failed(e.to_string()))
        })
        .await
        .map_err(|e| ServiceError::Failed(e.to_string()))?
    }

    /// A privileged system operation (reboot, shutdown, update_*): through
    /// `patronus applyd` (root) when its socket exists, else here (root).
    pub async fn system_op(
        &self,
        action: &str,
        params: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        patronus_network::sysops::op(action, params).await
    }

    /// Hostname, DNS domain, time zone and resolvers as the system has them.
    pub async fn get_config(&self) -> anyhow::Result<crate::templates::SystemConfig> {
        let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let (domain, dns_servers) = parse_resolv_conf(&resolv);
        Ok(crate::templates::SystemConfig {
            hostname: super::host::hostname(),
            domain: domain.unwrap_or_default(),
            timezone: timezone(),
            dns_servers,
        })
    }
}

fn describe_backup(path: &Path, name: &str) -> anyhow::Result<crate::templates::Backup> {
    let meta = std::fs::metadata(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    let created: chrono::DateTime<chrono::Utc> = meta
        .modified()
        .map(Into::into)
        .unwrap_or_else(|_| chrono::Utc::now());
    let is_valid = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .is_some_and(|v| v.get("tables").is_some_and(|t| t.is_object()));
    Ok(crate::templates::Backup {
        id: name.to_string(),
        name: name.to_string(),
        created_at: created.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        size: super::vpn::format_bytes(meta.len()),
        size_bytes: meta.len(),
        backup_type: "Configuration (config store export)".to_string(),
        is_valid,
    })
}

fn installed_services(init: InitSystem) -> Vec<(&'static str, &'static str)> {
    patronus_network::services::installed(init)
}

fn probe_service(
    mgr: &ServiceManager,
    name: &'static str,
    description: &'static str,
) -> crate::templates::Service {
    let state = mgr.status(name);
    let (status, is_running) = match &state {
        Ok(ServiceState::Running) => ("Running".to_string(), true),
        Ok(ServiceState::Stopped) => ("Stopped".to_string(), false),
        Ok(ServiceState::Failed) => ("Failed".to_string(), false),
        Ok(ServiceState::Unknown) => ("Unknown".to_string(), false),
        Err(e) => (format!("Unknown ({e})"), false),
    };
    let pid = is_running.then(|| mgr.main_pid(name)).flatten();
    let uptime = pid.and_then(process_age_secs);
    let rss = pid.and_then(process_rss_bytes);
    crate::templates::Service {
        name: name.to_string(),
        description: description.to_string(),
        status,
        is_running,
        enabled: mgr.is_enabled(name).unwrap_or(false),
        uptime_display: uptime
            .map(super::host::format_duration)
            .unwrap_or_else(|| "—".to_string()),
        memory_display: rss
            .map(super::vpn::format_bytes)
            .unwrap_or_else(|| "—".to_string()),
    }
}

/// Seconds a process has been running (start time from /proc/PID/stat).
fn process_age_secs(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let start_ticks = parse_stat_starttime(&stat)?;
    let hz = nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)
        .ok()
        .flatten()
        .filter(|h| *h > 0)? as u64;
    Some(super::host::uptime_secs()?.saturating_sub(start_ticks / hz))
}

/// Field 22 (starttime) of /proc/PID/stat; the command name (field 2) may
/// contain spaces and parentheses, so count from the last ')'.
pub fn parse_stat_starttime(stat: &str) -> Option<u64> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(19)?.parse().ok()
}

fn process_rss_bytes(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_vmrss(&status)
}

pub fn parse_vmrss(status: &str) -> Option<u64> {
    let kb: u64 = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some(kb * 1024)
}

/// (search/domain, nameservers) from resolv.conf text.
pub fn parse_resolv_conf(text: &str) -> (Option<String>, Vec<String>) {
    let mut domain = None;
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut w = line.split_whitespace();
        match w.next() {
            Some("nameserver") => servers.extend(w.next().map(str::to_string)),
            Some("domain") => domain = w.next().map(str::to_string),
            Some("search") if domain.is_none() => domain = w.next().map(str::to_string),
            _ => {}
        }
    }
    (domain, servers)
}

/// Time zone: /etc/timezone (Gentoo/OpenRC), else the /etc/localtime link.
fn timezone() -> String {
    if let Ok(t) = std::fs::read_to_string("/etc/timezone") {
        let t = t.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    match std::fs::read_link("/etc/localtime") {
        Ok(p) => {
            let s = p.to_string_lossy();
            s.split_once("zoneinfo/")
                .map(|(_, z)| z.to_string())
                .unwrap_or_else(|| s.into_owned())
        }
        Err(_) if Path::new("/etc/localtime").exists() => {
            "set (/etc/localtime is a copy, zone name unknown)".to_string()
        }
        Err(_) => "UTC (no /etc/localtime)".to_string(),
    }
}

/// The router-tier image (`PATRONUS_TIER=embedded` in /etc/patronus-release), whose /etc Patronus owns.
pub fn embedded_tier() -> bool {
    std::fs::read_to_string(
        std::env::var("PATRONUS_RELEASE_FILE").unwrap_or_else(|_| "/etc/patronus-release".into()),
    )
    .unwrap_or_default()
    .lines()
    .any(|l| l.trim() == "PATRONUS_TIER=embedded")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store(dir: &Path) -> patronus_config::ConfigStore {
        patronus_config::ConfigStore::open(dir.join("config.db"))
            .await
            .unwrap()
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("patronus-web-sys-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn backups_are_real_files_with_real_sizes() {
        let dir = tmp();
        let st = store(&dir).await;
        let sys = SystemManager::new(backup_dir_for(&dir.join("config.db")));
        assert_eq!(sys.backup_dir(), dir.join("backups"));
        assert!(
            sys.list_backups().await.unwrap().is_empty(),
            "a new box has no backups"
        );

        let b = sys.create_backup(&st).await.unwrap();
        let path = dir.join("backups").join(&b.name);
        let on_disk = std::fs::read(&path).unwrap();
        assert_eq!(b.size_bytes, on_disk.len() as u64);
        assert!(b.size_bytes > 0, "an export is never empty");
        assert!(!b.size.starts_with("0 "), "{}", b.size);
        assert!(b.is_valid);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // The file is a real export: it imports into a fresh store.
        let doc: serde_json::Value = serde_json::from_slice(&on_disk).unwrap();
        let other = tmp();
        store(&other).await.import_json(&doc).await.unwrap();

        let b2 = sys.create_backup(&st).await.unwrap();
        assert_ne!(b.name, b2.name);
        let list = sys.list_backups().await.unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|x| x
            .created_at
            .starts_with(&chrono::Utc::now().format("%Y-").to_string())));
        assert_eq!(
            sys.read_backup(&b.name).await.unwrap().unwrap(),
            on_disk,
            "download returns the file"
        );
        assert!(sys.delete_backup(&b.name).await.unwrap());
        assert!(!sys.delete_backup(&b.name).await.unwrap());
        assert_eq!(sys.list_backups().await.unwrap().len(), 1);

        // A corrupt file is listed as such, other files are ignored.
        std::fs::write(dir.join("backups/patronus-config-broken.json"), b"{").unwrap();
        std::fs::write(dir.join("backups/notes.txt"), b"x").unwrap();
        let list = sys.list_backups().await.unwrap();
        assert_eq!(list.len(), 2);
        assert!(
            !list
                .iter()
                .find(|x| x.name == "patronus-config-broken.json")
                .unwrap()
                .is_valid
        );
    }

    #[tokio::test]
    async fn backup_names_cannot_escape_the_directory() {
        let dir = tmp();
        let sys = SystemManager::new(dir.join("backups"));
        for bad in [
            "../config.db",
            "patronus-config-../../etc/passwd.json",
            "/etc/passwd",
            "patronus-config-x/../y.json",
            "config.db",
        ] {
            assert!(!is_backup_name(bad), "{bad}");
            assert!(sys.read_backup(bad).await.is_err(), "{bad}");
            assert!(sys.delete_backup(bad).await.is_err(), "{bad}");
        }
        assert!(is_backup_name("patronus-config-20261017-101010-123.json"));
    }

    #[tokio::test]
    async fn only_installed_known_services_can_be_controlled() {
        let sys = SystemManager::new(tmp());
        match sys.control_service("not-a-patronus-service", "stop").await {
            Err(ServiceError::NotManaged(_)) => {}
            other => panic!("expected NotManaged, got {other:?}"),
        }
        // Whatever is listed is really installed here and has a real state.
        for s in sys.list_services().await.unwrap() {
            assert!(KNOWN_SERVICES.iter().any(|(n, _)| *n == s.name));
            assert!(!s.uptime_display.contains("15d"));
        }
    }

    #[test]
    fn proc_and_resolv_parsers() {
        let stat = "1234 (my (odd) daemon) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 98765 1000 50";
        assert_eq!(parse_stat_starttime(stat), Some(98765));
        assert_eq!(
            parse_vmrss("Name:\tx\nVmRSS:\t  2048 kB\n"),
            Some(2048 * 1024)
        );
        assert_eq!(parse_vmrss("Name: kthread\n"), None);
        let (d, s) = parse_resolv_conf(
            "# generated\nsearch lan.example corp.example\nnameserver 192.168.50.1\nnameserver fd00::1\noptions edns0\n",
        );
        assert_eq!(d.as_deref(), Some("lan.example"));
        assert_eq!(s, vec!["192.168.50.1", "fd00::1"]);
        let (d, s) = parse_resolv_conf("");
        assert_eq!(d, None);
        assert!(s.is_empty(), "no invented resolvers");
    }
}
