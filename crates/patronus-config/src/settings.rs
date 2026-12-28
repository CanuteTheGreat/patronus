//! Operator settings in the database: registry (default + validation), history (who, when, old value),
//! a way back, one-time import from the old files and the last-good snapshot for a damaged database.
//!
//! Rules (owner, 2026-12-23): the config files carry what a router needs before its database opens (which
//! port, which user, where the database is, the way back in); everything else is a row in `system_config`.
//!
//! * A key listed in [`DEFS`] has a default and a check; every write of it through
//!   [`ConfigStore::save_system_config`] also records a `setting_history` row (actor = [`ACTOR`] or `system`).
//! * [`ConfigStore::import_file_once`] copies a value from an old file only when the key has no value in the
//!   database yet, and never again once the group is marked; an old file key is then ignored ([`warn_ignored`]).
//! * [`ConfigStore::write_last_good`] / [`read_last_good`]: a 0600 snapshot of the registered values, taken after
//!   every successful change and at start, read only when the database cannot be opened.
//! * Secrets never go in here: the registry has no secret keys (checked by a test).

use crate::db::PoolWriteExt as _;
use crate::store::ConfigStore;
use patronus_core::{Error, Result};
use serde::Serialize;
use sqlx::Row;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

tokio::task_local! {
    /// Who is making the change (the signed-in user); unset = `system`.
    pub static ACTOR: String;
}

pub fn actor() -> String {
    ACTOR
        .try_with(|a| a.clone())
        .unwrap_or_else(|_| "system".into())
}

/// How many history rows a key keeps.
pub const KEEP_PER_KEY: i64 = 100;

pub struct Def {
    pub key: &'static str,
    /// Value when nothing is stored ("" = not set / lower layer applies).
    pub default: &'static str,
    /// Validates and normalizes one value (empty = "not set", always allowed unless `required`).
    pub check: fn(&str) -> std::result::Result<String, String>,
    /// An empty value is refused (a safety list).
    pub required: bool,
    pub doc: &'static str,
}

fn any(v: &str) -> std::result::Result<String, String> {
    if v.chars().any(|c| c.is_control()) {
        return Err("no control characters".into());
    }
    Ok(v.trim().to_string())
}

fn boolean(v: &str) -> std::result::Result<String, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "" => Ok(String::new()),
        "1" | "true" | "yes" | "on" => Ok("true".into()),
        "0" | "false" | "no" | "off" => Ok("false".into()),
        _ => Err("true or false".into()),
    }
}

fn port(v: &str) -> std::result::Result<String, String> {
    let t = v.trim();
    if t.is_empty() {
        return Ok(String::new());
    }
    t.parse::<u16>()
        .map(|p| p.to_string())
        .map_err(|_| "a port number 0-65535".into())
}

fn ports(v: &str) -> std::result::Result<String, String> {
    let t = v.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("none") {
        return Ok(t.to_ascii_lowercase());
    }
    let mut out = Vec::new();
    for p in t.split([',', ' ']).filter(|s| !s.is_empty()) {
        out.push(
            p.parse::<u16>()
                .map_err(|_| format!("{p:?} is not a port"))?
                .to_string(),
        );
    }
    Ok(out.join(","))
}

fn channel(v: &str) -> std::result::Result<String, String> {
    match v.trim() {
        "" | "stable" | "testing" | "development" => Ok(v.trim().into()),
        _ => Err("stable, testing or development".into()),
    }
}

fn uiv(v: &str) -> std::result::Result<String, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "" => Ok(String::new()),
        "v2" | "2" | "new" => Ok("v2".into()),
        "v1" | "1" | "old" => Ok("v1".into()),
        _ => Err("v1 or v2".into()),
    }
}

/// Comma list of POSIX-style group names, 1..=32 chars each.
fn groups(v: &str) -> std::result::Result<String, String> {
    let mut out: Vec<String> = Vec::new();
    for g in v.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        let ok = g.len() <= 32
            && g.chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
            && g.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.')
            });
        if !ok {
            return Err(format!(
                "{g:?} is not a group name (lower case letters, digits, _ - .)"
            ));
        }
        if !out.iter().any(|x| x == g) {
            out.push(g.to_string());
        }
    }
    Ok(out.join(","))
}

pub static DEFS: &[Def] = &[
    Def {
        key: "web.listen",
        default: "",
        check: any,
        required: false,
        doc: "Addresses the web UI listens on (empty = all)",
    },
    Def {
        key: "web.https_port",
        default: "",
        check: port,
        required: false,
        doc: "HTTPS port (empty = 443)",
    },
    Def {
        key: "web.http_redirect_port",
        default: "",
        check: port,
        required: false,
        doc: "Plain HTTP port that only redirects (0 = none)",
    },
    Def {
        key: "web.extra_https_ports",
        default: "",
        check: ports,
        required: false,
        doc: "Extra HTTPS ports (none = no extra)",
    },
    Def {
        key: "web.tls_cert",
        default: "",
        check: any,
        required: false,
        doc: "Certificate path (empty = generated)",
    },
    Def {
        key: "web.tls_key",
        default: "",
        check: any,
        required: false,
        doc: "Key path (empty = generated)",
    },
    Def {
        key: "ui.default",
        default: "",
        check: uiv,
        required: false,
        doc: "Interface everyone gets by default (v1 or v2)",
    },
    Def {
        key: "update.channel",
        default: "",
        check: channel,
        required: false,
        doc: "Update channel",
    },
    Def {
        key: "update.overlay_uri",
        default: "",
        check: any,
        required: false,
        doc: "Portage overlay address",
    },
    Def {
        key: "update.binhost_uri",
        default: "",
        check: any,
        required: false,
        doc: "Binary package host (none = no binhost)",
    },
    Def {
        key: "update.repo_location",
        default: "",
        check: any,
        required: false,
        doc: "Overlay location on disk",
    },
    Def {
        key: "auth.admin_groups",
        default: "patronus-admin,wheel",
        check: groups,
        required: true,
        doc: "System groups whose members sign in as administrators",
    },
    Def {
        key: "auth.operator_groups",
        default: "",
        check: groups,
        required: false,
        doc: "System groups that sign in as operators",
    },
    Def {
        key: "auth.readonly_groups",
        default: "",
        check: groups,
        required: false,
        doc: "System groups that sign in read-only",
    },
    Def {
        key: "auth.allow_root",
        default: "false",
        check: boolean,
        required: false,
        doc: "Allow root to sign in to the web UI",
    },
    Def {
        key: "auth.legacy_local_login",
        default: "true",
        check: boolean,
        required: false,
        doc: "Old Patronus-only accounts sign in read-only",
    },
];

pub fn def(key: &str) -> Option<&'static Def> {
    DEFS.iter().find(|d| d.key == key)
}

/// The normalized value, or the reason it is refused.
pub fn validate(key: &str, value: &str) -> Result<String> {
    let d = def(key)
        .ok_or_else(|| Error::Config(format!("Invalid setting: {key:?} is not a setting")))?;
    let v = (d.check)(value).map_err(|e| Error::Config(format!("Invalid setting {key}: {e}")))?;
    if v.is_empty() && d.required {
        return Err(Error::Config(format!(
            "Invalid setting {key}: must not be empty ({})",
            d.doc
        )));
    }
    Ok(v)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SettingView {
    pub key: &'static str,
    pub value: String,
    pub default: &'static str,
    /// `database` or `default`
    pub source: &'static str,
    pub doc: &'static str,
    pub changed_by: Option<String>,
    pub changed_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HistoryRow {
    pub id: i64,
    pub key: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub changed_by: String,
    pub changed_at: i64,
    pub source: String,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: Vec<String>,
    /// Keys the database already had a value for: the file value was not used.
    pub kept: Vec<String>,
    pub already_done: bool,
}

fn dberr(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Config(crate::db::describe(what, &e))
}

impl ConfigStore {
    /// History row for a registered key; called by `save_system_config` inside its transaction.
    pub(crate) async fn record_setting_change(
        conn: &mut sqlx::SqliteConnection,
        key: &str,
        old: Option<&str>,
        new: Option<&str>,
        source: &str,
    ) -> Result<()> {
        let norm = |v: Option<&str>| {
            v.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let (old, new) = (norm(old), norm(new));
        if old == new {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO setting_history (key, old_value, new_value, changed_by, changed_at, source) VALUES (?,?,?,?,?,?)",
        )
        .bind(key)
        .bind(old)
        .bind(new)
        .bind(actor())
        .bind(chrono::Utc::now().timestamp())
        .bind(source)
        .execute(&mut *conn)
        .await
        .map_err(dberr("setting history"))?;
        sqlx::query(
            "DELETE FROM setting_history WHERE key = ? AND id NOT IN \
             (SELECT id FROM setting_history WHERE key = ? ORDER BY id DESC LIMIT ?)",
        )
        .bind(key)
        .bind(key)
        .bind(KEEP_PER_KEY)
        .execute(&mut *conn)
        .await
        .map_err(dberr("setting history prune"))?;
        Ok(())
    }

    /// Validated write of a registered setting (an empty value removes the stored row: the default applies).
    pub async fn set_setting(&self, key: &str, value: &str) -> Result<String> {
        self.set_setting_from(key, value, "api").await
    }

    pub async fn set_setting_from(&self, key: &str, value: &str, source: &str) -> Result<String> {
        let v = validate(key, value)?;
        self.write_setting(key, &v, source).await?;
        Ok(v)
    }

    async fn write_setting(&self, key: &str, v: &str, source: &str) -> Result<()> {
        let mut tx = self
            .pool()?
            .begin_write()
            .await
            .map_err(dberr("setting write"))?;
        let old: Option<String> =
            sqlx::query_scalar("SELECT value FROM system_config WHERE key = ?")
                .bind(key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(dberr("setting read"))?;
        if v.is_empty() {
            sqlx::query("DELETE FROM system_config WHERE key = ?")
                .bind(key)
                .execute(&mut *tx)
                .await
                .map_err(dberr("setting delete"))?;
        } else {
            sqlx::query(
                "INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, ?)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )
            .bind(key)
            .bind(v)
            .bind(chrono::Utc::now().timestamp())
            .execute(&mut *tx)
            .await
            .map_err(dberr("setting write"))?;
        }
        Self::record_setting_change(&mut tx, key, old.as_deref(), Some(v), source).await?;
        tx.commit().await.map_err(dberr("setting commit"))?;
        Ok(())
    }

    /// Stored value, else the default.
    pub async fn get_setting(&self, key: &str) -> Result<String> {
        let d = def(key)
            .ok_or_else(|| Error::Config(format!("Invalid setting: {key:?} is not a setting")))?;
        Ok(self
            .load_system_config(key)
            .await?
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| d.default.to_string()))
    }

    pub async fn list_settings(&self) -> Result<Vec<SettingView>> {
        let mut out = Vec::new();
        for d in DEFS {
            let stored = self
                .load_system_config(d.key)
                .await?
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let last = sqlx::query("SELECT changed_by, changed_at FROM setting_history WHERE key = ? ORDER BY id DESC LIMIT 1")
                .bind(d.key)
                .fetch_optional(self.pool()?)
                .await
                .map_err(dberr("setting list"))?;
            out.push(SettingView {
                key: d.key,
                source: if stored.is_some() {
                    "database"
                } else {
                    "default"
                },
                value: stored.unwrap_or_else(|| d.default.to_string()),
                default: d.default,
                doc: d.doc,
                changed_by: last.as_ref().map(|r| r.get(0)),
                changed_at: last.as_ref().map(|r| r.get(1)),
            });
        }
        Ok(out)
    }

    pub async fn setting_history(&self, key: &str, limit: i64) -> Result<Vec<HistoryRow>> {
        let rows = sqlx::query(
            "SELECT id, key, old_value, new_value, changed_by, changed_at, source FROM setting_history \
             WHERE key = ? ORDER BY id DESC LIMIT ?",
        )
        .bind(key)
        .bind(limit.clamp(1, KEEP_PER_KEY))
        .fetch_all(self.pool()?)
        .await
        .map_err(dberr("setting history"))?;
        Ok(rows
            .iter()
            .map(|r| HistoryRow {
                id: r.get(0),
                key: r.get(1),
                old_value: r.get(2),
                new_value: r.get(3),
                changed_by: r.get(4),
                changed_at: r.get(5),
                source: r.get(6),
            })
            .collect())
    }

    /// The way back: put the key back to what it was before history row `id` (not set = default).
    pub async fn revert_setting(&self, key: &str, id: i64) -> Result<String> {
        def(key)
            .ok_or_else(|| Error::Config(format!("Invalid setting: {key:?} is not a setting")))?;
        let row = sqlx::query("SELECT old_value FROM setting_history WHERE id = ? AND key = ?")
            .bind(id)
            .bind(key)
            .fetch_optional(self.pool()?)
            .await
            .map_err(dberr("revert"))?
            .ok_or_else(|| Error::Config(format!("Invalid request: no change {id} of {key}")))?;
        let old: Option<String> = row.get(0);
        let v = old.unwrap_or_default();
        // an old value that is no longer valid (a rule tightened since) must not be forced back in
        // "not set" is always a legal way back (the default applies, a safety list never becomes empty)
        let v = if v.is_empty() { v } else { validate(key, &v)? };
        self.write_setting(key, &v, "revert").await?;
        Ok(v)
    }

    /// Copy values of an old file into the database once. A key that already has a value is never touched;
    /// the group is marked so a later start does nothing, even if the file changes.
    pub async fn import_file_once(
        &self,
        group: &str,
        file: &str,
        values: &[(&str, String)],
    ) -> Result<ImportReport> {
        let marker = format!("settings.imported.{group}");
        if self.load_system_config(&marker).await?.is_some() {
            return Ok(ImportReport {
                already_done: true,
                ..Default::default()
            });
        }
        let mut rep = ImportReport::default();
        for (k, v) in values {
            let have = self
                .load_system_config(k)
                .await?
                .map(|x| !x.trim().is_empty())
                .unwrap_or(false);
            if have {
                rep.kept.push((*k).into());
                continue;
            }
            let norm = match validate(k, v) {
                Ok(n) => n,
                Err(e) => {
                    // a bad old value is not carried over (it never worked); the default applies
                    tracing::warn!("{file}: {e}; not imported");
                    continue;
                }
            };
            if norm.is_empty() {
                continue;
            }
            ACTOR
                .scope(
                    format!("import:{file}"),
                    self.write_setting(k, &norm, "import"),
                )
                .await?;
            rep.imported.push((*k).into());
        }
        self.save_system_config(&marker, &chrono::Utc::now().to_rfc3339())
            .await?;
        Ok(rep)
    }

    /// Snapshot of the registered values (stored ones only) for a start with a damaged database.
    pub async fn write_last_good(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut m = BTreeMap::new();
        let keys: Vec<&str> = DEFS.iter().map(|d| d.key).collect();
        let vals = self.load_system_configs(&keys).await?;
        for (d, v) in DEFS.iter().zip(vals) {
            if let Some(v) = v {
                if !v.trim().is_empty() {
                    m.insert(d.key.to_string(), v.trim().to_string());
                }
            }
        }
        let text = serde_json::to_string_pretty(&m).map_err(|e| Error::Config(e.to_string()))?;
        let tmp = path.with_extension(format!("new-{}", std::process::id()));
        let io = |e: std::io::Error| {
            Error::Config(format!("last-good settings {}: {e}", path.display()))
        };
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io)?;
        f.write_all(text.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(io)?;
        std::fs::rename(&tmp, path).map_err(io)
    }
}

/// The last-good snapshot; unreadable or damaged = `None` (callers fall to the old file, then the defaults).
pub fn read_last_good(path: &Path) -> Option<BTreeMap<String, String>> {
    let t = std::fs::read_to_string(path).ok()?;
    let m: BTreeMap<String, String> = serde_json::from_str(&t).ok()?;
    Some(
        m.into_iter()
            .filter(|(k, v)| def(k).is_some() && validate(k, v).is_ok())
            .collect(),
    )
}

static WARNED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// One clear warning per process and file: these keys are in the file but the database owns them now.
/// Returns the text (also logged) the first time, `None` afterwards.
pub fn warn_ignored(file: &str, keys: &[String]) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    let msg = format!(
        "{file}: {} {} ignored: the setting{} now live{} in the database (change {} on its page or through the API); the value was imported once",
        keys.join(", "),
        if keys.len() == 1 { "is" } else { "are" },
        if keys.len() == 1 { "" } else { "s" },
        if keys.len() == 1 { "s" } else { "" },
        if keys.len() == 1 { "it" } else { "them" },
    );
    let mut w = WARNED.lock().ok()?;
    if w.iter().any(|f| f == file) {
        return None;
    }
    w.push(file.to_string());
    tracing::warn!("{msg}");
    Some(msg)
}

/// Where the last-good snapshot of THIS store lives: next to the database (`PATRONUS_LAST_GOOD` overrides).
/// An in-memory store has none.
pub fn last_good_path_for(store: &ConfigStore) -> Option<std::path::PathBuf> {
    if let Some(p) = std::env::var_os("PATRONUS_LAST_GOOD") {
        return Some(p.into());
    }
    if store.db_path.as_os_str() == ":memory:" {
        return None;
    }
    Some(store.db_path.with_file_name("last-good-settings.json"))
}

/// The snapshot to use when no store can be opened (same rules, no store).
pub fn last_good_path_default() -> std::path::PathBuf {
    std::env::var_os("PATRONUS_LAST_GOOD")
        .map(Into::into)
        .unwrap_or_else(|| {
            crate::store::default_db_path().with_file_name("last-good-settings.json")
        })
}

/// Pairs of the stored/last-good values for one group prefix, in registry order.
pub fn last_good_pairs(prefix: &str) -> Vec<(&'static str, String)> {
    let Some(m) = read_last_good(&last_good_path_default()) else {
        return Vec::new();
    };
    DEFS.iter()
        .filter(|d| d.key.starts_with(prefix))
        .map(|d| (d.key, m.get(d.key).cloned().unwrap_or_default()))
        .collect()
}

fn join<T: ToString>(v: &[T]) -> String {
    v.iter().map(T::to_string).collect::<Vec<_>>().join(",")
}

/// Registry key and value.
pub type Pairs = Vec<(&'static str, String)>;

/// The `[web]` and `[update]` values an old patronus.toml carries, as registry pairs.
pub fn file_values(toml_text: &str) -> (Pairs, Pairs) {
    #[derive(serde::Deserialize, Default)]
    struct F {
        web: Option<toml::Table>,
        update: Option<toml::Table>,
    }
    let f: F = toml::from_str(toml_text).unwrap_or_default();
    let names = |t: &Option<toml::Table>| -> Vec<String> {
        t.as_ref()
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default()
    };
    let (wn, un) = (names(&f.web), names(&f.update));
    let w = crate::webui::Layer::from_toml(toml_text);
    let mut web = Vec::new();
    if wn.iter().any(|k| k == "listen" || k == "listen_addr") {
        if let Some(v) = &w.listen {
            web.push(("web.listen", join(v)));
        }
    }
    if let Some(p) = w.https_port {
        web.push(("web.https_port", p.to_string()));
    }
    if let Some(p) = w.http_redirect_port {
        web.push(("web.http_redirect_port", p.to_string()));
    }
    if let Some(v) = &w.extra_https_ports {
        web.push((
            "web.extra_https_ports",
            if v.is_empty() { "none".into() } else { join(v) },
        ));
    }
    if let Some(v) = &w.tls_cert {
        web.push(("web.tls_cert", v.clone()));
    }
    if let Some(v) = &w.tls_key {
        web.push(("web.tls_key", v.clone()));
    }
    // PATRONUS_WEB_UI of the unit always beat the file: then the file value is not carried over
    let env_ui = matches!(
        std::env::var("PATRONUS_WEB_UI")
            .ok()
            .as_deref()
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("v2" | "2" | "v1" | "1")
    );
    if let Some(ui) = f
        .web
        .as_ref()
        .and_then(|t| t.get("ui"))
        .and_then(|v| v.as_str())
    {
        if !env_ui {
            web.push(("ui.default", ui.to_string()));
        }
    }
    let u = crate::updates::Layer::from_toml(toml_text);
    let mut upd = Vec::new();
    if let Some(c) = u.channel {
        upd.push(("update.channel", c.as_str().to_string()));
    }
    if let Some(v) = u.overlay_uri {
        upd.push(("update.overlay_uri", v));
    }
    if let Some(v) = u.binhost_uri {
        // an explicit empty binhost in the file means "none"
        upd.push((
            "update.binhost_uri",
            if v.is_empty() { "none".into() } else { v },
        ));
    }
    if let Some(v) = u.repo_location {
        upd.push(("update.repo_location", v));
    }
    let _ = (wn, un);
    (web, upd)
}

/// Sections of the old shipped patronus.toml that no code ever read (removed from the shipped file).
pub const UNUSED_SECTIONS: &[&str] = &[
    "system",
    "firewall",
    "dns",
    "dhcp",
    "vpn",
    "monitoring",
    "logging",
];

pub fn unused_sections(toml_text: &str) -> Vec<String> {
    let Ok(t) = toml::from_str::<toml::Table>(toml_text) else {
        return Vec::new();
    };
    UNUSED_SECTIONS
        .iter()
        .filter(|s| t.contains_key(**s))
        .map(|s| format!("[{s}]"))
        .collect()
}

static WARNED_UNUSED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// One warning per process and file for sections nothing reads (they never did).
pub fn warn_unused(file: &str, sections: &[String]) -> Option<String> {
    if sections.is_empty() {
        return None;
    }
    let mut w = WARNED_UNUSED.lock().ok()?;
    if w.iter().any(|f| f == file) {
        return None;
    }
    w.push(file.to_string());
    let msg = format!(
        "{file}: {} {} not used by this version and can be deleted (the settings live in the database)",
        sections.join(", "),
        if sections.len() == 1 { "is" } else { "are" }
    );
    tracing::warn!("{msg}");
    Some(msg)
}

/// How old the last-good snapshot may get before a request that only resolves settings refreshes it.
const SNAPSHOT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(60);

fn snapshot_due(nothing_imported: bool, path: &Path) -> bool {
    if !nothing_imported {
        return true;
    }
    match std::fs::metadata(path).and_then(|m| m.modified()) {
        Ok(t) => t.elapsed().map_or(true, |age| age >= SNAPSHOT_MAX_AGE),
        Err(_) => true,
    }
}

/// Import the old patronus.toml `[web]` and `[update]` values once, warn about what the file still carries,
/// and refresh the last-good snapshot. Idempotent; the marker per group makes a second start do nothing.
pub async fn ensure_imported(store: &ConfigStore) -> Result<(Vec<ImportReport>, Option<String>)> {
    import_from(store, &crate::defaults::default_bootstrap_path()).await
}

/// [`ensure_imported`] for a named patronus.toml (the update's config merge imports BEFORE it rewrites the files).
pub async fn import_from(
    store: &ConfigStore,
    path: &Path,
) -> Result<(Vec<ImportReport>, Option<String>)> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let file = path.display().to_string();
    let (web, upd) = file_values(&text);
    let mut reps = Vec::new();
    reps.push(store.import_file_once("web", &file, &web).await?);
    reps.push(store.import_file_once("update", &file, &upd).await?);
    let keys: Vec<String> = web
        .iter()
        .chain(upd.iter())
        .map(|(k, _)| k.to_string())
        .collect();
    let mut warn = warn_ignored(&file, &keys);
    if let Some(m) = warn_unused(&file, &unused_sections(&text)) {
        warn = Some(match warn {
            Some(w) => format!("{w}; {m}"),
            None => m,
        });
    }
    if let Some(p) = last_good_path_for(store) {
        // Every page that shows a web or update setting resolves them through here: when nothing was
        // imported and the snapshot is fresh, do not read every key and rewrite the file again.
        if snapshot_due(reps.iter().all(|r| r.already_done), &p) {
            if let Err(e) = store.write_last_good(&p).await {
                tracing::warn!("{e}");
            }
        }
    }
    Ok((reps, warn))
}

/// Everything the old files carry, imported once: patronus.toml `[web]`/`[update]` and web-auth.toml `auth.*`.
/// The package update runs this before the files are merged, so a value the new shipped file no longer has
/// (commented out by the merge) is already in the database.
pub async fn import_all(store: &ConfigStore, patronus_toml: &Path, web_auth: &Path) -> Result<()> {
    import_from(store, patronus_toml).await?;
    let text = std::fs::read_to_string(web_auth).ok();
    let pairs = text.as_deref().map(auth_file_values).unwrap_or_default();
    store
        .import_file_once("auth", &web_auth.display().to_string(), &pairs)
        .await?;
    Ok(())
}

/// Who may sign in to the web UI, and as what. The strict built-in values are the floor: the admin list is never empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthValues {
    pub admin_groups: Vec<String>,
    pub operator_groups: Vec<String>,
    pub readonly_groups: Vec<String>,
    pub allow_root: bool,
    pub legacy_local_login: bool,
}

fn list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

impl AuthValues {
    pub fn from_pairs(get: impl Fn(&str) -> String) -> Self {
        let d = |k: &str| def(k).map(|d| d.default).unwrap_or("");
        let val = |k: &str| {
            let v = get(k);
            if v.trim().is_empty() {
                d(k).to_string()
            } else {
                v
            }
        };
        let mut admin = list(&val("auth.admin_groups"));
        if admin.is_empty() {
            admin = list(d("auth.admin_groups"));
        }
        AuthValues {
            admin_groups: admin,
            operator_groups: list(&val("auth.operator_groups")),
            readonly_groups: list(&val("auth.readonly_groups")),
            allow_root: val("auth.allow_root") == "true",
            legacy_local_login: val("auth.legacy_local_login") != "false",
        }
    }
}

/// The `auth.*` pairs an old web-auth.toml carries (only keys that are in the file).
pub fn auth_file_values(text: &str) -> Vec<(&'static str, String)> {
    let Ok(t) = toml::from_str::<toml::Table>(text) else {
        return Vec::new();
    };
    let one = |k: &str| -> Option<String> {
        match t.get(k)? {
            toml::Value::Array(a) => Some(join(
                &a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect::<Vec<_>>(),
            )),
            toml::Value::String(s) => Some(s.clone()),
            toml::Value::Boolean(b) => Some(b.to_string()),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for (k, key) in [
        ("admin_groups", "auth.admin_groups"),
        ("operator_groups", "auth.operator_groups"),
        ("readonly_groups", "auth.readonly_groups"),
        ("allow_root", "auth.allow_root"),
        ("legacy_local_login", "auth.legacy_local_login"),
    ] {
        if let Some(v) = one(k) {
            out.push((key, v));
        }
    }
    out
}

/// The sign-in rules: the database (after importing the old web-auth.toml once); with no database the last-good
/// snapshot, then the old file, then the strict built-in defaults. `file` = the old file's text if there is one.
pub async fn auth_effective(
    store: Option<&ConfigStore>,
    file_name: &str,
    file: Option<&str>,
) -> AuthValues {
    let file_pairs = file.map(auth_file_values).unwrap_or_default();
    if let Some(st) = store {
        match st.import_file_once("auth", file_name, &file_pairs).await {
            Ok(_) => {
                let keys: Vec<String> = file_pairs.iter().map(|(k, _)| k.to_string()).collect();
                warn_ignored(file_name, &keys);
                if let Some(p) = last_good_path_for(st) {
                    if let Err(e) = st.write_last_good(&p).await {
                        tracing::warn!("{e}");
                    }
                }
                let mut m = BTreeMap::new();
                for d in DEFS.iter().filter(|d| d.key.starts_with("auth.")) {
                    m.insert(
                        d.key,
                        st.load_system_config(d.key)
                            .await
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    );
                }
                return AuthValues::from_pairs(|k| m.get(k).cloned().unwrap_or_default());
            }
            Err(e) => tracing::error!("sign-in settings: {e}; using the last good ones"),
        }
    }
    let lg = last_good_pairs("auth.");
    if lg.iter().any(|(_, v)| !v.is_empty()) {
        return AuthValues::from_pairs(|k| {
            lg.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        });
    }
    AuthValues::from_pairs(|k| {
        file_pairs
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn history_revert_and_defaults() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        assert_eq!(
            s.get_setting("auth.admin_groups").await.unwrap(),
            "patronus-admin,wheel"
        );
        ACTOR
            .scope(
                "ron".into(),
                s.set_setting("auth.admin_groups", "netops, wheel,netops"),
            )
            .await
            .unwrap();
        assert_eq!(
            s.get_setting("auth.admin_groups").await.unwrap(),
            "netops,wheel"
        );
        let h = s.setting_history("auth.admin_groups", 10).await.unwrap();
        assert_eq!(
            (
                h[0].changed_by.as_str(),
                h[0].old_value.clone(),
                h[0].new_value.clone()
            ),
            ("ron", None, Some("netops,wheel".into()))
        );
        s.set_setting("auth.admin_groups", "ops").await.unwrap();
        let h = s.setting_history("auth.admin_groups", 10).await.unwrap();
        assert_eq!(h[0].old_value.as_deref(), Some("netops,wheel"));
        s.revert_setting("auth.admin_groups", h[0].id)
            .await
            .unwrap();
        assert_eq!(
            s.get_setting("auth.admin_groups").await.unwrap(),
            "netops,wheel"
        );
        // back to "not set" = the default
        let first = s
            .setting_history("auth.admin_groups", 10)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.old_value.is_none())
            .unwrap();
        s.revert_setting("auth.admin_groups", first.id)
            .await
            .unwrap();
        assert_eq!(
            s.get_setting("auth.admin_groups").await.unwrap(),
            "patronus-admin,wheel"
        );
        let l = s.list_settings().await.unwrap();
        assert_eq!(
            l.iter()
                .find(|v| v.key == "auth.admin_groups")
                .unwrap()
                .source,
            "default"
        );
    }

    #[tokio::test]
    async fn the_admin_list_is_never_empty_and_bad_values_are_refused() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        assert!(s.set_setting("auth.admin_groups", " , ").await.is_err());
        assert!(s
            .set_setting("auth.admin_groups", "Bad Group!")
            .await
            .is_err());
        assert!(s.set_setting("auth.allow_root", "maybe").await.is_err());
        assert!(s.set_setting("web.https_port", "70000").await.is_err());
        assert!(s.set_setting("nope", "1").await.is_err());
        assert_eq!(
            s.get_setting("auth.admin_groups").await.unwrap(),
            "patronus-admin,wheel"
        );
    }

    #[tokio::test]
    async fn import_once_never_overwrites_and_never_repeats() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_setting("web.https_port", "8444").await.unwrap();
        let vals = vec![
            ("web.https_port", "9000".to_string()),
            ("web.listen", "10.0.0.1".to_string()),
            ("web.tls_cert", "/x/c.pem".to_string()),
        ];
        let r = s
            .import_file_once("web", "patronus.toml", &vals)
            .await
            .unwrap();
        assert_eq!(r.imported, vec!["web.listen", "web.tls_cert"]);
        assert_eq!(r.kept, vec!["web.https_port"]);
        assert_eq!(s.get_setting("web.https_port").await.unwrap(), "8444");
        let h = s.setting_history("web.listen", 5).await.unwrap();
        assert_eq!(
            (h[0].changed_by.as_str(), h[0].source.as_str()),
            ("import:patronus.toml", "import")
        );
        // the file changes afterwards: nothing happens
        let r2 = s
            .import_file_once("web", "patronus.toml", &[("web.listen", "1.2.3.4".into())])
            .await
            .unwrap();
        assert!(r2.already_done);
        assert_eq!(s.get_setting("web.listen").await.unwrap(), "10.0.0.1");
    }

    #[tokio::test]
    async fn last_good_round_trip_and_damage() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        s.set_setting("auth.operator_groups", "noc").await.unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("last-good.json");
        s.write_last_good(&p).await.unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            read_last_good(&p)
                .unwrap()
                .get("auth.operator_groups")
                .map(String::as_str),
            Some("noc")
        );
        std::fs::write(&p, "{ torn").unwrap();
        assert!(read_last_good(&p).is_none());
        // a hand-edited bad value is dropped, the rest kept
        std::fs::write(
            &p,
            r#"{"auth.operator_groups":"noc","auth.admin_groups":"","web.https_port":"x"}"#,
        )
        .unwrap();
        let m = read_last_good(&p).unwrap();
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn one_warning_per_file_and_no_secrets_in_the_registry() {
        let m = warn_ignored("/t/a.toml", &["web.https_port".into(), "web.listen".into()]).unwrap();
        assert!(m.contains("are ignored") && m.contains("web.https_port"));
        assert!(warn_ignored("/t/a.toml", &["web.listen".into()]).is_none());
        assert!(warn_ignored("/t/b.toml", &[]).is_none());
        for d in DEFS {
            for w in ["password", "secret", "token", "passphrase", "api_key"] {
                assert!(!d.key.contains(w), "{} looks like a secret", d.key);
            }
        }
    }

    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn auth_values_import_the_old_file_once_and_never_come_out_empty() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        let file = "admin_groups = [\"netops\", \"wheel\"]\noperator_groups = [\"noc\"]\nallow_root = true\nlegacy_local_login = false\n";
        let v = auth_effective(Some(&s), "web-auth.toml", Some(file)).await;
        assert_eq!(v.admin_groups, vec!["netops", "wheel"]);
        assert_eq!(v.operator_groups, vec!["noc"]);
        assert!(v.allow_root && !v.legacy_local_login);
        // the page changes it, the file changes afterwards: the database wins
        s.set_setting("auth.admin_groups", "ops").await.unwrap();
        let v = auth_effective(
            Some(&s),
            "web-auth.toml",
            Some("admin_groups = [\"other\"]"),
        )
        .await;
        assert_eq!(v.admin_groups, vec!["ops"]);
        // nothing stored, no file: the strict defaults
        let s2 = ConfigStore::open_in_memory().await.unwrap();
        let v = auth_effective(Some(&s2), "web-auth.toml", None).await;
        assert_eq!(v.admin_groups, vec!["patronus-admin", "wheel"]);
        assert!(!v.allow_root && v.legacy_local_login);
        // a file with an empty admin list never gives an empty safety list
        let s3 = ConfigStore::open_in_memory().await.unwrap();
        let v = auth_effective(Some(&s3), "web-auth.toml", Some("admin_groups = []")).await;
        assert_eq!(v.admin_groups, vec!["patronus-admin", "wheel"]);
    }

    /// A backup is the export; restoring it once into a scratch database brings back the values AND the history.
    #[tokio::test]
    async fn backup_and_restore_carry_values_history_and_import_markers() {
        let d = tempfile::tempdir().unwrap();
        let a = ConfigStore::open(d.path().join("a.db")).await.unwrap();
        ACTOR
            .scope("ron".into(), a.set_setting("auth.operator_groups", "noc"))
            .await
            .unwrap();
        a.set_setting("auth.operator_groups", "noc,ops")
            .await
            .unwrap();
        a.set_setting("ui.default", "v2").await.unwrap();
        a.import_file_once(
            "web",
            "patronus.toml",
            &[("web.listen", "10.1.1.1".to_string())],
        )
        .await
        .unwrap();
        let doc = a.export_json().await.unwrap();
        let b = ConfigStore::open(d.path().join("scratch.db"))
            .await
            .unwrap();
        b.import_json(&doc).await.unwrap();
        assert_eq!(
            a.list_settings().await.unwrap(),
            b.list_settings().await.unwrap()
        );
        for k in ["auth.operator_groups", "ui.default", "web.listen"] {
            assert_eq!(
                a.setting_history(k, 50).await.unwrap(),
                b.setting_history(k, 50).await.unwrap(),
                "{k}"
            );
        }
        assert!(
            b.setting_history("auth.operator_groups", 50)
                .await
                .unwrap()
                .len()
                >= 2
        );
        // the import marker came along: the restored box does not import the old file again
        let r = b
            .import_file_once(
                "web",
                "patronus.toml",
                &[("web.https_port", "9".to_string())],
            )
            .await
            .unwrap();
        assert!(r.already_done);
        // and the way back still works on the restored copy
        let h = b.setting_history("auth.operator_groups", 50).await.unwrap();
        b.revert_setting("auth.operator_groups", h[0].id)
            .await
            .unwrap();
        assert_eq!(b.get_setting("auth.operator_groups").await.unwrap(), "noc");
    }
}
