//! `patronus applyd`: a small root-owned apply broker for patronus-web.
//!
//! patronus-web runs as the unprivileged `patronus` user (with only
//! CAP_NET_ADMIN/CAP_NET_RAW). That is enough for netlink and nftables, but
//! not for starting init-managed daemons (DHCP clients, pppd) or writing
//! their unit state. So the web UI writes the store and then asks this
//! broker, over a unix socket (`/run/patronus/applyd.sock`, mode 0660,
//! group `patronus`), to run ONE named applier against the same store, as
//! root. The request carries only an applier name; the broker reads the
//! configuration from the store itself, so the socket grants nothing beyond
//! "re-apply what is already stored".
//!
//! Protocol: one JSON line each way.
//!   -> {"applier":"interfaces"}            (op "apply", the default)
//!   <- {"ok":true,"applied":[...],"warnings":[...]} | {"ok":false,"error":"..."}
//!   -> {"applier":"dhcp","op":"status"}    (live state read as root: daemon
//!   <- {"ok":true,"status":{...}}            running, DHCP leases, ...)
//!   -> {"op":"service","service":"unbound","action":"restart"}
//!   <- {"ok":true} | {"ok":false,"error":"..."}
//!      start/stop/restart one of the installed services the web UI lists
//!      (`crate::services::KNOWN_SERVICES`; the web UI's own service and
//!      this broker can only be restarted). Nothing else can be named.
//!   -> {"op":"auth","user":"alice","password":"..."}   (web login of a system user)
//!   <- {"ok":true,"uid":1000,"groups":["wheel",...]} | {"ok":false}
//!      the password is checked as root by `crate::sysauth` (PAM, or the
//!      shadow files on the embedded tier); it is never logged. `ok:false`
//!      is the same answer for a wrong password, an unknown or locked
//!      account; an `error` field means the mechanism itself is unavailable.

use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplierRegistry, ApplyReport, Phase};
use patronus_config::declarative::{DeclarativeConfig, ResourceKind};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::sysauth;

pub const DEFAULT_SOCKET: &str = "/run/patronus/applyd.sock";

/// `$PATRONUS_APPLYD_SOCKET` or the default.
pub fn socket_path() -> PathBuf {
    std::env::var_os("PATRONUS_APPLYD_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET))
}

fn reply(r: &std::result::Result<ApplyReport, String>) -> Value {
    match r {
        Ok(rep) => json!({"ok": true, "applied": rep.applied, "warnings": rep.warnings}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// Give the freshly bound socket `tmp` its mode (0660) and group, then move it
/// onto `socket` in one rename.
fn publish_socket(tmp: &Path, socket: &Path, group: Option<&str>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| Error::Network(format!("chmod {}: {e}", tmp.display())))?;
    if let Some(g) = group {
        match nix::unistd::Group::from_name(g) {
            Ok(Some(gr)) => {
                nix::unistd::chown(tmp, None, Some(gr.gid))
                    .map_err(|e| Error::Network(format!("chown {}: {e}", tmp.display())))?;
            }
            _ => tracing::warn!("group {g} not found; {} stays root-only", socket.display()),
        }
    }
    std::fs::rename(tmp, socket)
        .map_err(|e| Error::Network(format!("rename onto {}: {e}", socket.display())))
}

/// How long a caller waits for a broker that is restarting (its socket file is
/// there but nothing listens yet) before the request fails.
const RESTART_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Connect to the broker. A missing socket fails at once (no broker on this
/// system); a refused connection means the broker is restarting (the old
/// process left its socket file, the new one has not taken over yet), so it
/// is retried for up to [`RESTART_WAIT`].
async fn connect(socket: &Path) -> Result<UnixStream> {
    let start = std::time::Instant::now();
    loop {
        match UnixStream::connect(socket).await {
            Ok(c) => return Ok(c),
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    && start.elapsed() < RESTART_WAIT =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => {
                return Err(Error::Network(format!(
                    "apply broker {}: {e}",
                    socket.display()
                )));
            }
        }
    }
}

/// Serve apply requests until the process is stopped.
pub async fn serve(
    registry: ApplierRegistry,
    store: ConfigStore,
    socket: &Path,
    group: Option<&str>,
) -> Result<()> {
    if let Some(dir) = socket.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| Error::Network(format!("{}: {e}", dir.display())))?;
    }
    // Bind under a temporary name, set mode and group, then rename onto the
    // real path: a client never meets a socket that exists but still has the
    // bind-time owner and mode (a web request right after an applyd restart
    // got "Permission denied" in that window).
    let name = socket
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "applyd.sock".into());
    let tmp = socket.with_file_name(format!(".{name}.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let listener = UnixListener::bind(&tmp)
        .map_err(|e| Error::Network(format!("bind {}: {e}", tmp.display())))?;
    if let Err(e) = publish_socket(&tmp, socket, group) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    tracing::info!("applyd listening on {}", socket.display());
    let store = Arc::new(store);
    let registry = Arc::new(registry);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    loop {
        let (conn, _) = listener
            .accept()
            .await
            .map_err(|e| Error::Network(format!("accept: {e}")))?;
        let (store, registry, lock) = (store.clone(), registry.clone(), lock.clone());
        tokio::spawn(async move {
            let (rd, mut wr) = conn.into_split();
            let mut line = String::new();
            let mut rd = BufReader::new(rd);
            if rd.read_line(&mut line).await.is_err() {
                return;
            }
            let req = serde_json::from_str::<Value>(&line).unwrap_or(Value::Null);
            let name = req
                .get("applier")
                .and_then(|a| a.as_str())
                .map(str::to_string);
            let op = req.get("op").and_then(|o| o.as_str()).unwrap_or("apply");
            if op == "service" {
                let svc = req
                    .get("service")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let action = req
                    .get("action")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                tracing::info!("applyd: {action} {svc}");
                let r =
                    tokio::task::spawn_blocking(move || crate::services::control(&svc, &action))
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r.map_err(|e| e.to_string()));
                let out = match r {
                    Ok(()) => json!({"ok": true}),
                    Err(e) => json!({"ok": false, "error": e}),
                };
                let _ = wr.write_all(format!("{out}\n").as_bytes()).await;
                return;
            }
            if op == "auth" {
                let user = req
                    .get("user")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let pw = req
                    .get("password")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let r = tokio::task::spawn_blocking(move || {
                    sysauth::check(&sysauth::auto_backend(), &user, &pw)
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);
                let out = match r {
                    Ok(Some(i)) => json!({"ok": true, "uid": i.uid, "groups": i.groups}),
                    Ok(None) => json!({"ok": false}),
                    Err(e) => {
                        tracing::warn!("applyd: auth mechanism unavailable: {e}");
                        json!({"ok": false, "error": e})
                    }
                };
                let _ = wr.write_all(format!("{out}\n").as_bytes()).await;
                return;
            }
            if op == "system" {
                let action = req
                    .get("action")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let params = req.get("params").cloned().unwrap_or(Value::Null);
                tracing::info!("applyd: system {action}");
                let r =
                    tokio::task::spawn_blocking(move || crate::sysops::handle(&action, &params))
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r.map_err(|e| e.to_string()));
                let out = match r {
                    Ok(v) => json!({"ok": true, "result": v}),
                    Err(e) => json!({"ok": false, "error": e}),
                };
                let _ = wr.write_all(format!("{out}\n").as_bytes()).await;
                return;
            }
            let applier = name.as_deref().and_then(|n| registry.by_name(n));
            let out = match (applier, op) {
                (None, _) => reply(&Err(format!("unknown applier {name:?}"))),
                (Some(a), "apply") => {
                    let _g = lock.lock().await;
                    tracing::info!("applyd: applying {}", a.name());
                    reply(&a.apply(&store).await.map_err(|e| e.to_string()))
                }
                (Some(a), "status") => match a.status(&store).await {
                    Ok(st) => json!({"ok": true, "status": st}),
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                },
                (Some(_), other) => reply(&Err(format!("unknown op {other:?}"))),
            };
            let mut out = out.to_string();
            out.push('\n');
            let _ = wr.write_all(out.as_bytes()).await;
        });
    }
}

/// One request/response round trip with the broker.
async fn call(socket: &Path, req: Value) -> Result<Value> {
    let conn = connect(socket).await?;
    let (rd, mut wr) = conn.into_split();
    wr.write_all(format!("{req}\n").as_bytes())
        .await
        .map_err(|e| Error::Network(format!("apply broker: {e}")))?;
    let mut line = String::new();
    BufReader::new(rd)
        .read_line(&mut line)
        .await
        .map_err(|e| Error::Network(format!("apply broker: {e}")))?;
    serde_json::from_str(&line)
        .map_err(|e| Error::Network(format!("apply broker answered {line:?}: {e}")))
}

fn broker_error(v: &Value) -> Error {
    // keep the applier's wording: "Invalid ..." stays a 400 in the web UI
    Error::Network(
        v.get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("apply broker failed")
            .to_string(),
    )
}

/// Ask the broker for applier `name`'s live status (as root).
pub async fn request_status(socket: &Path, name: &str) -> Result<Value> {
    let v = call(socket, json!({ "applier": name, "op": "status" })).await?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(v.get("status").cloned().unwrap_or(Value::Null))
    } else {
        Err(broker_error(&v))
    }
}

/// Ask the broker to start/stop/restart an installed service (as root).
pub async fn request_service(socket: &Path, service: &str, action: &str) -> Result<()> {
    let v = call(
        socket,
        json!({ "op": "service", "service": service, "action": action }),
    )
    .await?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(Error::Service(
            v.get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("apply broker failed")
                .to_string(),
        ))
    }
}

/// Ask the broker for a privileged system operation (reboot, shutdown,
/// update_check, update_apply, update_status; see `crate::sysops`).
pub async fn request_system(socket: &Path, action: &str, params: Value) -> Result<Value> {
    let v = call(
        socket,
        json!({ "op": "system", "action": action, "params": params }),
    )
    .await?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    } else {
        Err(broker_error(&v))
    }
}

/// Ask the broker (root) to check a system user's password. `Ok(None)`: not
/// signed in (wrong password, unknown/locked account); `Err`: no broker or
/// no usable PAM/shadow mechanism behind it.
pub async fn request_auth(
    socket: &Path,
    user: &str,
    password: &str,
) -> Result<Option<sysauth::Identity>> {
    let v = call(
        socket,
        json!({ "op": "auth", "user": user, "password": password }),
    )
    .await?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        let uid = v
            .get("uid")
            .and_then(|u| u.as_u64())
            .unwrap_or(u32::MAX as u64) as u32;
        let groups = v
            .get("groups")
            .and_then(|g| g.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        return Ok(Some(sysauth::Identity { uid, groups }));
    }
    match v.get("error").and_then(|e| e.as_str()) {
        Some(e) => Err(Error::Network(format!("auth broker: {e}"))),
        None => Ok(None),
    }
}

/// Ask the broker to run applier `name`.
pub async fn request(socket: &Path, name: &str) -> Result<ApplyReport> {
    let v = call(socket, json!({ "applier": name })).await?;
    let strs = |k: &str| -> Vec<String> {
        v.get(k)
            .and_then(|a| a.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(ApplyReport {
            applied: strs("applied"),
            warnings: strs("warnings"),
        })
    } else {
        Err(broker_error(&v))
    }
}

/// An applier that applies (and reads live status) through the broker and
/// renders locally.
pub struct RemoteApplier {
    local: Arc<dyn Applier>,
    socket: PathBuf,
    /// `wrap`: decide per call (broker only while its socket exists), so
    /// patronus-web does not depend on starting after patronus-applyd.
    auto: bool,
}

impl RemoteApplier {
    pub fn new(local: Arc<dyn Applier>, socket: PathBuf) -> Self {
        Self {
            local,
            socket,
            auto: false,
        }
    }

    /// The broker when we are not root and its socket exists (checked on
    /// every call); otherwise the local applier itself (root, containers,
    /// tests).
    pub fn wrap(local: Arc<dyn Applier>) -> Arc<dyn Applier> {
        if nix::unistd::geteuid().is_root() {
            return local;
        }
        let socket = socket_path();
        tracing::info!(
            "{} changes are applied through the root broker at {} while it runs",
            local.name(),
            socket.display()
        );
        Arc::new(Self {
            local,
            socket,
            auto: true,
        })
    }

    fn remote(&self) -> bool {
        !self.auto || self.socket.exists()
    }
}

#[async_trait]
impl Applier for RemoteApplier {
    fn name(&self) -> &'static str {
        self.local.name()
    }
    fn phase(&self) -> Phase {
        self.local.phase()
    }
    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        if self.remote() {
            request(&self.socket, self.local.name()).await
        } else {
            self.local.apply(store).await
        }
    }
    async fn render(&self, store: &ConfigStore) -> Result<String> {
        self.local.render(store).await
    }
    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        if self.remote() {
            request_status(&self.socket, self.local.name()).await
        } else {
            self.local.status(store).await
        }
    }
    fn resource_kinds(&self) -> &'static [ResourceKind] {
        self.local.resource_kinds()
    }
    async fn upsert_resource(&self, store: &ConfigStore, c: &DeclarativeConfig) -> Result<()> {
        self.local.upsert_resource(store, c).await
    }
    async fn delete_resource(&self, store: &ConfigStore, k: &ResourceKind, n: &str) -> Result<()> {
        self.local.delete_resource(store, k, n).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;
    #[async_trait]
    impl Applier for Echo {
        fn name(&self) -> &'static str {
            "echo"
        }
        fn phase(&self) -> Phase {
            Phase::Interfaces
        }
        async fn apply(&self, s: &ConfigStore) -> Result<ApplyReport> {
            let mut r = ApplyReport::default();
            match s.load_system_config("fail").await? {
                Some(e) => Err(Error::Config(e)),
                None => {
                    r.applied("did it");
                    r.warnings.push("careful".into());
                    Ok(r)
                }
            }
        }
        async fn render(&self, _s: &ConfigStore) -> Result<String> {
            Ok("local render".into())
        }
        async fn status(&self, _s: &ConfigStore) -> Result<Value> {
            Ok(json!({"running": true, "as_root": nix::unistd::geteuid().is_root()}))
        }
    }

    #[tokio::test]
    async fn broker_runs_the_named_applier_against_its_store() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("c.db");
        let store = ConfigStore::open(&db).await.unwrap();
        let sock = d.path().join("run/applyd.sock");
        let reg = ApplierRegistry::new().with(Echo);
        let s2 = sock.clone();
        tokio::spawn(async move { serve(reg, store, &s2, None).await });
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let remote = RemoteApplier::new(Arc::new(Echo), sock.clone());
        let web_store = ConfigStore::open(&db).await.unwrap();
        let r = remote.apply(&web_store).await.unwrap();
        assert_eq!(
            (r.applied, r.warnings),
            (vec!["did it".to_string()], vec!["careful".to_string()])
        );
        // the broker reads what the web process stored
        web_store
            .save_system_config("fail", "Invalid thing")
            .await
            .unwrap();
        let e = remote.apply(&web_store).await.unwrap_err().to_string();
        assert!(e.contains("Invalid thing"), "{e}");
        assert!(request(&sock, "nope")
            .await
            .unwrap_err()
            .to_string()
            .contains("unknown applier"));
        assert_eq!(remote.render(&web_store).await.unwrap(), "local render");
        // live status is read by the broker, not the caller
        assert_eq!(remote.status(&web_store).await.unwrap()["running"], true);
        let e = call(&sock, json!({"applier": "echo", "op": "nope"}))
            .await
            .unwrap();
        assert!(e["error"].as_str().unwrap().contains("unknown op"), "{e}");
        // service control: only installed Patronus services, checked by
        // the broker (nothing it does not list can be named)
        let e = request_service(&sock, "definitely-not-a-service", "stop")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("not a Patronus-managed service"), "{e}");
    }

    #[tokio::test]
    async fn socket_appears_ready_and_a_restart_is_waited_for() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("c.db");
        let sock = d.path().join("applyd.sock");
        // the socket file a broker that just stopped left behind: refused
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert!(sock.exists());
        let store = ConfigStore::open(&db).await.unwrap();
        let s2 = sock.clone();
        let caller = tokio::spawn(async move { request(&s2, "nope").await });
        // the new broker comes up a moment later; the caller waits for it
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let s3 = sock.clone();
        tokio::spawn(async move { serve(ApplierRegistry::new(), store, &s3, None).await });
        let e = caller.await.unwrap().unwrap_err().to_string();
        assert!(e.contains("unknown applier"), "{e}");
        // the socket only shows up with its final mode; no temp file is left
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        let left: Vec<String> = std::fs::read_dir(d.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".applyd.sock"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        // no socket at all = no broker on this system: fails at once
        let t = std::time::Instant::now();
        assert!(request(&d.path().join("none.sock"), "x").await.is_err());
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }
}
