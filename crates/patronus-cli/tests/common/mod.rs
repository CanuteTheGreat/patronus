//! One store, two ways in: the web page's routes (in this process, through the real router, signed in as the
//! admin) and the real `patronus` binary (a child process on the same database file). A test of a feature that
//! is on both sides changes it on one side and reads it on the other, and compares the words.
#![allow(dead_code)]

use axum::body::Body;
use axum::http::{header, Method, Request};
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::ConfigStore;
use patronus_web::state::{AppState, SystemManager};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tower::ServiceExt;

pub const BIN: &str = env!("CARGO_BIN_EXE_patronus-cli");
const ADMIN_PW: &str = "Both-Sides-Admin-Passw0rd";

/// An applier that changes nothing: the page side of a test must not touch the machine it runs on.
pub struct Nothing;

#[async_trait::async_trait]
impl Applier for Nothing {
    fn name(&self) -> &'static str {
        "firewall"
    }
    fn phase(&self) -> Phase {
        Phase::Firewall
    }
    async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
        Ok(Default::default())
    }
    async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
        Ok(String::new())
    }
}

/// The commands that apply for real (restore, factory reset, VPN apply ...) only run where they may change the
/// machine: in a container, like `tests/truthful.rs`.
pub fn in_container() -> bool {
    std::env::var_os("PATRONUS_TRUTHFUL_HOST_OK").is_some()
        || std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
}

/// `in_container()` and the firewall may really be changed: the CI runner's containers have no NET_ADMIN, so the
/// commands that load a ruleset (VPN, plugins, virtual IPs) cannot be applied there and their tests say so and skip.
pub fn can_change_the_firewall() -> bool {
    let works = |prog: &str, args: &[&str]| {
        Command::new(prog)
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    // `ip` too: the interfaces are applied with it
    in_container() && works("nft", &["list", "tables"]) && works("ip", &["link", "show"])
}

pub struct Both {
    pub dir: tempfile::TempDir,
    pub db: PathBuf,
    pub state: AppState,
    app: axum::Router,
    cookie: String,
}

impl Both {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("config.db");
        std::fs::write(dir.path().join("pw"), format!("{ADMIN_PW}\n")).unwrap();
        let store = Arc::new(ConfigStore::open(&db).await.unwrap());
        let mut state = AppState::with_monitoring(
            store.clone(),
            Arc::new(Nothing),
            patronus_web::state::MonitoringManager::idle(),
        )
        .await
        .unwrap();
        state
            .auth
            .user_store
            .provision_admin(None, &dir.path().join("pw"))
            .await
            .unwrap();
        state.system = Arc::new(
            SystemManager::new(patronus_web::state::system::backup_dir_for(store.path()))
                .with_watchdog(true)
                .with_appliers(vec![Arc::new(Nothing)]),
        );
        let app = patronus_web::routes::build_router(
            state.clone(),
            Arc::new(patronus_web::websocket::WsBroadcaster::new()),
        );
        let mut b = Self {
            dir,
            db,
            state,
            app,
            cookie: String::new(),
        };
        // A sign-in with a password of the store is clamped to read-only in a shipped build (the way in is a system
        // account, see `legacy_login`), so the test opens the session the login would: the admin's.
        let admin = b
            .state
            .auth
            .user_store
            .get_user("admin")
            .await
            .expect("the admin account");
        let sid = b
            .state
            .auth
            .session_store
            .create_session(admin.id, admin.username.clone(), admin.role)
            .await;
        b.cookie = format!("{}={sid}", patronus_web::auth::SESSION_COOKIE);
        b
    }

    async fn raw(
        &self,
        m: Method,
        uri: &str,
        cookie: Option<&str>,
        body: Option<String>,
    ) -> (u16, axum::http::HeaderMap, String) {
        let mut r = Request::builder().method(m).uri(uri);
        if let Some(c) = cookie {
            r = r.header(header::COOKIE, c);
        }
        if body.is_some() {
            r = r.header(header::CONTENT_TYPE, "application/json");
        }
        let resp = self
            .app
            .clone()
            .oneshot(r.body(Body::from(body.unwrap_or_default())).unwrap())
            .await
            .unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = axum::body::to_bytes(body, 64 << 20).await.unwrap();
        (
            parts.status.as_u16(),
            parts.headers,
            String::from_utf8_lossy(&bytes).to_string(),
        )
    }

    /// A call of the page (what its JavaScript sends), answer as JSON (a text body comes back as a string).
    pub async fn page(&self, m: Method, uri: &str, body: Option<Value>) -> (u16, Value) {
        let (s, _, t) = self
            .raw(m, uri, Some(&self.cookie), body.map(|v| v.to_string()))
            .await;
        (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
    }

    /// The message of a refused page call.
    pub fn said(v: &Value) -> String {
        v["error"]
            .as_str()
            .or_else(|| v["message"].as_str())
            .unwrap_or_default()
            .to_string()
    }

    /// The real binary on the same database: (success, stdout + stderr without log lines).
    pub fn cli(&self, args: &[&str]) -> (bool, String) {
        self.cli_env(args, &[])
    }

    /// The same with extra environment variables (`PATH` without the system tools, to see a failed apply).
    pub fn cli_env(&self, args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
        let out = Command::new(BIN)
            .arg("--db")
            .arg(&self.db)
            .args(args)
            .envs(env.iter().copied())
            .env("PATRONUS_STORE_LOCK_WAIT_SECS", "30")
            .env("RUST_LOG", "error")
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = text
            .lines()
            .filter(|l| !l.contains(" INFO ") && !l.contains(" WARN ") && !l.contains("[32m INFO"))
            .collect::<Vec<_>>()
            .join("\n");
        (out.status.success(), text)
    }
}
