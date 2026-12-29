//! Pool-connection budget of the DHCP, HA and certificate/ACME pages. A request that reads its
//! settings one key at a time takes dozens of connections and, on a busy router with four of them,
//! stalls every other page (patronus-web-db-pool-20261228). Each page is asked once through the
//! real router and the acquisitions it made are counted (`patronus_config::db_trace`); the limits
//! below come from a measurement and leave room for a few more reads, not for one per key.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

#[allow(dead_code)]
struct App {
    app: axum::Router,
    admin: String,
    store: Arc<patronus_config::ConfigStore>,
}

const PW: &str = "Dash-Test-Passw0rd!-91";

fn req(method: Method, uri: &str, cookie: Option<&str>, body: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if body.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    b.body(
        body.map(|s| Body::from(s.to_string()))
            .unwrap_or_else(Body::empty),
    )
    .unwrap()
}

async fn app() -> App {
    let dir = std::env::temp_dir().join(format!("patronus-web-dash-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(
        patronus_config::ConfigStore::open(dir.join("config.db"))
            .await
            .unwrap(),
    );
    let state = crate::AppState::new(store.clone(), Arc::new(crate::state::firewall::NoopApplier))
        .await
        .unwrap();
    state
        .auth
        .user_store
        .provision_admin(Some(PW.to_string()), &dir.join("pw"))
        .await
        .unwrap();
    let app = super::build_router(state, Arc::new(crate::WsBroadcaster::new()));
    let mut a = App {
        app,
        admin: String::new(),
        store,
    };
    a.admin = a.login("admin").await;
    a
}

#[allow(dead_code)]
impl App {
    async fn login(&self, user: &str) -> String {
        let body = json!({"username": user, "password": PW}).to_string();
        let r = self
            .app
            .clone()
            .oneshot(req(Method::POST, "/api/auth/login", None, Some(&body)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "login {user}");
        r.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    /// An account with `role`; returns its session cookie.
    async fn user(&self, name: &str, role: &str) -> String {
        let (s, v) = self
            .call(
                &self.admin,
                Method::POST,
                "/api/system/users",
                Some(json!({"username": name, "password": PW, "role": role})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        self.login(name).await
    }

    async fn raw(
        &self,
        cookie: Option<&str>,
        m: Method,
        uri: &str,
        body: Option<&str>,
    ) -> (StatusCode, String) {
        let r = self
            .app
            .clone()
            .oneshot(req(m, uri, cookie, body))
            .await
            .unwrap();
        let st = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), 10 << 20).await.unwrap();
        (st, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn call(
        &self,
        cookie: &str,
        m: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let body = body.map(|b| b.to_string());
        let (s, t) = self.raw(Some(cookie), m, uri, body.as_deref()).await;
        (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
    }

    async fn get(&self, cookie: &str, uri: &str) -> (StatusCode, Value) {
        self.call(cookie, Method::GET, uri, None).await
    }
}

/// (path, most pool acquisitions one GET may take). Measured on an empty store on 2026-12-29 after the
/// settings were read in one statement each: auth/me 1, dhcp 9, ha 5, ha/sync 10, certs 16, acme settings 1,
/// /dhcp 11, /ha 2, /certificates 0 (before: dhcp 11, ha/sync 16, certs 25, acme settings 10, /dhcp 13).
/// The limit is the measurement plus one; raise it only after reading why a page needs more.
const BUDGET: &[(&str, u32)] = &[
    ("/api/auth/me", 2),
    ("/api/dhcp", 10),
    ("/api/ha", 6),
    ("/api/ha/sync", 11),
    ("/api/certs", 17),
    ("/api/certs/acme/settings", 2),
    ("/dhcp", 12),
    ("/ha", 3),
    ("/certificates", 1),
];

#[tokio::test]
async fn dhcp_ha_and_acme_pages_stay_within_their_connection_budget() {
    let a = app().await;
    let mut over = Vec::new();
    for (path, max) in BUDGET {
        let (r, n) = patronus_config::db_trace::count_acquisitions(a.raw(
            Some(&a.admin),
            Method::GET,
            path,
            None,
        ))
        .await;
        eprintln!("ACQUISITIONS {path} status={} acquisitions={n}", r.0);
        if n > *max {
            over.push(format!("{path}: {n} > {max}"));
        }
    }
    assert!(
        over.is_empty(),
        "too many pool connections per request: {over:?}"
    );
}
