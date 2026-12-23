//! The switch through the real router: with it off every page is the old page, byte for byte; with it on the
//! new pages come from real data only (none of the mockup's sample text).
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use std::sync::Arc;
use tower::ServiceExt;

const PW: &str = "Ui2-Test-Passw0rd!-77";

async fn app() -> axum::Router {
    let dir = std::env::temp_dir().join(format!("patronus-web-ui2-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(
        patronus_config::ConfigStore::open(dir.join("config.db"))
            .await
            .unwrap(),
    );
    let state = crate::AppState::new(store, Arc::new(crate::state::firewall::NoopApplier))
        .await
        .unwrap();
    state
        .auth
        .user_store
        .provision_admin(Some(PW.to_string()), &dir.join("pw"))
        .await
        .unwrap();
    crate::routes::build_router(state, Arc::new(crate::WsBroadcaster::new()))
}

async fn get(
    app: &axum::Router,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder().method(Method::GET).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let r = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (s, h) = (r.status(), r.headers().clone());
    let bytes = axum::body::to_bytes(r.into_body(), 4 << 20).await.unwrap();
    (s, h, String::from_utf8_lossy(&bytes).into_owned())
}

async fn login(app: &axum::Router, extra_cookie: Option<&str>) -> (String, axum::http::HeaderMap) {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = extra_cookie {
        b = b.header(header::COOKIE, c);
    }
    let body = serde_json::json!({"username": "admin", "password": PW}).to_string();
    let r = app
        .clone()
        .oneshot(b.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers().clone();
    let c = h
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| !v.starts_with("patronus_ui"))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    (c, h)
}

const OLD_MARKER: &str = "/ui2/a/";
/// Text that exists only in the approved mockup's sample data.
const SAMPLE: &[&str] = &[
    "Fibre (WAN1)",
    "Living room TV",
    "1,284",
    "gateway-1",
    "Kids tablet",
    "LTE backup",
    "blocked today",
];

#[tokio::test]
async fn switch_off_serves_the_old_pages() {
    let app = app().await;
    let (s, h, body) = get(&app, "/login", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        !body.contains(OLD_MARKER),
        "login page must be the old one with the switch off"
    );
    assert!(h
        .get_all(header::SET_COOKIE)
        .iter()
        .all(|v| !v.to_str().unwrap().starts_with("patronus_ui=2")));
    let (c, _) = login(&app, None).await;
    let (_, _, home) = get(&app, "/", Some(&c)).await;
    assert!(
        !home.contains(OLD_MARKER) && !home.contains("data-testid=\"overview\""),
        "dashboard must be the old one"
    );
    let (s, _, nf) = get(&app, "/no-such-page", Some(&c)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(!nf.contains(OLD_MARKER));
}

#[tokio::test]
async fn switch_on_by_query_then_cookie_then_back() {
    let app = app().await;
    let (_, h, body) = get(&app, "/login?ui=2", None).await;
    assert!(body.contains(OLD_MARKER) && body.contains("id=\"loginform\""));
    let set: Vec<_> = h
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(
        set.iter().any(|v| v.starts_with("patronus_ui=2")),
        "{set:?}"
    );
    // the browser keeps the choice through the login post
    let (c, lh) = login(&app, Some("patronus_ui=2")).await;
    assert!(
        lh.get_all(header::SET_COOKIE)
            .iter()
            .all(|v| !v.to_str().unwrap().starts_with("patronus_ui=;")),
        "login must not delete the interface cookie"
    );
    let both = format!("{c}; patronus_ui=2");
    let (_, _, home) = get(&app, "/", Some(&both)).await;
    assert!(
        home.contains("data-testid=\"overview\""),
        "cookie picks the new overview"
    );
    // ?ui=1 wins over the cookie
    let (_, _, old) = get(&app, "/?ui=1", Some(&both)).await;
    assert!(!old.contains("data-testid=\"overview\""));
}

#[tokio::test]
async fn new_pages_carry_no_sample_data() {
    let app = app().await;
    let (c, _) = login(&app, None).await;
    let (_, _, page) = get(&app, "/?ui=2", Some(&c)).await;
    let (s, _, data) = get(&app, "/api/v1/ui/overview", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let scripts = ["overview.js", "shell.js"].map(script);
    for t in SAMPLE {
        assert!(
            !page.contains(t) && !data.contains(t),
            "sample text `{t}` shipped"
        );
        for js in &scripts {
            assert!(!js.contains(t), "sample text `{t}` in a page script");
        }
    }
}

/// The page scripts are compiled in: read them from the asset table.
fn script(name: &str) -> String {
    super::assets::CORE
        .iter()
        .find(|a| a.name == name)
        .map(|a| a.body.to_string())
        .unwrap_or_default()
}

#[tokio::test]
async fn api_404_stays_plain_and_assets_are_public() {
    let app = app().await;
    let (s, _, b) = get(&app, "/api/no-such", None).await;
    assert!(
        s == StatusCode::NOT_FOUND || s == StatusCode::UNAUTHORIZED,
        "{s}"
    );
    assert!(!b.contains("<html"));
    let (s, h, _) = get(&app, "/ui2/a/kit.js", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.contains_key(header::ETAG));
}
