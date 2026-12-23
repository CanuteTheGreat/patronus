//! Lane B (Firewall): the Firewall section of the new UI. Pages are small server-drawn shells; the page scripts
//! (`ui2/js/fw-*.js`) read the existing `/api/firewall/*` API and draw the lists, so what is on screen is what
//! the router says right now. Nothing here is sample text.
use crate::auth::AuthUser;
use crate::state::AppState;
use crate::ui2::assets::Asset;
use crate::ui2::shell::{self, Ctx, Page};
use axum::{
    extract::State,
    http::{HeaderMap, Uri},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Router,
};

const JS: &str = "application/javascript; charset=utf-8";

pub const ASSETS: &[Asset] = &[
    Asset {
        name: "fw-common.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/fw-common.js"),
    },
    Asset {
        name: "fw-rules.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/fw-rules.js"),
    },
    Asset {
        name: "fw-log.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/fw-log.js"),
    },
    Asset {
        name: "fw-nat.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/fw-nat.js"),
    },
    Asset {
        name: "fw-lists.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/fw-lists.js"),
    },
    Asset {
        name: "fw-settings.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/fw-settings.js"),
    },
    Asset {
        name: "fw-conn.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/fw-conn.js"),
    },
];

/// (route, title, script). `/firewall` itself is drawn by the old handler's v2 branch (routes/pages.rs).
const PAGES: &[(&str, &str, &str)] = &[
    ("/firewall/log", "Live log", "fw-log.js"),
    ("/firewall/nat", "Port forwards", "fw-nat.js"),
    ("/firewall/aliases", "Aliases", "fw-lists.js"),
    ("/firewall/schedules", "Schedules", "fw-lists.js"),
    ("/firewall/settings", "Firewall settings", "fw-settings.js"),
    ("/firewall/connections", "Connections", "fw-conn.js"),
];

async fn sub_page(
    state: AppState,
    headers: HeaderMap,
    uri: Uri,
    user: AuthUser,
    path: &'static str,
) -> Response {
    if !crate::ui2::wants(&state, &headers, &uri, Some(&user.session)).await {
        // the old UI has one Firewall page with tabs; its sub-pages have no address of their own
        return Redirect::to("/firewall").into_response();
    }
    let Some((_, title, script)) = PAGES.iter().find(|p| p.0 == path) else {
        return Redirect::to("/firewall").into_response();
    };
    let ctx = Ctx::new(&state, &user.session).await;
    let id = path.trim_start_matches('/').replace('/', "-");
    let body = format!(
        r#"<div id="fw" data-testid="{id}" aria-busy="true"><div class="muted" style="padding:24px 4px">Reading the router…</div></div><noscript><div class="banner warn">This page needs JavaScript to show the firewall.</div></noscript>"#
    );
    let mut p = Page::new(title, path, body);
    p.scripts = vec!["fw-common.js", script];
    shell::page(&ctx, p)
}

pub fn routes() -> Router<AppState> {
    let mut r = Router::new();
    macro_rules! sub {
        ($r:expr, $path:literal) => {
            $r.route(
                $path,
                get(
                    |State(s): State<AppState>, h: HeaderMap, u: Uri, user: AuthUser| async move {
                        sub_page(s, h, u, user, $path).await
                    },
                ),
            )
        };
    }
    r = sub!(r, "/firewall/log");
    r = sub!(r, "/firewall/nat");
    r = sub!(r, "/firewall/aliases");
    r = sub!(r, "/firewall/schedules");
    r = sub!(r, "/firewall/settings");
    r = sub!(r, "/firewall/connections");
    r
}

#[cfg(test)]
mod tests {
    //! Lane B: with the switch off the old Firewall page is served untouched; with it on, every Firewall page is
    //! the new frame with its test ids, and none of the mockup's sample text is in a page or a script.
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    const PW: &str = "Ui2-Fw-Test-Passw0rd!-77";
    /// Text that exists only in the approved mockup's firewall sample data.
    const SAMPLE: &[&str] = &[
        "Kids tablet 2",
        "example-social.test",
        "Known bad hosts",
        "NAS web",
        "Console party chat",
        "Garage camera",
        "Old camera viewer",
        "Build server",
        "Fibre (WAN1)",
        "LTE backup",
        "1,284",
    ];

    async fn app() -> axum::Router {
        let dir = std::env::temp_dir().join(format!("patronus-web-ui2b-{}", uuid::Uuid::new_v4()));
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
    ) -> (StatusCode, String, String) {
        let mut b = Request::builder().method(Method::GET).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        let r = app
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (s, loc) = (
            r.status(),
            r.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string(),
        );
        let bytes = axum::body::to_bytes(r.into_body(), 4 << 20).await.unwrap();
        (s, loc, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn login(app: &axum::Router) -> String {
        let body = serde_json::json!({"username": "admin", "password": PW}).to_string();
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|v| !v.starts_with("patronus_ui"))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn switch_off_serves_the_old_firewall_page() {
        let app = app().await;
        let c = login(&app).await;
        let (s, _, body) = get(&app, "/firewall", Some(&c)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            !body.contains("/ui2/a/") && !body.contains("id=\"rail\""),
            "old page expected with the switch off"
        );
        for p in [
            "log",
            "nat",
            "aliases",
            "schedules",
            "settings",
            "connections",
        ] {
            let (s, loc, _) = get(&app, &format!("/firewall/{p}"), Some(&c)).await;
            assert!(
                s.is_redirection() && loc == "/firewall",
                "/firewall/{p} must send the old UI to /firewall, got {s} {loc}"
            );
        }
    }

    #[tokio::test]
    async fn every_firewall_page_is_the_new_frame_with_test_ids() {
        let app = app().await;
        let c = login(&app).await;
        let both = format!("{c}; patronus_ui=2");
        let want = [
            ("/firewall", "data-testid=\"firewall\"", "fw-rules.js"),
            ("/firewall/log", "data-testid=\"firewall-log\"", "fw-log.js"),
            ("/firewall/nat", "data-testid=\"firewall-nat\"", "fw-nat.js"),
            (
                "/firewall/aliases",
                "data-testid=\"firewall-aliases\"",
                "fw-lists.js",
            ),
            (
                "/firewall/schedules",
                "data-testid=\"firewall-schedules\"",
                "fw-lists.js",
            ),
            (
                "/firewall/settings",
                "data-testid=\"firewall-settings\"",
                "fw-settings.js",
            ),
            (
                "/firewall/connections",
                "data-testid=\"firewall-connections\"",
                "fw-conn.js",
            ),
        ];
        for (path, tid, js) in want {
            let (s, _, body) = get(&app, path, Some(&both)).await;
            assert_eq!(s, StatusCode::OK, "{path}");
            assert!(
                body.contains("id=\"rail\"") && body.contains("/ui2/a/kit.js"),
                "{path} not framed"
            );
            assert!(body.contains(tid), "{path} lacks {tid}");
            assert!(body.contains(&format!("/ui2/a/{js}")), "{path} lacks {js}");
            // the section tabs name every page of the section
            for l in [
                "Rules",
                "Live log",
                "Port forwards",
                "Aliases",
                "Schedules",
                "Settings",
                "Connections",
            ] {
                assert!(
                    body.contains(&format!(">{l}</a>")),
                    "{path}: tab {l} missing"
                );
            }
            for t in SAMPLE {
                assert!(!body.contains(t), "{path}: sample text `{t}`");
            }
        }
        // the scripts are served and carry no sample text either
        for a in ASSETS {
            let (s, _, js) = get(&app, &format!("/ui2/a/{}", a.name), None).await;
            assert_eq!(s, StatusCode::OK, "{}", a.name);
            for t in SAMPLE {
                assert!(!js.contains(t), "{}: sample text `{t}`", a.name);
            }
        }
    }

    #[test]
    fn saves_never_bypass_the_one_save_function() {
        // every change goes through FW.save (X-Stage when the router has it); reads and "run now" actions are listed here
        for a in ASSETS.iter().filter(|a| a.name != "fw-common.js") {
            let fetches = a.body.matches("fetch(").count();
            assert_eq!(fetches, 0, "{} calls fetch directly", a.name);
        }
    }
}
