//! Lane C (Network) owns this file: the page scripts of the Network section and its own routes.
//! The pages themselves are drawn by `ui2/js/net-*.js` from the existing JSON APIs; the old handlers
//! (`/interfaces`, `/network`, `/dhcp` ...) call `routes::api::interfaces::v2_page` at their top.
use crate::state::AppState;
use crate::ui2::assets::Asset;
use axum::Router;

const JS: &str = "application/javascript; charset=utf-8";

pub const ASSETS: &[Asset] = &[
    Asset {
        name: "net-common.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-common.js"),
    },
    Asset {
        name: "net-interfaces.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-interfaces.js"),
    },
    Asset {
        name: "net-dhcp.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-dhcp.js"),
    },
    Asset {
        name: "net-dns.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-dns.js"),
    },
    Asset {
        name: "net-gateways.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-gateways.js"),
    },
    Asset {
        name: "net-routing.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-routing.js"),
    },
    Asset {
        name: "net-qos.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-qos.js"),
    },
    Asset {
        name: "net-ntp.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-ntp.js"),
    },
    Asset {
        name: "net-wifi.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-wifi.js"),
    },
    Asset {
        name: "net-svc.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/net-svc.js"),
    },
];

/// `/svc` is the "Services" tab of the section: it opens the grid at its first card (the pages of single services keep
/// their own address, `/svc/<name>`).
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/svc",
        axum::routing::get(|| async { axum::response::Redirect::to("/svc/mdns") }),
    )
}

#[cfg(test)]
mod tests {
    //! Lane C: with the switch off the old pages are served byte for byte; with it on each moved page carries its
    //! test ids, loads its script, and none of the mockup's sample text.
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    const PW: &str = "Ui2-Net-Test-Passw0rd!-31";
    /// (path, data-testid of the page, its script)
    const PAGES: &[(&str, &str, &str)] = &[
        ("/interfaces", "net-interfaces", "net-interfaces.js"),
        ("/dhcp", "net-dhcp", "net-dhcp.js"),
        ("/dns", "net-dns", "net-dns.js"),
        ("/network", "net-gateways", "net-gateways.js"),
        ("/routing", "net-routing", "net-routing.js"),
        ("/qos", "net-qos", "net-qos.js"),
        ("/ntp", "net-ntp", "net-ntp.js"),
        ("/wifi", "net-wifi", "net-wifi.js"),
        ("/svc/mdns", "net-svc", "net-svc.js"),
    ];
    /// Sample text that exists only in the approved mockup.
    const SAMPLE: &[&str] = &[
        "5 networks on 2 internet links",
        "Smart home",
        "Fibre (WAN1)",
        "198.18.",
        "Kids tablet",
        "Living room TV",
        "Addresses handed out</th><th class=\"num\">Devices",
    ];

    async fn app() -> axum::Router {
        let dir =
            std::env::temp_dir().join(format!("patronus-web-ui2net-{}", uuid::Uuid::new_v4()));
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

    async fn cookie(app: &axum::Router) -> String {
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

    async fn get(app: &axum::Router, uri: &str, c: &str) -> (StatusCode, String) {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, c)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let s = r.status();
        let b = axum::body::to_bytes(r.into_body(), 4 << 20).await.unwrap();
        (s, String::from_utf8_lossy(&b).into_owned())
    }

    #[tokio::test]
    async fn the_services_tab_opens_the_grid() {
        let app = app().await;
        let c = cookie(&app).await;
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/svc")
                    .header(header::COOKIE, c)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(r.status().is_redirection(), "{}", r.status());
        assert_eq!(r.headers()[header::LOCATION], "/svc/mdns");
    }

    #[tokio::test]
    async fn switch_off_serves_the_old_network_pages() {
        let app = app().await;
        let c = cookie(&app).await;
        for (path, tid, _) in PAGES {
            let (s, body) = get(&app, path, &c).await;
            assert_eq!(s, StatusCode::OK, "{path}");
            assert!(
                !body.contains("id=\"rail\"") && !body.contains("/ui2/a/") && !body.contains(tid),
                "{path} must be the old page with the switch off"
            );
        }
    }

    #[tokio::test]
    async fn v2_network_pages_have_their_test_ids_script_and_no_sample_text() {
        let app = app().await;
        let c = cookie(&app).await;
        for (path, tid, script) in PAGES {
            let (s, body) = get(&app, &format!("{path}?ui=2"), &c).await;
            assert_eq!(s, StatusCode::OK, "{path}");
            assert!(body.contains(&format!("data-testid=\"{tid}\"")), "{path}");
            assert!(body.contains("/ui2/a/net-common.js"), "{path}");
            assert!(body.contains(&format!("/ui2/a/{script}")), "{path}");
            assert!(body.contains("id=\"rail\""), "{path}");
            for m in SAMPLE {
                assert!(!body.contains(m), "{path} shows mockup sample text {m:?}");
            }
            // and the script itself is served
            let (s, js) = get(&app, &format!("/ui2/a/{script}"), &c).await;
            assert_eq!(s, StatusCode::OK);
            assert!(js.contains("NET"), "{script}");
        }
    }

    #[test]
    fn page_scripts_use_only_the_documented_kit_and_never_draw_sample_data() {
        for a in super::ASSETS {
            for m in SAMPLE {
                assert!(!a.body.contains(m), "{} contains {m:?}", a.name);
            }
            // saves go through NET.save (which uses PK.stage when the kit has it), never a bare fetch
            assert!(
                !a.body.contains("fetch("),
                "{} calls fetch directly",
                a.name
            );
        }
    }
}
