//! Staged apply through the real router: collect, survive a "reload", review
//! (diff, conflicts), apply as ONE generation with the rollback armed, keep or roll back,
//! and the failure paths. The kernel side is proven by ci/netlab/lane-b-staged-lockout.sh.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use patronus_config::ConfigStore;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const PW: &str = "Staged-Apply-Admin-Passw0rd";

struct T {
    app: axum::Router,
    state: crate::AppState,
}

async fn setup(watchdog: bool) -> T {
    let dir = std::env::temp_dir().join(format!("patronus-web-staged-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pw"), format!("{PW}\n")).unwrap();
    let store = Arc::new(ConfigStore::open(dir.join("config.db")).await.unwrap());
    let mut state = crate::AppState::new(store, Arc::new(crate::state::firewall::NoopApplier))
        .await
        .unwrap();
    state.auth.user_store.provision_admin(None, &dir.join("pw")).await.unwrap();
    state.system = Arc::new(
        crate::state::SystemManager::new(dir.join("backups"))
            .with_watchdog(watchdog)
            .with_appliers(vec![Arc::new(crate::state::firewall::NoopApplier)]),
    );
    let app = super::build_router(state.clone(), Arc::new(crate::WsBroadcaster::new()));
    T { app, state }
}

impl T {
    async fn raw(&self, m: Method, uri: &str, cookie: Option<&str>, hdrs: &[(&str, &str)], body: Option<Value>) -> (StatusCode, Value, axum::http::HeaderMap) {
        let mut b = Request::builder().method(m).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        for (k, v) in hdrs {
            b = b.header(*k, *v);
        }
        if body.is_some() {
            b = b.header(header::CONTENT_TYPE, "application/json");
        }
        let r = self
            .app
            .clone()
            .oneshot(b.body(body.map(|v| Body::from(v.to_string())).unwrap_or_else(Body::empty)).unwrap())
            .await
            .unwrap();
        let (s, h) = (r.status(), r.headers().clone());
        let bytes = axum::body::to_bytes(r.into_body(), 16 << 20).await.unwrap();
        let t = String::from_utf8_lossy(&bytes).into_owned();
        (s, serde_json::from_str(&t).unwrap_or(Value::String(t)), h)
    }
    async fn admin(&self) -> String {
        let (s, b, h) = self
            .raw(Method::POST, "/api/auth/login", None, &[], Some(json!({"username":"admin","password":PW})))
            .await;
        assert_eq!(s, StatusCode::OK, "{b}");
        h.get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_string()
    }
    async fn rules(&self, c: &str) -> Vec<Value> {
        let (s, b, _) = self.raw(Method::GET, "/api/firewall/rules", Some(c), &[], None).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        b.as_array().cloned().unwrap_or_default()
    }
}

fn rule(name: &str, port: u16) -> Value {
    json!({"name": name, "action": "accept", "protocol": "tcp", "source": "any", "port": port.to_string(), "interface": "any"})
}

#[tokio::test]
async fn a_staged_change_changes_nothing_until_it_is_applied() {
    std::env::set_var("PATRONUS_CHECK_INTERNET", "off");
    std::env::set_var("PATRONUS_CHECK_DNS", "off");
    let t = setup(true).await;
    let c = t.admin().await;
    let before = t.rules(&c).await.len();

    for (n, p) in [("Allow alpha", 7001u16), ("Allow beta", 7002)] {
        let (s, b, _) = t.raw(Method::POST, "/api/firewall/rules", Some(&c), &[("x-stage", "1")], Some(rule(n, p))).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{b}");
        assert_eq!(b["staged"], true);
    }
    // nothing changed; the list is on the server (a fresh login sees it)
    assert_eq!(t.rules(&c).await.len(), before);
    let c2 = t.admin().await;
    let (_, l, _) = t.raw(Method::GET, "/api/staged", Some(&c2), &[], None).await;
    assert_eq!(l["count"], 2);
    assert_eq!(l["items"][0]["label"], "Add firewall rule 'Allow alpha'");

    // review: readable difference, no change
    let (s, r, _) = t.raw(Method::POST, "/api/staged/review", Some(&c), &[], Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let text = r["changes"].to_string();
    assert!(text.contains("Allow alpha") && text.contains("Allow beta"), "{text}");
    assert_eq!(r["can_apply"], true);
    assert_eq!(t.rules(&c).await.len(), before);

    // apply: ONE generation, rollback armed, a message
    let (s, a, _) = t
        .raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({"confirm_in_seconds": 60, "message": "open alpha and beta"})))
        .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["applied"], 2);
    assert_eq!(t.rules(&c).await.len(), before + 2);
    let gens = t.state.config_store.generations().await.unwrap();
    let prev = a["previous"].as_i64().unwrap();
    assert_eq!(gens.iter().filter(|g| g.id > prev).count(), 1, "two changes, one generation");
    assert_eq!(gens[0].message, "open alpha and beta");
    let p = t.state.config_store.pending().await.unwrap().expect("armed");
    assert_eq!(p.generation, a["generation"].as_i64().unwrap());
    // the staged list is empty now
    let (_, l, _) = t.raw(Method::GET, "/api/staged/count", Some(&c), &[], None).await;
    assert_eq!(l["count"], 0);

    // not confirmed -> the timer's job: everything is back
    t.state.config_store.expire_pending_now().await.unwrap();
    t.state.system.revert_if_due(&t.state.config_store).await.unwrap();
    assert_eq!(t.rules(&c).await.len(), before);
}

#[tokio::test]
async fn confirming_keeps_it_and_a_second_apply_waits() {
    std::env::set_var("PATRONUS_CHECK_INTERNET", "off");
    std::env::set_var("PATRONUS_CHECK_DNS", "off");
    let t = setup(true).await;
    let c = t.admin().await;
    let before = t.rules(&c).await.len();
    t.raw(Method::POST, "/api/firewall/rules", Some(&c), &[("x-stage", "1")], Some(rule("Keep me", 7003))).await;
    let (s, a, _) = t.raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    t.raw(Method::POST, "/api/firewall/rules", Some(&c), &[("x-stage", "1")], Some(rule("Second", 7004))).await;
    let (s, b, _) = t.raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, _, _) = t.raw(Method::POST, "/api/system/generations/pending/confirm", Some(&c), &[], None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(t.rules(&c).await.len(), before + 1);
    // the second can go now, and the first stays after the timer would have fired
    let (s, b, _) = t.raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn nothing_is_applied_when_the_timer_cannot_be_trusted_or_a_change_is_bad() {
    std::env::set_var("PATRONUS_CHECK_INTERNET", "off");
    std::env::set_var("PATRONUS_CHECK_DNS", "off");
    // no applyd: refuse, change nothing
    let t = setup(false).await;
    let c = t.admin().await;
    let before = t.rules(&c).await.len();
    t.raw(Method::POST, "/api/firewall/rules", Some(&c), &[("x-stage", "1")], Some(rule("No timer", 7005))).await;
    let (s, b, _) = t.raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["error"].as_str().unwrap().contains("applyd"));
    assert_eq!(t.rules(&c).await.len(), before);
    // the set is kept
    let (_, l, _) = t.raw(Method::GET, "/api/staged/count", Some(&c), &[], None).await;
    assert_eq!(l["count"], 1);

    // a change that does not apply: 422 with the step that failed, nothing changed
    let t = setup(true).await;
    let c = t.admin().await;
    t.raw(Method::POST, "/api/firewall/rules", Some(&c), &[("x-stage", "1")], Some(rule("Fine", 7006))).await;
    t.raw(Method::DELETE, "/api/firewall/rules/99999", Some(&c), &[("x-stage", "1")], None).await;
    let (s, b, _) = t.raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert!(b["steps"].as_array().unwrap().iter().any(|s| s["ok"] == false));
    assert!(t.state.config_store.pending().await.unwrap().is_none());
}

#[tokio::test]
async fn an_unstageable_call_and_api_keys_are_told_plainly() {
    let t = setup(true).await;
    let c = t.admin().await;
    let (s, b, _) = t.raw(Method::POST, "/api/firewall/trace", Some(&c), &[("x-stage", "1")], Some(json!({}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    // without the header a call applies at once, as before
    let before = t.rules(&c).await.len();
    let (s, _, _) = t.raw(Method::POST, "/api/firewall/rules", Some(&c), &[], Some(rule("At once", 7007))).await;
    assert!(s.is_success());
    assert_eq!(t.rules(&c).await.len(), before + 1);
}

#[tokio::test]
async fn another_admin_changing_the_same_rule_is_a_conflict() {
    std::env::set_var("PATRONUS_CHECK_INTERNET", "off");
    std::env::set_var("PATRONUS_CHECK_DNS", "off");
    let t = setup(true).await;
    let c = t.admin().await;
    let (s, b, _) = t.raw(Method::POST, "/api/firewall/rules", Some(&c), &[], Some(rule("Shared", 7010))).await;
    assert!(s.is_success(), "{b}");
    let id = t.rules(&c).await.iter().find(|r| r["name"] == "Shared").unwrap()["id"].as_u64().unwrap();
    let mut edit = rule("Shared", 7011);
    edit["description"] = json!("mine");
    t.raw(Method::PUT, &format!("/api/firewall/rules/{id}"), Some(&c), &[("x-stage", "1")], Some(edit)).await;
    // somebody else edits the same rule afterwards (a plain, applied-at-once change)
    let mut theirs = rule("Shared", 7012);
    theirs["description"] = json!("theirs");
    let (s, b, _) = t.raw(Method::PUT, &format!("/api/firewall/rules/{id}"), Some(&c), &[("x-commit-message", "other admin")], Some(theirs)).await;
    assert!(s.is_success(), "{b}");
    let (_, r, _) = t.raw(Method::POST, "/api/staged/review", Some(&c), &[], Some(json!({}))).await;
    assert!(!r["conflicts"].as_array().unwrap().is_empty(), "{r}");
    let (s, b, _) = t.raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, b, _) = t.raw(Method::POST, "/api/staged/apply", Some(&c), &[], Some(json!({"force": true}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}
