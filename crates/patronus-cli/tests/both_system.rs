//! Services, groups, login servers and stored settings are on the page AND on the command line (part 4, slice 2):
//! each is changed on one side and read on the other, and a refusal says the same words on both.
#![cfg(feature = "web")]

mod common;
use axum::http::Method;
use common::Both;
use serde_json::json;

#[tokio::test]
async fn groups_are_the_same_on_both_sides() {
    let t = Both::new().await;
    let (ok, out) = t.cli(&[
        "system",
        "group",
        "add",
        "helpdesk",
        "--description",
        "first line",
        "--privilege",
        "dashboard=read",
        "--privilege",
        "firewall=write",
    ]);
    assert!(ok && out.contains("Group added"), "{out}");
    let (s, list) = t.page(Method::GET, "/api/system/groups", None).await;
    assert_eq!(s, 200, "{list}");
    let g = &list["groups"][0];
    assert_eq!(g["name"], "helpdesk");
    assert_eq!(g["privileges"]["firewall"], "write");
    // added on the page, listed by the command
    let (s, b) = t
        .page(
            Method::POST,
            "/api/system/groups",
            Some(json!({"name": "viewers", "privileges": {"vpn": "read"}})),
        )
        .await;
    assert_eq!(s, 201, "{b}");
    let (_, out) = t.cli(&["system", "group", "list"]);
    assert!(
        out.contains("helpdesk") && out.contains("viewers") && out.contains("vpn=read"),
        "{out}"
    );
    // the same check, the same words
    let (s, bad) = t
        .page(
            Method::POST,
            "/api/system/groups",
            Some(json!({"name": "x", "privileges": {"nosuch": "read"}})),
        )
        .await;
    assert_eq!(s, 400);
    let (ok, out) = t.cli(&["system", "group", "add", "x", "--privilege", "nosuch=read"]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page says {bad}, command says {out}"
    );
    let (ok, out) = t.cli(&["system", "group", "add", "x", "--privilege", "firewall"]);
    assert!(!ok && out.contains("Invalid privilege"), "{out}");
    // deleted on either side
    let id = b["id"].as_i64().unwrap();
    let (ok, out) = t.cli(&["system", "group", "delete", &id.to_string()]);
    assert!(ok && out.contains("Deleted"), "{out}");
    let (_, list) = t.page(Method::GET, "/api/system/groups", None).await;
    assert_eq!(list["groups"].as_array().unwrap().len(), 1);
    let gid = list["groups"][0]["id"].as_i64().unwrap();
    let (s, _) = t
        .page(Method::DELETE, &format!("/api/system/groups/{gid}"), None)
        .await;
    assert_eq!(s, 200);
    let (s, none) = t.page(Method::DELETE, "/api/system/groups/99", None).await;
    assert_eq!(s, 404);
    let (ok, out) = t.cli(&["system", "group", "delete", "99"]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
}

#[tokio::test]
async fn login_servers_are_the_same_on_both_sides() {
    let t = Both::new().await;
    std::fs::write(t.dir.path().join("secret"), "s3cret-value\n").unwrap();
    let secret = t.dir.path().join("secret");
    let (ok, out) = t.cli(&[
        "system",
        "auth-server",
        "add",
        "corp",
        "radius.example.net",
        "--secret-file",
        secret.to_str().unwrap(),
        "--default-role",
        "readonly",
    ]);
    assert!(ok && out.contains("RADIUS server added"), "{out}");
    let (s, list) = t.page(Method::GET, "/api/system/auth-servers", None).await;
    assert_eq!(s, 200, "{list}");
    assert_eq!(list[0]["name"], "corp");
    assert_eq!(list[0]["port"], 1812);
    assert!(
        !list.to_string().contains("s3cret-value"),
        "the secret never comes back"
    );
    let (s, b) = t
        .page(
            Method::POST,
            "/api/system/auth-servers",
            Some(json!({"name": "second", "host": "r2.example.net", "secret": "another-secret"})),
        )
        .await;
    assert_eq!(s, 201, "{b}");
    let (_, out) = t.cli(&["system", "auth-server", "list"]);
    assert!(
        out.contains("corp") && out.contains("second") && !out.contains("another-secret"),
        "{out}"
    );
    // the same check, the same words
    let (s, bad) = t
        .page(
            Method::POST,
            "/api/system/auth-servers",
            Some(json!({"name": "bad/name", "host": "h", "secret": "x"})),
        )
        .await;
    assert_eq!(s, 400);
    let (ok, out) = t.cli(&[
        "system",
        "auth-server",
        "add",
        "bad/name",
        "h",
        "--secret-file",
        secret.to_str().unwrap(),
    ]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page says {bad}, command says {out}"
    );
    let id = b["id"].as_i64().unwrap();
    let (ok, out) = t.cli(&["system", "auth-server", "delete", &id.to_string()]);
    assert!(ok, "{out}");
    let (_, list) = t.page(Method::GET, "/api/system/auth-servers", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let first = list[0]["id"].as_i64().unwrap();
    let (s, _) = t
        .page(
            Method::DELETE,
            &format!("/api/system/auth-servers/{first}"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    let (s, none) = t
        .page(Method::DELETE, "/api/system/auth-servers/99", None)
        .await;
    assert_eq!(s, 404);
    let (ok, out) = t.cli(&["system", "auth-server", "delete", "99"]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
}

#[tokio::test]
async fn settings_are_the_same_on_both_sides() {
    let t = Both::new().await;
    let (ok, out) = t.cli(&["system", "setting", "set", "ui.default", "v2"]);
    assert!(ok && out.contains("Saved"), "{out}");
    let (s, list) = t.page(Method::GET, "/api/system/settings", None).await;
    assert_eq!(s, 200);
    let row = list["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "ui.default")
        .unwrap()
        .clone();
    assert_eq!(row["value"], "v2");
    assert_eq!(row["changed_by"], "cli");
    // changed on the page, in the command's history
    let (s, b) = t
        .page(
            Method::PUT,
            "/api/system/settings/ui.default",
            Some(json!({"value": "v1"})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    let (_, out) = t.cli(&["system", "setting", "history", "ui.default"]);
    assert!(
        out.contains("v2 -> v1") && out.contains("by admin") && out.contains("by cli"),
        "{out}"
    );
    let (_, h) = t
        .page(Method::GET, "/api/system/settings/ui.default/history", None)
        .await;
    let first_change = h["history"].as_array().unwrap().last().unwrap()["id"]
        .as_i64()
        .unwrap();
    // put back by the command what the page changed, and the other way round
    let (ok, out) = t.cli(&[
        "system",
        "setting",
        "revert",
        "ui.default",
        &(first_change + 1).to_string(),
    ]);
    assert!(ok && out.contains("Put back"), "{out}");
    assert_eq!(
        t.state
            .config_store
            .get_setting("ui.default")
            .await
            .unwrap(),
        "v2"
    );
    let (_, h) = t
        .page(Method::GET, "/api/system/settings/ui.default/history", None)
        .await;
    let newest = h["history"][0]["id"].as_i64().unwrap();
    assert!(
        newest > first_change + 1,
        "the revert of the command is in the history"
    );
    let (s, b) = t
        .page(
            Method::POST,
            "/api/system/settings/ui.default/revert",
            Some(json!({"id": newest})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        t.state
            .config_store
            .get_setting("ui.default")
            .await
            .unwrap(),
        "v1"
    );
    // the same refusals, in the same words
    for (key, value) in [
        ("ui.default", "v9"),
        ("web.listen", "1.2.3.4"),
        ("no.such", "x"),
    ] {
        let (s, bad) = t
            .page(
                Method::PUT,
                &format!("/api/system/settings/{key}"),
                Some(json!({"value": value})),
            )
            .await;
        assert!(s >= 400, "{key}: {bad}");
        let (ok, out) = t.cli(&["system", "setting", "set", key, value]);
        assert!(
            !ok && out.contains(&Both::said(&bad)),
            "{key}: page says {bad}, command says {out}"
        );
    }
}

#[tokio::test]
async fn services_are_the_same_on_both_sides() {
    let t = Both::new().await;
    let (s, list) = t.page(Method::GET, "/api/system/services", None).await;
    assert_eq!(s, 200);
    let (ok, out) = t.cli(&["system", "service", "list", "-o", "json"]);
    assert!(ok, "{out}");
    let cli: serde_json::Value = serde_json::from_str(&out).expect(&out);
    let names = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(names(&cli), names(&list), "the same services");
    // a service that is not Patronus's: refused with the page's words, on every verb
    for verb in ["start", "stop", "restart"] {
        let (s, bad) = t
            .page(
                Method::POST,
                &format!("/api/system/services/nosuchservice/{verb}"),
                None,
            )
            .await;
        assert_eq!(s, 404);
        let (ok, out) = t.cli(&["system", "service", verb, "nosuchservice"]);
        assert!(
            !ok && out.contains(&Both::said(&bad)),
            "{verb}: page says {bad}, command says {out}"
        );
    }
}
