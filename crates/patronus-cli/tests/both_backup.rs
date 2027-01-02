//! Backups, remote copies and the factory reset are on the page AND on the command line (part 4, slice 1):
//! each is changed on one side and read on the other, and a refusal says the same words on both.
#![cfg(feature = "web")]

mod common;
use axum::http::Method;
use common::Both;
use serde_json::{json, Value};

fn names(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|b| b["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn backup_files_are_the_same_on_both_sides() {
    let t = Both::new().await;
    // made on the command line, listed by the page
    let (ok, out) = t.cli(&["backup", "create"]);
    assert!(ok, "{out}");
    let made = out
        .trim()
        .strip_prefix("Backup made: ")
        .expect(&out)
        .to_string();
    let (s, list) = t.page(Method::GET, "/api/system/backups", None).await;
    assert_eq!(s, 200);
    assert!(
        names(&list).contains(&made),
        "the page does not list {made}: {list}"
    );
    // made on the page, listed and downloaded by the command line
    let (s, b) = t.page(Method::POST, "/api/system/backups", None).await;
    assert_eq!(s, 201, "{b}");
    let page_made = b["name"].as_str().unwrap().to_string();
    let (ok, out) = t.cli(&["backup", "list"]);
    assert!(
        ok && out.contains(&page_made) && out.contains(&made),
        "{out}"
    );
    let copy = t.dir.path().join("copy.json");
    let (ok, out) = t.cli(&[
        "backup",
        "download",
        &page_made,
        "--out",
        copy.to_str().unwrap(),
    ]);
    assert!(ok, "{out}");
    let (s, body) = t
        .page(
            Method::GET,
            &format!("/api/system/backups/{page_made}"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&copy).unwrap()).unwrap(),
        body,
        "the file the command copies is the file the page downloads"
    );
    // it keeps a private file and does not overwrite
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (ok, out) = t.cli(&[
        "backup",
        "download",
        &page_made,
        "--out",
        copy.to_str().unwrap(),
    ]);
    assert!(!ok && out.contains("exists already"), "{out}");
    // a name that is not there: the same words
    let (s, gone) = t
        .page(
            Method::DELETE,
            "/api/system/backups/patronus-config-19990101-0000.json",
            None,
        )
        .await;
    assert_eq!(s, 404);
    let (ok, out) = t.cli(&["backup", "delete", "patronus-config-19990101-0000.json"]);
    assert!(
        !ok && out.contains(&Both::said(&gone)),
        "page says {gone}, command says {out}"
    );
    // deleted on the page, gone for the command line; deleted by the command line, gone for the page
    let (s, _) = t
        .page(
            Method::DELETE,
            &format!("/api/system/backups/{page_made}"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    let (_, out) = t.cli(&["backup", "list"]);
    assert!(!out.contains(&page_made) && out.contains(&made), "{out}");
    let (ok, out) = t.cli(&["backup", "delete", &made]);
    assert!(ok && out.contains(&format!("Deleted {made}")), "{out}");
    let (_, list) = t.page(Method::GET, "/api/system/backups", None).await;
    assert!(names(&list).is_empty(), "{list}");
}

#[tokio::test]
async fn remote_copies_are_the_same_on_both_sides() {
    let t = Both::new().await;
    std::fs::write(t.dir.path().join("pass"), "a-long-passphrase\n").unwrap();
    let pass = t.dir.path().join("pass");
    let (ok, out) = t.cli(&[
        "backup",
        "target",
        "add",
        "nas",
        "sftp://127.0.0.1:1/backups/",
        "--user",
        "bak",
        "--passphrase-file",
        pass.to_str().unwrap(),
        "--every-hours",
        "6",
    ]);
    assert!(ok, "{out}");
    let (s, list) = t
        .page(Method::GET, "/api/system/backup-targets", None)
        .await;
    assert_eq!(s, 200, "{list}");
    assert_eq!(list[0]["name"], "nas");
    assert_eq!(list[0]["encrypted"], true);
    assert_eq!(list[0]["interval_hours"], 6);
    // the secrets never come back, on either side
    assert!(!list.to_string().contains("a-long-passphrase"));
    let (s, b) = t
        .page(Method::POST, "/api/system/backup-targets", Some(json!({"name": "web", "url": "https://dav.example.net/b/", "interval_hours": 24, "enabled": true})))
        .await;
    assert_eq!(s, 201, "{b}");
    let (_, out) = t.cli(&["backup", "target", "list"]);
    assert!(
        out.contains("nas") && out.contains("web") && out.contains("encrypted"),
        "{out}"
    );
    assert!(!out.contains("a-long-passphrase"));
    // the same checks: a bad address is refused with the page's words
    let (s, bad) = t
        .page(
            Method::POST,
            "/api/system/backup-targets",
            Some(json!({"name": "x", "url": "ftp://x/", "interval_hours": 24, "enabled": true})),
        )
        .await;
    assert_eq!(s, 400);
    let (ok, out) = t.cli(&["backup", "target", "add", "x", "ftp://x/"]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page says {bad}, command says {out}"
    );
    // a copy that cannot be reached fails, and says so in the same words
    let id = list[0]["id"].as_i64().unwrap();
    let (s, page_fail) = t
        .page(
            Method::POST,
            &format!("/api/system/backup-targets/{id}/run"),
            None,
        )
        .await;
    assert!(s >= 400, "{page_fail}");
    let (ok, out) = t.cli(&["backup", "target", "run", &id.to_string()]);
    assert!(!ok, "{out}");
    // removed on one side, gone on the other
    let (ok, out) = t.cli(&["backup", "target", "delete", &id.to_string()]);
    assert!(ok && out.contains("Removed"), "{out}");
    let (_, list) = t
        .page(Method::GET, "/api/system/backup-targets", None)
        .await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let web_id = list[0]["id"].as_i64().unwrap();
    let (s, _) = t
        .page(
            Method::DELETE,
            &format!("/api/system/backup-targets/{web_id}"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    let (_, out) = t.cli(&["backup", "target", "list"]);
    assert!(out.contains("No remote copy"), "{out}");
    let (ok, out) = t.cli(&["backup", "target", "delete", "99"]);
    let (s, none) = t
        .page(Method::DELETE, "/api/system/backup-targets/99", None)
        .await;
    assert_eq!(s, 404);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
}

/// A restore from the command line puts the settings back (the same function as the page), and the factory reset
/// asks for the same confirmation. These apply for real, so only in a container.
#[tokio::test]
async fn restore_and_factory_reset_from_the_command_line() {
    if !common::in_container() {
        eprintln!("skipped: the command line applies for real; runs in a container (or PATRONUS_TRUTHFUL_HOST_OK=1)");
        return;
    }
    let t = Both::new().await;
    let set = |v: &str| {
        let v = v.to_string();
        let st = t.state.config_store.clone();
        async move { st.set_setting("ui.default", &v).await.unwrap() }
    };
    set("v1").await;
    let (ok, out) = t.cli(&["backup", "create"]);
    assert!(ok, "{out}");
    let name = out
        .trim()
        .strip_prefix("Backup made: ")
        .unwrap()
        .to_string();
    set("v2").await;
    let (ok, out) = t.cli(&["backup", "restore", &name]);
    if !ok && out.contains("Read-only file system") {
        eprintln!("skipped: this container may not write sysctls (run with --security-opt systempaths=unconfined): {out}");
        return;
    }
    if !ok && out.contains("was undone because it could not be applied") {
        // A machine that cannot apply the restored settings for real (a CI runner image without ip(8), a container
        // without NET_ADMIN): the command must say so, name the cause, and leave the settings as they were.
        assert!(out.contains(&name) || out.contains("restore of"), "{out}");
        assert_eq!(
            t.state
                .config_store
                .get_setting("ui.default")
                .await
                .unwrap(),
            "v2",
            "a restore that says it was undone must not have changed anything: {out}"
        );
        let (ok, out) = t.cli(&["factory-reset", "--confirm", "no"]);
        assert!(!ok && out.contains("type RESET to confirm"), "{out}");
        eprintln!("restore refused and undone, as it says: {out}");
        return;
    }
    assert!(ok && out.contains(&format!("Restored {name}")), "{out}");
    assert_eq!(
        t.state
            .config_store
            .get_setting("ui.default")
            .await
            .unwrap(),
        "v1"
    );
    // the page and the command refuse a reset that was not confirmed
    let (s, _) = t
        .page(
            Method::POST,
            "/api/system/factory-reset",
            Some(json!({"password": "x", "confirm": "no"})),
        )
        .await;
    assert_eq!(s, 400);
    let (ok, out) = t.cli(&["factory-reset", "--confirm", "no"]);
    assert!(!ok && out.contains("type RESET to confirm"), "{out}");
    let (ok, out) = t.cli(&["factory-reset", "--confirm", "RESET"]);
    assert!(ok && out.contains("Factory reset done"), "{out}");
    let (_, list) = t.page(Method::GET, "/api/system/backups", None).await;
    assert!(names(&list).len() >= 2, "the reset kept a backup: {list}");
}

/// A restore that cannot be applied (here: the system tools `ip` and `nft` are not found) must say so, name the
/// cause, exit with an error, and leave the settings as they were. This is what a machine without `ip(8)` or
/// without the right to load a ruleset shows, so the real restore test above cannot depend on luck.
#[tokio::test]
async fn a_restore_that_cannot_be_applied_is_undone_and_says_so() {
    let t = Both::new().await;
    // an interface with a role, so that applying the configuration needs `ip`
    t.state
        .config_store
        .set_interface_role("eth0", Some("lan"))
        .await
        .unwrap();
    t.state
        .config_store
        .set_setting("ui.default", "v1")
        .await
        .unwrap();
    let (ok, out) = t.cli(&["backup", "create"]);
    assert!(ok, "{out}");
    let name = out
        .trim()
        .strip_prefix("Backup made: ")
        .unwrap()
        .to_string();
    t.state
        .config_store
        .set_setting("ui.default", "v2")
        .await
        .unwrap();
    let (ok, out) = t.cli_env(&["backup", "restore", &name], &[("PATH", "/nonexistent")]);
    assert!(!ok, "a restore that could not be applied must fail: {out}");
    assert!(
        out.contains("was undone because it could not be applied"),
        "the command says why: {out}"
    );
    assert_eq!(
        t.state
            .config_store
            .get_setting("ui.default")
            .await
            .unwrap(),
        "v2",
        "undone means nothing changed: {out}"
    );
}
