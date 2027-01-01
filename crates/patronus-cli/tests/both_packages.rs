//! Optional programs and signed plugins are on the page AND on the command line (part 4, slice 4): each is
//! changed on one side and read on the other, and a refusal says the same words on both. Plugins are changed for
//! real (the bundle has no service, so nothing is started), so this runs only in a container, like
//! `tests/truthful.rs`.
#![cfg(all(feature = "web", feature = "plugins"))]

mod common;
use axum::http::Method;
use common::Both;
use serde_json::json;

#[tokio::test]
async fn plugins_are_the_same_on_both_sides() {
    if !common::can_change_the_firewall() {
        eprintln!(
            "skipped: applies for real; runs in a container that may change the firewall (or PATRONUS_TRUTHFUL_HOST_OK=1)"
        );
        return;
    }
    let t = Both::new().await;
    let d = t.dir.path();
    let p = |n: &str| d.join(n).to_string_lossy().into_owned();
    // a signed bundle, made by the command line, with three typed settings
    let (ok, out) = t.cli(&["plugin", "keygen", "--out", &p("k")]);
    assert!(ok, "{out}");
    std::fs::create_dir_all(d.join("plug")).unwrap();
    std::fs::write(
        d.join("plug/plugin.json"),
        json!({"name": "probe", "version": "1.0.0", "description": "a probe", "settings": [
            {"key": "on", "type": "bool", "label": "On"},
            {"key": "level", "type": "int", "label": "Level", "min": 1, "max": 9},
            {"key": "peers", "type": "list", "item": "string", "label": "Peers"},
            {"key": "token", "type": "string", "label": "Token", "secret": true}
        ]})
        .to_string(),
    )
    .unwrap();
    let (ok, out) = t.cli(&[
        "plugin",
        "pack",
        &p("plug"),
        "--key",
        &p("k.key"),
        "--out",
        &p("b.bundle"),
    ]);
    assert!(ok, "{out}");
    // an unknown signer is refused, on the command line as the page words it
    let (ok, out) = t.cli(&["plugin", "install", &p("b.bundle")]);
    assert!(!ok && !out.is_empty(), "{out}");
    // trust the key on the command line; the page lists it
    let (ok, out) = t.cli(&["plugin", "key", "add", "lab", "--pub", &p("k.pub")]);
    assert!(ok && out.contains("Trusted key"), "{out}");
    let (s, o) = t.page(Method::GET, "/api/packages", None).await;
    assert_eq!(s, 200, "{o}");
    assert_eq!(
        o["keys"][0]["public_key"].as_str().map(str::trim),
        std::fs::read_to_string(d.join("k.pub"))
            .unwrap()
            .trim()
            .into()
    );
    let (ok, out) = t.cli(&["plugin", "install", &p("b.bundle")]);
    assert!(ok && out.contains("Installed probe 1.0.0"), "{out}");
    let (_, o) = t.page(Method::GET, "/api/packages", None).await;
    assert_eq!(o["plugins"][0]["name"], "probe");
    // switched on the page, read on the command line, and back
    let (s, b) = t
        .page(
            Method::PUT,
            "/api/packages/plugins/probe",
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    let (_, out) = t.cli(&["plugin", "list"]);
    assert!(out.contains("probe") && out.contains("off"), "{out}");
    let (ok, _) = t.cli(&["plugin", "enable", "probe"]);
    assert!(ok);
    let (_, o) = t.page(Method::GET, "/api/packages", None).await;
    assert_eq!(o["plugins"][0]["enabled"], true);
    // settings: typed by the schema, saved on one side, shown on the other; secrets stay masked
    std::fs::write(d.join("tok"), "hunter2\n").unwrap();
    let (ok, out) = t.cli(&[
        "plugin",
        "settings",
        "set",
        "probe",
        "--set",
        "on=yes",
        "--set",
        "level=4",
        "--set",
        "peers=a, b",
        "--set-file",
        &format!("token={}", p("tok")),
    ]);
    assert!(ok && out.contains("Saved"), "{out}");
    let (s, v) = t
        .page(Method::GET, "/api/packages/plugins/probe/settings", None)
        .await;
    assert_eq!(s, 200, "{v}");
    let by = |k: &str| {
        v["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["key"] == k)
            .unwrap()
            .clone()
    };
    assert_eq!(by("on")["value"], true);
    assert_eq!(by("level")["value"], 4);
    assert_eq!(by("peers")["value"], json!(["a", "b"]));
    assert!(!v.to_string().contains("hunter2"), "{v}");
    let (_, out) = t.cli(&["plugin", "settings", "show", "probe"]);
    assert!(
        out.contains("level") && out.contains('4') && !out.contains("hunter2"),
        "{out}"
    );
    // the same refusal, the same words
    let (s, bad) = t
        .page(
            Method::PUT,
            "/api/packages/plugins/probe/settings",
            Some(json!({"values": {"level": 99}})),
        )
        .await;
    assert_eq!(s, 400, "{bad}");
    let (ok, out) = t.cli(&["plugin", "settings", "set", "probe", "--set", "level=99"]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page says {bad}, command says {out}"
    );
    let (ok, out) = t.cli(&["plugin", "settings", "set", "probe", "--set", "on=maybe"]);
    assert!(!ok && out.contains("Invalid value for on"), "{out}");
    let (s, none) = t
        .page(
            Method::PUT,
            "/api/packages/plugins/nosuch",
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(s, 404);
    let (ok, out) = t.cli(&["plugin", "enable", "nosuch"]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
    // removed on the command line, gone on the page; the key revoked on the page, gone on the command line
    let (ok, out) = t.cli(&["plugin", "remove", "probe"]);
    assert!(ok && out.contains("Removed probe"), "{out}");
    let (_, o) = t.page(Method::GET, "/api/packages", None).await;
    assert!(o["plugins"].as_array().unwrap().is_empty(), "{o}");
    let kid = o["keys"][0]["key_id"].as_str().unwrap().to_string();
    let (s, b) = t
        .page(Method::DELETE, &format!("/api/packages/keys/{kid}"), None)
        .await;
    assert_eq!(s, 200, "{b}");
    let (_, out) = t.cli(&["plugin", "list"]);
    assert!(!out.contains(&kid), "{out}");
    let (ok, out) = t.cli(&["plugin", "key", "delete", &kid]);
    assert!(!ok && out.contains("no such key"), "{out}");
}

#[tokio::test]
async fn optional_programs_are_the_same_on_both_sides() {
    let t = Both::new().await;
    let (s, o) = t.page(Method::GET, "/api/packages", None).await;
    assert_eq!(s, 200, "{o}");
    let (ok, out) = t.cli(&["packages", "list"]);
    assert!(ok, "{out}");
    for c in o["components"].as_array().unwrap() {
        assert!(out.contains(c["id"].as_str().unwrap()), "{out}");
    }
    let (ok, js) = t.cli(&["packages", "list", "-o", "json"]);
    assert!(ok, "{js}");
    let j: serde_json::Value = serde_json::from_str(&js).unwrap();
    assert_eq!(j["components"], o["components"]);
    // a program that does not exist: the same refusal
    let (s, bad) = t
        .page(
            Method::POST,
            "/api/packages/components/nosuch/install",
            None,
        )
        .await;
    let (ok, out) = t.cli(&["packages", "install", "nosuch"]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page ({s}) says {bad}, command says {out}"
    );
    // a job that does not exist
    let (_, none) = t.page(Method::GET, "/api/packages/jobs/999", None).await;
    let (ok, out) = t.cli(&["packages", "job", "show", "999"]);
    assert!(!ok && out.contains(&Both::said(&none)), "{none} / {out}");
    let (ok, out) = t.cli(&["packages", "job", "log", "999"]);
    assert!(!ok && out.contains(&Both::said(&none)), "{none} / {out}");
}
