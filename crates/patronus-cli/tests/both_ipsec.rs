//! IPsec tunnels and IKEv2 remote access are on the page AND on the command line (part 4, slice 3): each is
//! changed on one side and read on the other, and a refusal says the same words on both. The change is applied
//! for real (swanctl is a stand-in that accepts), so it only runs in a container, like `tests/truthful.rs`.
#![cfg(all(feature = "web", feature = "vpn-ipsec"))]

mod common;
use axum::http::Method;
use common::Both;
use serde_json::{json, Value};

/// Programs the applier calls that a build container does not have: `swanctl` (load the configuration into
/// charon) and `systemctl` or an init script (stop charon when no tunnel is left). Stand-ins that accept every call, put in place
/// only where the real one is missing, and removed again at the end. The two tests share them and the
/// `/etc/swanctl` file, so they run one after the other.
struct FakeTools(
    Vec<&'static str>,
    #[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>,
);

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl FakeTools {
    async fn new() -> Self {
        let guard = ONE_AT_A_TIME.lock().await;
        let mut made = Vec::new();
        for path in [
            "/usr/sbin/swanctl",
            "/usr/bin/systemctl",
            "/etc/init.d/strongswan",
        ] {
            let p = std::path::Path::new(path);
            if !p.exists() {
                std::fs::write(p, "#!/bin/sh\nexit 0\n").unwrap();
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
                made.push(path);
            }
        }
        Self(made, guard)
    }
}

impl Drop for FakeTools {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn names(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn tunnels_are_the_same_on_both_sides() {
    if !common::can_change_the_firewall() || !nix_root() {
        eprintln!("skipped: applies for real; runs as root in a container that may change the firewall (or PATRONUS_TRUTHFUL_HOST_OK=1)");
        return;
    }
    let _tools = FakeTools::new().await;
    let t = Both::new().await;
    let (ok, out) = t.cli(&[
        "ipsec",
        "connection",
        "add",
        "branch",
        "--remote",
        "203.0.113.9",
        "--local-ts",
        "192.168.1.0/24",
        "--remote-ts",
        "10.5.0.0/16",
    ]);
    assert!(
        ok && out.contains("IPsec tunnel added") && out.contains("Shared key, shown once:"),
        "{out}"
    );
    let (s, all) = t.page(Method::GET, "/api/vpn", None).await;
    assert_eq!(s, 200, "{all}");
    assert_eq!(names(&all["ipsec"]), ["branch"], "{all}");
    assert_eq!(all["ipsec"][0]["remote_address"], "203.0.113.9");
    assert!(
        !all.to_string().contains("generated"),
        "the key is not listed"
    );
    // added on the page, listed by the command
    let (s, b) = t
        .page(Method::POST, "/api/vpn/ipsec/connections", Some(json!({"name": "hq", "remote_address": "198.51.100.7", "local_ts": "192.168.1.0/24", "remote_ts": "10.9.0.0/16"})))
        .await;
    assert_eq!(s, 201, "{b}");
    assert!(b["generated_psk"].as_str().is_some_and(|k| !k.is_empty()));
    let (_, out) = t.cli(&["ipsec", "connection", "list"]);
    assert!(
        out.contains("branch") && out.contains("hq") && out.contains("198.51.100.7"),
        "{out}"
    );
    assert!(!out.contains(b["generated_psk"].as_str().unwrap()), "{out}");
    // the same check, the same words
    let (s, bad) = t
        .page(
            Method::POST,
            "/api/vpn/ipsec/connections",
            Some(json!({"name": "bad name!", "remote_address": "198.51.100.8"})),
        )
        .await;
    assert_eq!(s, 400);
    let (ok, out) = t.cli(&[
        "ipsec",
        "connection",
        "add",
        "bad name!",
        "--remote",
        "198.51.100.8",
    ]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page says {bad}, command says {out}"
    );
    // changed on one side, seen on the other
    let (ok, out) = t.cli(&[
        "ipsec",
        "connection",
        "edit",
        "branch",
        "--disable",
        "--remote",
        "203.0.113.10",
    ]);
    assert!(ok, "{out}");
    let (_, all) = t.page(Method::GET, "/api/vpn", None).await;
    let branch = all["ipsec"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "branch")
        .unwrap()
        .clone();
    assert_eq!(branch["enabled"], false);
    assert_eq!(branch["remote_address"], "203.0.113.10");
    let id = branch["id"].as_i64().unwrap();
    let (s, _) = t
        .page(
            Method::PUT,
            &format!("/api/vpn/ipsec/connections/{id}"),
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(s, 200);
    let (ok, out) = t.cli(&["ipsec", "connection", "list", "-o", "json"]);
    assert!(ok && out.contains("\"enabled\": true"), "{out}");
    // deleted on either side; a missing one says the same
    let hq = b["id"].as_i64().unwrap();
    let (s, _) = t
        .page(
            Method::DELETE,
            &format!("/api/vpn/ipsec/connections/{hq}"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    let (ok, out) = t.cli(&["ipsec", "connection", "delete", "branch"]);
    assert!(ok, "{out}");
    let (_, all) = t.page(Method::GET, "/api/vpn", None).await;
    assert!(all["ipsec"].as_array().unwrap().is_empty(), "{all}");
    let (s, none) = t
        .page(Method::DELETE, "/api/vpn/ipsec/connections/99", None)
        .await;
    assert_eq!(s, 404);
    let (ok, out) = t.cli(&["ipsec", "connection", "delete", "99"]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
}

#[tokio::test]
async fn remote_access_is_the_same_on_both_sides() {
    if !common::can_change_the_firewall() || !nix_root() {
        eprintln!("skipped: applies for real; runs as root in a container that may change the firewall (or PATRONUS_TRUTHFUL_HOST_OK=1)");
        return;
    }
    let _tools = FakeTools::new().await;
    let t = Both::new().await;
    let (ok, out) = t.cli(&[
        "ipsec",
        "roadwarrior",
        "profile",
        "add",
        "staff",
        "--server-id",
        "vpn.example.net",
        "--pool",
        "10.20.0.0/24",
        "--local-ts",
        "192.168.1.0/24",
    ]);
    assert!(ok && out.contains("Remote access profile added"), "{out}");
    let (s, rw) = t
        .page(Method::GET, "/api/vpn/ipsec/roadwarrior", None)
        .await;
    assert_eq!(s, 200, "{rw}");
    assert_eq!(rw["profiles"][0]["profile"]["name"], "staff");
    let pid = rw["profiles"][0]["profile"]["id"].as_i64().unwrap();
    // a user made by the command, with a password shown once; another made on the page
    let (ok, out) = t.cli(&[
        "ipsec",
        "roadwarrior",
        "user",
        "add",
        &pid.to_string(),
        "alice",
    ]);
    assert!(ok && out.contains("Password, shown once:"), "{out}");
    let (s, b) = t
        .page(
            Method::POST,
            &format!("/api/vpn/ipsec/roadwarrior/profiles/{pid}/users"),
            Some(json!({"username": "bob"})),
        )
        .await;
    assert_eq!(s, 201, "{b}");
    let (_, out) = t.cli(&["ipsec", "roadwarrior", "list"]);
    assert!(
        out.contains("staff") && out.contains("alice") && out.contains("bob"),
        "{out}"
    );
    assert!(
        !out.contains(b["generated_password"].as_str().unwrap()),
        "{out}"
    );
    let (_, rw) = t
        .page(Method::GET, "/api/vpn/ipsec/roadwarrior", None)
        .await;
    let alice = rw["profiles"][0]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "alice")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    // the authority and a setup file: the same bytes / the same kind of file
    let dir = t.dir.path();
    let ca = dir.join("ca.pem");
    let (ok, out) = t.cli(&["ipsec", "roadwarrior", "ca", "--out", ca.to_str().unwrap()]);
    assert!(ok, "{out}");
    let (s, page_ca) = t
        .page(Method::GET, "/api/vpn/ipsec/roadwarrior/ca", None)
        .await;
    assert_eq!(s, 200);
    assert_eq!(
        std::fs::read_to_string(&ca).unwrap(),
        page_ca.as_str().unwrap()
    );
    let file = dir.join("alice.sswan");
    let (ok, out) = t.cli(&[
        "ipsec",
        "roadwarrior",
        "export",
        &alice.to_string(),
        "sswan",
        "--out",
        file.to_str().unwrap(),
    ]);
    assert!(ok, "{out}");
    let (s, page_file) = t
        .page(
            Method::GET,
            &format!("/api/vpn/ipsec/roadwarrior/export/{alice}/sswan"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    let (mine, theirs): (Value, Value) = (
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap(),
        page_file,
    );
    assert_eq!(mine["name"], theirs["name"], "{mine} / {theirs}");
    assert_eq!(mine["remote"], theirs["remote"]);
    // the same refusals
    let (s, bad) = t
        .page(
            Method::GET,
            &format!("/api/vpn/ipsec/roadwarrior/export/{alice}/nosuchformat"),
            None,
        )
        .await;
    assert_eq!(s, 400);
    let (ok, out) = t.cli(&[
        "ipsec",
        "roadwarrior",
        "export",
        &alice.to_string(),
        "ps1",
        "--out",
        dir.join("x.ps1").to_str().unwrap(),
    ]);
    assert!(ok, "{out}");
    let (s, none) = t
        .page(
            Method::GET,
            "/api/vpn/ipsec/roadwarrior/export/99/sswan",
            None,
        )
        .await;
    assert_eq!(s, 404);
    let (ok, out) = t.cli(&[
        "ipsec",
        "roadwarrior",
        "export",
        "99",
        "sswan",
        "--out",
        dir.join("y").to_str().unwrap(),
    ]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
    let _ = bad;
    // deleted on one side, gone on the other
    let (ok, out) = t.cli(&["ipsec", "roadwarrior", "user", "delete", &alice.to_string()]);
    assert!(ok, "{out}");
    let bob = b["id"].as_i64().unwrap();
    let (s, _) = t
        .page(
            Method::DELETE,
            &format!("/api/vpn/ipsec/roadwarrior/users/{bob}"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    let (s, none) = t
        .page(Method::DELETE, "/api/vpn/ipsec/roadwarrior/users/99", None)
        .await;
    assert_eq!(s, 404);
    let (ok, out) = t.cli(&["ipsec", "roadwarrior", "user", "delete", "99"]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
    let (s, _) = t
        .page(
            Method::DELETE,
            &format!("/api/vpn/ipsec/roadwarrior/profiles/{pid}"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    let (_, out) = t.cli(&["ipsec", "roadwarrior", "list"]);
    assert!(out.contains("No remote access profile"), "{out}");
    let (ok, out) = t.cli(&[
        "ipsec",
        "roadwarrior",
        "profile",
        "delete",
        &pid.to_string(),
    ]);
    let (s, none) = t
        .page(
            Method::DELETE,
            &format!("/api/vpn/ipsec/roadwarrior/profiles/{pid}"),
            None,
        )
        .await;
    assert_eq!(s, 404);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
}

fn nix_root() -> bool {
    // SAFETY: geteuid has no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}
