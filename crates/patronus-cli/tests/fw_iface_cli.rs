//! The `patronus firewall rule|nat` and `patronus interface` commands, run as the real binary
//! against a fresh store: what they print, what they refuse, and the exit codes (0 ok, 1 failure,
//! 2 usage). The commands that change the system are proven by tests/truthful.rs and by the unit
//! tests next to the code (with a fake firewall applier).

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_patronus-cli");

fn run(db: &std::path::Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .arg("--db")
        .arg(db)
        .args(args)
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "warn")
        .env_remove("SSH_CONNECTION")
        .output()
        .expect("run patronus-cli")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn lists_on_a_fresh_store_and_json_is_valid() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("c.db");
    for (path, empty) in [
        (&["firewall", "rule", "list"][..], "No firewall rules"),
        (&["firewall", "nat", "list"][..], "No port forwards"),
    ] {
        let o = run(&db, path);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        assert!(text(&o.stdout).contains(empty), "{}", text(&o.stdout));
        let mut j = path.to_vec();
        j.extend(["-o", "json"]);
        let o = run(&db, &j);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v, serde_json::json!([]));
    }
    let o = run(
        &db,
        &["firewall", "nat", "outbound", "show", "--output", "json"],
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(
        v["mode"].is_string() && v["automatic_interfaces"].is_array(),
        "{v}"
    );
}

#[test]
fn a_command_without_its_arguments_shows_help_and_exits_2() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("c.db");
    for args in [
        &["firewall", "rule", "add"][..],
        &["firewall", "rule", "delete"][..],
        &["firewall", "rule", "move", "3"][..],
        &["firewall", "nat", "add"][..],
        &["firewall", "nat", "outbound", "set"][..],
        &["interface", "set"][..],
        &["interface", "up"][..],
        &["firewall", "rule"][..],
        &["interface"][..],
    ] {
        let o = run(&db, args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o.stderr));
        let all = format!("{}{}", text(&o.stdout), text(&o.stderr));
        assert!(
            all.contains("Usage") || all.contains("missing"),
            "{args:?}: {all}"
        );
    }
}

#[test]
fn a_bad_value_lists_the_allowed_ones() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("c.db");
    for (args, allowed) in [
        (
            &[
                "firewall", "rule", "add", "--name", "x", "--action", "maybe",
            ][..],
            "accept, drop, reject",
        ),
        (
            &[
                "firewall", "rule", "add", "--name", "x", "--action", "drop", "--chain", "sideways",
            ][..],
            "input, forward, output",
        ),
        (
            &["firewall", "rule", "move", "1", "sideways"][..],
            "up, down, top, bottom",
        ),
        (
            &["firewall", "nat", "outbound", "set", "sometimes"][..],
            "automatic, hybrid, manual, disabled",
        ),
        (
            &["interface", "set", "eth0", "--ipv4-mode", "magic"][..],
            "unmanaged, none, static, dhcp",
        ),
        (
            &["firewall", "rule", "list", "-o", "xml"][..],
            "table, json",
        ),
    ] {
        let o = run(&db, args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o.stderr));
        assert!(
            text(&o.stderr).contains(allowed),
            "{args:?}: {}",
            text(&o.stderr)
        );
    }
}

#[test]
fn an_unknown_id_fails_with_exit_1_and_says_where_to_look() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("c.db");
    for (args, hint) in [
        (
            &["firewall", "rule", "delete", "42"][..],
            "patronus firewall rule list",
        ),
        (
            &["firewall", "rule", "edit", "42", "--port", "80"][..],
            "patronus firewall rule list",
        ),
        (
            &["firewall", "rule", "move", "42", "top"][..],
            "patronus firewall rule list",
        ),
        (
            &["firewall", "nat", "delete", "42"][..],
            "patronus firewall nat list",
        ),
        (
            &["interface", "up", "nosuchnic0"][..],
            "patronus interface list",
        ),
    ] {
        let o = run(&db, args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o.stderr));
        assert!(
            text(&o.stderr).contains(hint),
            "{args:?}: {}",
            text(&o.stderr)
        );
        assert!(text(&o.stdout).is_empty(), "{args:?}: {}", text(&o.stdout));
    }
}

#[test]
fn a_rule_the_firewall_refuses_is_not_stored() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("c.db");
    let o = run(
        &db,
        &[
            "firewall", "rule", "add", "--name", "x", "--action", "drop", "--port", "80",
        ],
    );
    // a port needs a protocol: refused before anything is stored
    assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("port needs protocol"),
        "{}",
        text(&o.stderr)
    );
    let o = run(&db, &["firewall", "rule", "list", "-o", "json"]);
    assert_eq!(text(&o.stdout).trim(), "[]");
}

#[test]
fn the_firewall_help_names_what_it_does() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("c.db");
    let o = run(&db, &["firewall", "--help"]);
    let t = text(&o.stdout);
    for word in ["apply", "flush", "rule", "nat"] {
        assert!(t.contains(word), "{t}");
    }
    assert!(!t.contains("Manage"), "{t}");
}
