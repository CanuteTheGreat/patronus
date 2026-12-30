//! The route table of `build_router`, pinned: every registered path with the methods it
//! answers (and the fallbacks) is compared with `tests/golden/route-table.txt`.
//!
//! Registering a route or an area must not change this file unless the route itself is
//! new or changed; regenerate with
//! `UPDATE_GOLDEN=1 cargo test -p patronus-web --lib route_table`.
//! (The middleware order is the `.layer(..)` chain in `build_router`, which registration
//! does not touch; `auth_gate_tests` exercise it end to end.)

use axum::Router;

const METHODS: [&str; 9] = [
    "get", "head", "delete", "options", "patch", "post", "put", "trace", "connect",
];

/// One line per `(path, methods)` from the router's `Debug` output (axum 0.7 has no
/// public route listing), sorted; the fallback routers are listed after a marker line.
fn table(router: &Router) -> String {
    let dump = format!("{router:#?}");
    let lines: Vec<&str> = dump.lines().map(str::trim).collect();
    let mut sections: Vec<(&'static str, Vec<String>)> = Vec::new();
    let mut section = "";
    let mut endpoints: std::collections::HashMap<u32, String> = Default::default();
    let mut paths: Vec<(u32, String)> = Vec::new();
    let mut i = 0;
    let flush = |section: &str,
                 endpoints: &mut std::collections::HashMap<u32, String>,
                 paths: &mut Vec<(u32, String)>,
                 sections: &mut Vec<(&'static str, Vec<String>)>| {
        let name: &'static str = match section {
            "path_router: PathRouter {" => "routes",
            "fallback_router: PathRouter {" => "fallback routes",
            _ => return,
        };
        let mut rows: Vec<String> = paths
            .drain(..)
            .map(|(id, p)| format!("{p}\t{}", endpoints.get(&id).cloned().unwrap_or_default()))
            .collect();
        rows.sort();
        endpoints.clear();
        sections.push((name, rows));
    };
    while i < lines.len() {
        let l = lines[i];
        if l == "path_router: PathRouter {" || l == "fallback_router: PathRouter {" {
            flush(section, &mut endpoints, &mut paths, &mut sections);
            section = l;
        } else if l == "RouteId(" {
            let id: u32 = lines[i + 1].trim_end_matches(',').parse().unwrap();
            let after = lines[i + 2]; // `): MethodRouter(` / `): Route(` / `): "/path",`
            if let Some(p) = after.strip_prefix("): \"") {
                paths.push((id, p.trim_end_matches("\",").to_string()));
            } else if after.starts_with("): MethodRouter(") {
                let mut ms = Vec::new();
                let mut j = i + 3;
                while !lines[j].starts_with("fallback:") {
                    for m in METHODS {
                        if let Some(v) = lines[j].strip_prefix(&format!("{m}: ")) {
                            if v != "None," {
                                ms.push(m.to_uppercase());
                            }
                        }
                    }
                    j += 1;
                }
                endpoints.insert(id, ms.join(","));
            } else {
                endpoints.insert(id, "service".to_string());
            }
        }
        i += 1;
    }
    flush(section, &mut endpoints, &mut paths, &mut sections);
    let mut out = String::new();
    for (name, rows) in sections {
        out.push_str(&format!("# {name}\n"));
        for r in rows {
            out.push_str(&r);
            out.push('\n');
        }
    }
    for l in lines
        .iter()
        .filter(|l| l.starts_with("default_fallback:") || l.starts_with("catch_all_fallback:"))
    {
        out.push_str(&format!("{l}\n"));
    }
    out
}

// The route set depends on these features; with fewer of them the table is smaller.
#[cfg(all(
    feature = "certs",
    feature = "dhcp",
    feature = "dns",
    feature = "guest",
    feature = "ha",
    feature = "intrusion-detection",
    feature = "ipsec",
    feature = "ldap",
    feature = "ntp",
    feature = "openvpn",
    feature = "plugins",
    feature = "qos",
    feature = "segmentation",
    feature = "totp",
    feature = "ui-v2",
    feature = "wifi-ap",
    feature = "wifi-client",
    feature = "wireguard"
))]
#[tokio::test]
async fn route_table_is_unchanged() {
    let dir = std::env::temp_dir().join(format!("patronus-web-routes-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_store = std::sync::Arc::new(
        patronus_config::ConfigStore::open(dir.join("config.db"))
            .await
            .unwrap(),
    );
    let state = crate::AppState::new(
        config_store,
        std::sync::Arc::new(crate::state::firewall::NoopApplier),
    )
    .await
    .unwrap();
    let ws = std::sync::Arc::new(crate::WsBroadcaster::new());
    let got = table(&super::build_router(state, ws));
    assert!(
        got.lines().count() > 100,
        "route listing parse broke:\n{got}"
    );
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/route-table.txt");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(path).unwrap();
    assert!(
        got == want,
        "the route table changed; if intended run with UPDATE_GOLDEN=1\n--- got ---\n{got}"
    );
}

/// The privilege area (RBAC group area) of every route of the pinned route table, one line
/// `path<TAB>area` (`-` = no group restriction). The CLI/web sync check (ci/feature-sync.py)
/// reads this file for the `privilege` field of each feature, so the privilege has one source:
/// `rbac::area_for_path`. Regenerate with `UPDATE_GOLDEN=1 cargo test -p patronus-web --lib route_areas`
/// (it reads the golden route table, so it needs no router and no feature flags).
#[test]
fn route_areas_are_unchanged() {
    let table = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/route-table.txt"
    ))
    .unwrap();
    let mut got = String::new();
    let mut in_routes = false;
    for line in table.lines() {
        if let Some(section) = line.strip_prefix("# ") {
            in_routes = section == "routes";
        } else if in_routes {
            let path = line.split('\t').next().unwrap();
            if path.starts_with("/api") {
                got.push_str(&format!(
                    "{path}\t{}\n",
                    crate::rbac::area_for_path(path).unwrap_or("-")
                ));
            }
        }
    }
    assert!(got.lines().count() > 100, "route-table.txt parse broke");
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/route-areas.txt");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(path).unwrap();
    assert!(
        got == want,
        "the privilege area of a route changed; if intended run with UPDATE_GOLDEN=1\n--- got ---\n{got}"
    );
}
