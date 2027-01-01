//! HA virtual IPs, maintenance and self-test, the kernel routing table, Wi-Fi uplinks and the refresh of the
//! firewall lists are on the page AND on the command line (part 4, slice 5): each is read or changed on one side
//! and seen on the other, and a refusal says the same words on both.
#![cfg(feature = "web")]

mod common;
use axum::http::Method;
use common::Both;
use serde_json::json;

#[cfg(feature = "ha")]
#[tokio::test]
async fn virtual_ips_are_the_same_on_both_sides() {
    let t = Both::new().await;
    // refused on the page, refused on the command line, in the same words
    let (s, bad) = t
        .page(
            Method::POST,
            "/api/ha/vips",
            Some(json!({"name": "gw", "interface": "@lan", "address": "not-an-address"})),
        )
        .await;
    assert_eq!(s, 400, "{bad}");
    let (ok, out) = t.cli(&[
        "ha",
        "vip",
        "add",
        "--name",
        "gw",
        "--interface",
        "@lan",
        "--address",
        "not-an-address",
    ]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page says {bad}, command says {out}"
    );
    // added on the page, listed by the command
    let (s, b) = t
        .page(
            Method::POST,
            "/api/ha/vips",
            Some(json!({"name": "gw", "interface": "@lan", "address": "192.0.2.1/24"})),
        )
        .await;
    assert_eq!(s, 201, "{b}");
    let (ok, out) = t.cli(&["ha", "vip", "list"]);
    assert!(
        ok && out.contains("gw") && out.contains("192.0.2.1/24"),
        "{out}"
    );
    // changed by the command (only what is given), seen on the page
    let id = b["id"].as_i64().unwrap().to_string();
    let (ok, out) = t.cli(&["ha", "vip", "edit", "--id", &id, "--vrid", "52"]);
    if ok {
        let (_, o) = t.page(Method::GET, "/api/ha", None).await;
        assert_eq!(o["vips"][0]["vrid"], 52, "{o}");
        assert_eq!(o["vips"][0]["address"], "192.0.2.1/24");
    } else {
        // the command applies for real: where the firewall cannot be loaded it says so and the page-side data stays
        assert!(out.contains("firewall"), "{out}");
    }
    // the same refusal for one that does not exist
    let (s, none) = t.page(Method::DELETE, "/api/ha/vips/99", None).await;
    assert_eq!(s, 404, "{none}");
    let (ok, out) = t.cli(&["ha", "vip", "delete", "99"]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
    // maintenance: this pair has no peer, both refuse for the same reason
    let (s, m) = t
        .page(
            Method::POST,
            "/api/ha/maintenance",
            Some(json!({"enabled": true})),
        )
        .await;
    assert!(s >= 400, "{m}");
    let (ok, out) = t.cli(&["ha", "maintenance", "on"]);
    assert!(
        !ok && out.contains(&Both::said(&m)),
        "page says {m}, command says {out}"
    );
    // the self-test: run by the command, shown by the page
    let (ok, out) = t.cli(&["ha", "selftest", "run", "-o", "json"]);
    assert!(ok, "{out}");
    let run: serde_json::Value = serde_json::from_str(&out).unwrap();
    let (s, rep) = t.page(Method::GET, "/api/ha/sync/selftest", None).await;
    assert_eq!(s, 200, "{rep}");
    let (ok, shown) = t.cli(&["ha", "selftest", "show", "-o", "json"]);
    assert!(ok, "{shown}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&shown).unwrap(),
        rep
    );
    assert!(
        rep.to_string().contains(&run["ts"].to_string()),
        "{rep} does not hold the run {run}"
    );
}

#[tokio::test]
async fn the_routing_table_and_list_refresh_are_the_same_on_both_sides() {
    let t = Both::new().await;
    let (s, page) = t.page(Method::GET, "/api/network/routes", None).await;
    let (ok, out) = t.cli(&["route", "table", "-o", "json"]);
    if s == 200 {
        assert!(ok, "{out}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&out).unwrap(),
            page
        );
    } else {
        assert!(
            !ok && out.contains(&Both::said(&page)),
            "page says {page}, command says {out}"
        );
    }
    // no list comes from a URL: both have nothing to do
    let (s, r) = t
        .page(
            Method::POST,
            "/api/firewall/aliases/refresh",
            Some(json!({})),
        )
        .await;
    assert_eq!(s, 200, "{r}");
    assert!(r["results"].as_array().unwrap().is_empty());
    let (ok, out) = t.cli(&["firewall", "alias", "refresh"]);
    assert!(ok && out.contains("nothing to refresh"), "{out}");
    let (ok, js) = t.cli(&["firewall", "alias", "refresh", "-o", "json"]);
    assert!(
        ok && serde_json::from_str::<serde_json::Value>(&js).unwrap() == r,
        "{js}"
    );
}

#[cfg(feature = "wifi-client")]
#[tokio::test]
async fn wifi_uplinks_are_the_same_on_both_sides() {
    let t = Both::new().await;
    let (s, page) = t.page(Method::GET, "/api/wifi/uplinks", None).await;
    assert_eq!(s, 200, "{page}");
    let (ok, out) = t.cli(&["wifi", "uplink", "list", "-o", "json"]);
    assert!(ok, "{out}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap(),
        page
    );
    // no passphrase: refused with the same words
    let (s, bad) = t
        .page(
            Method::PUT,
            "/api/wifi/uplinks/wlan9",
            Some(json!({"ssid": "Backup"})),
        )
        .await;
    assert_eq!(s, 400, "{bad}");
    let (ok, out) = t.cli(&["wifi", "uplink", "set", "wlan9", "--ssid", "Backup"]);
    assert!(
        !ok && out.contains(&Both::said(&bad)),
        "page says {bad}, command says {out}"
    );
    // one that does not exist
    let (s, none) = t
        .page(Method::DELETE, "/api/wifi/uplinks/wlan9", None)
        .await;
    assert_eq!(s, 404, "{none}");
    let (ok, out) = t.cli(&["wifi", "uplink", "delete", "wlan9"]);
    assert!(
        !ok && out.contains(&Both::said(&none)),
        "page says {none}, command says {out}"
    );
}
