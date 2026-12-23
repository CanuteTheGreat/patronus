//! A request that fails because an optional program is missing answers 424 with an
//! install offer, never a bare 500 (the UI turns it into a one-click install).

use super::missing_program_reply;
use axum::{
    body::to_bytes,
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use serde_json::{json, Value};

async fn through(status: StatusCode, body: Value) -> (StatusCode, Value) {
    let res = (status, Json(body)).into_response();
    let res = missing_program_reply(res).await;
    let st = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn tagged_500_becomes_424_with_install_offer() {
    let msg = patronus_core::Error::missing_program(
        "keepalived",
        "high availability needs keepalived but it is not installed",
    )
    .to_string();
    let (st, v) = through(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })).await;
    assert_eq!(st, StatusCode::FAILED_DEPENDENCY);
    assert_eq!(v["code"], "missing_program");
    assert_eq!(v["component"], "keepalived");
    assert!(v["title"].as_str().unwrap().contains("keepalived"));
    assert!(
        !v["error"].as_str().unwrap().contains("missing-program"),
        "the tag must not reach the user: {v}"
    );
    // on a non-Portage host (CI) the offer is withheld and says so
    if patronus_network::packages::emerge_path().is_none() {
        assert_eq!(v["installable"], false);
        assert!(v["install"].is_null());
    } else {
        assert_eq!(
            v["install"]["url"],
            "/api/packages/components/keepalived/install"
        );
    }
}

#[tokio::test]
async fn tagged_501_and_wrapped_messages_are_found_too() {
    let (st, v) = through(
        StatusCode::NOT_IMPLEMENTED,
        json!({ "error": "apply failed: Service error: [missing-program:strongswan] IPsec needs strongSwan" }),
    )
    .await;
    assert_eq!(st, StatusCode::FAILED_DEPENDENCY);
    assert_eq!(v["component"], "strongswan");
    assert!(v["error"]
        .as_str()
        .unwrap()
        .starts_with("apply failed: Service error: IPsec needs"));
}

#[tokio::test]
async fn other_errors_and_unknown_components_pass_through() {
    let (st, v) = through(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "error": "disk full" }),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("disk full"))
    );
    let (st, _) = through(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "error": "[missing-program:nonesuch] x" }),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    let (st, _) = through(
        StatusCode::OK,
        json!({ "error": "[missing-program:keepalived] x" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // not JSON: untouched
    let res = (StatusCode::INTERNAL_SERVER_ERROR, "plain").into_response();
    let res = missing_program_reply(res).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(res.headers().get(header::CONTENT_TYPE).is_some());
}

#[test]
fn the_command_line_hint_is_dropped_from_the_offer_text() {
    use super::strip_install_hint as strip;
    assert_eq!(
        strip("the web proxy needs squid, which is not installed (emerge net-proxy/squid, USE=web-proxy)"),
        "the web proxy needs squid, which is not installed"
    );
    assert_eq!(
        strip("DNS resolver mode needs Unbound but it is not installed (emerge net-dns/unbound, USE=unbound) - or switch DNS to forwarder mode"),
        "DNS resolver mode needs Unbound but it is not installed - or switch DNS to forwarder mode"
    );
    assert_eq!(strip("kea (emerge net-misc/kea (USE=kea)) x"), "kea x");
    assert_eq!(strip("no hint here"), "no hint here");
}
