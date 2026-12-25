//! A save or restore that failed only because the configuration store was busy answers 503 with
//! Retry-After and a sentence a person understands (not a bare 500 with SQLite's jargon). The
//! failures in the netlab runs on a loaded runner were exactly these two texts.

use super::store_busy_reply;
use axum::{
    body::to_bytes,
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use serde_json::{json, Value};

async fn through(status: StatusCode, body: Value) -> (StatusCode, Option<String>, Value) {
    let res = store_busy_reply((status, Json(body)).into_response()).await;
    let st = res.status();
    let retry = res
        .headers()
        .get(header::RETRY_AFTER)
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (
        st,
        retry,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn a_locked_settings_save_is_503_with_retry_after_and_plain_words() {
    // lane-t-guest.sh "router_ports off: 500"
    let raw = "Configuration error: read gateways: error returned from database: (code: 5) database is locked";
    let (st, retry, v) = through(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": raw })).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(retry.as_deref(), Some("5"));
    assert_eq!(v["code"], "store_busy");
    let text = v["error"].as_str().unwrap();
    assert!(
        !text.contains("code: 5") && !text.contains("database is locked"),
        "{text}"
    );
    assert!(
        text.contains("busy") && text.contains("try again"),
        "{text}"
    );
}

#[tokio::test]
async fn an_undone_restore_for_a_busy_store_says_so() {
    // failure-restore-effect.sh: 409 "restore of generation 3 was undone because ..."
    let raw = "restore of generation 3 was undone because it could not be applied: routes: Configuration error: read gateways: error returned from database: (code: 5) database is locked";
    let (st, _, v) = through(StatusCode::CONFLICT, json!({ "error": raw })).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let text = v["error"].as_str().unwrap();
    assert!(
        text.starts_with("restore of generation 3 was undone"),
        "{text}"
    );
    assert!(!text.contains("(code: 5)"), "{text}");
}

#[tokio::test]
async fn other_failures_are_left_alone() {
    let (st, retry, v) =
        through(StatusCode::CONFLICT, json!({ "error": "role move -> 409" })).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(retry.is_none());
    assert_eq!(v["error"], "role move -> 409");
    let (st, _, _) = through(StatusCode::OK, json!({ "ok": true })).await;
    assert_eq!(st, StatusCode::OK);
}
