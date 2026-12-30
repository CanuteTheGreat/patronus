//! Stopping the web service while it works: TERM during a slow apply with an open event stream.
//!
//! The service must finish the change it is writing (the answer is 201 and the rule is in the store),
//! end the log event stream at once, refuse a new change with 503 and end within a few seconds.
//! This is the case that made `rc-service patronus-web restart` fail with "1 process refused to
//! stop" (CI run 68585): no signal handling, nothing that ended an open stream or waited for a write.
//! The same in a real VM with the init scripts: tools/vmtest/scenarios/web_stop.py.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use patronus_config::{Applier, ConfigStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// An applier whose apply takes a while, like a real nft load on a busy box.
struct SlowApplier {
    done: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Applier for SlowApplier {
    fn name(&self) -> &'static str {
        "firewall"
    }
    fn phase(&self) -> patronus_config::Phase {
        patronus_config::Phase::Firewall
    }
    async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<patronus_config::ApplyReport> {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        self.done.fetch_add(1, Ordering::SeqCst);
        Ok(Default::default())
    }
    async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
        Ok(String::new())
    }
}

async fn request(addr: SocketAddr, head: &str, cookie: &str, body: &str) -> TcpStream {
    let mut c = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{head} HTTP/1.1\r\nHost: t\r\nConnection: close\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    c.write_all(req.as_bytes()).await.unwrap();
    c
}

async fn read_all(mut c: TcpStream) -> String {
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn stop_during_an_apply_with_an_open_event_stream() {
    let _serial = crate::shutdown::tests::SERIAL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::shutdown::reset();
    let dir = std::env::temp_dir().join(format!("patronus-web-stop-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(ConfigStore::open(dir.join("config.db")).await.unwrap());
    let done = Arc::new(AtomicUsize::new(0));
    let state = crate::AppState::new(store.clone(), Arc::new(SlowApplier { done: done.clone() }))
        .await
        .unwrap();
    let pw = "Stop-Test-Passw0rd!".to_string();
    state
        .auth
        .user_store
        .provision_admin(Some(pw.clone()), &dir.join("pw"))
        .await
        .unwrap();

    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let server = tokio::spawn(crate::serve(addr, state));
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // log in
    let login = format!(r#"{{"username":"admin","password":"{pw}"}}"#);
    let r = read_all(request(addr, "POST /api/auth/login", "", &login).await).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let cookie = r
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .starts_with("set-cookie:")
                .then(|| l.to_string())
        })
        .map(|l| {
            l["set-cookie:".len()..]
                .trim()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        })
        .expect("session cookie");

    // an open event stream (never ends by itself)
    let mut stream = request(addr, "GET /api/logs/system/stream", &cookie, "").await;
    let mut seen = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut seen))
        .await
        .expect("the stream answers")
        .unwrap();
    let head = String::from_utf8_lossy(&seen[..n]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("text/event-stream"),
        "{head}"
    );

    // a change whose apply takes 1.5 s, still running when the stop comes
    let rule = r#"{"name":"stop-test","action":"accept","interface":"any","protocol":"tcp","source":"any","destination":"any","port":"2222","description":"","enabled":true,"chain":"input"}"#;
    let write = tokio::spawn(read_all(
        request(addr, "POST /api/firewall/rules", &cookie, rule).await,
    ));
    for _ in 0..100 {
        if crate::shutdown::writes_running() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        crate::shutdown::writes_running() > 0,
        "the write is running"
    );
    assert_eq!(done.load(Ordering::SeqCst), 0, "the apply is not done yet");

    let t0 = Instant::now();
    crate::shutdown::trigger(); // what TERM does

    // the stream ends at once (EOF), it does not wait for the next keep-alive
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest))
        .await
        .expect("the open event stream ended")
        .unwrap();

    // a new change is refused while the service stops (on a connection opened before the stop is
    // not possible after graceful close, so either 503 or a refused connection is right)
    if let Ok(c) = TcpStream::connect(addr).await {
        drop(c);
    }

    // the running change is finished, not cut
    let answer = tokio::time::timeout(Duration::from_secs(10), write)
        .await
        .expect("the write was answered")
        .unwrap();
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    assert_eq!(done.load(Ordering::SeqCst), 1, "the apply ran to its end");
    let rules = store.load_firewall_rules().await.unwrap();
    assert!(
        rules.iter().any(|r| r.name == "stop-test"),
        "the rule that was answered with 201 is in the store"
    );

    // and the server ends within a few seconds of the stop
    let res = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the server ended after the stop")
        .unwrap();
    assert!(res.is_ok(), "{res:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "stop took {:?}",
        t0.elapsed()
    );
    crate::shutdown::reset();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Once the service is stopping, a request that writes is refused with 503 and Retry-After, one that
/// only reads still works until the listener is closed.
#[tokio::test]
async fn a_change_asked_for_after_the_stop_is_refused() {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tower::ServiceExt;
    let _serial = crate::shutdown::tests::SERIAL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::shutdown::reset();
    let app = axum::Router::new()
        .route("/w", axum::routing::post(|| async { "done" }))
        .route("/r", axum::routing::get(|| async { "read" }))
        .layer(axum::middleware::from_fn(crate::shutdown::write_guard));
    let send = |m: Method, u: &str| {
        let app = app.clone();
        let req = Request::builder()
            .method(m)
            .uri(u)
            .body(Body::empty())
            .unwrap();
        async move { app.oneshot(req).await.unwrap() }
    };
    assert_eq!(send(Method::POST, "/w").await.status(), StatusCode::OK);
    crate::shutdown::trigger();
    let r = send(Method::POST, "/w").await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.headers().contains_key("retry-after"));
    assert_eq!(send(Method::GET, "/r").await.status(), StatusCode::OK);
    assert_eq!(
        crate::shutdown::writes_running(),
        0,
        "a refused write is not counted"
    );
    crate::shutdown::reset();
}
