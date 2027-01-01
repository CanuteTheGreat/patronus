//! `patronus cert ...` tells the notifier what the web page tells it (part 4, 1c): a certificate authority made
//! from a shell reaches the admin's hook, and the command returns only after the hook was tried.
#![cfg(all(feature = "web", feature = "certs"))]

use patronus_config::ConfigStore;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_patronus-cli");

#[tokio::test]
async fn cert_from_the_command_line_reaches_the_hook() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    {
        let st = ConfigStore::open(&db).await.unwrap();
        patronus_web::state::telemetry::save_hook(
            &st,
            "cert-events-test",
            &format!("http://127.0.0.1:{port}/hook"),
            "",
            "",
        )
        .await
        .unwrap();
    }
    let got = std::thread::spawn(move || {
        listener.set_nonblocking(false).expect("blocking listener");
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut buf = vec![0u8; 16384];
        let n = s.read(&mut buf).unwrap_or(0);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        String::from_utf8_lossy(&buf[..n]).to_string()
    });
    let out = Command::new(BIN)
        .args([
            "--db",
            db.to_str().unwrap(),
            "cert",
            "ca-create",
            "EventsCA",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ca-create failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let req = got.join().unwrap();
    assert!(req.starts_with("POST /hook"), "no hook call, got: {req:?}");
    assert!(req.contains("ca_created"), "event kind missing: {req}");
    assert!(req.contains("EventsCA"), "subject missing: {req}");
}
