//! HTTP for ACME and the DNS providers: one trait, the production
//! implementation drives `curl` (the repo's convention, see `ddns.rs`:
//! the request, tokens included, goes to curl on stdin so no secret ever
//! shows in `ps`), tests plug in fakes that record what would be sent.

use async_trait::async_trait;
use patronus_core::{Error, Result};
use serde_json::Value;
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Default)]
pub struct HttpResp {
    pub status: u16,
    /// Header names lower-cased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResp {
    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[async_trait]
pub trait Http: Send + Sync {
    async fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResp>;
}

/// `Name: value` pairs from `&str` tuples.
pub fn hdrs(h: &[(&str, &str)]) -> Vec<(String, String)> {
    h.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn curl_quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Split `curl -i` output into the final response head and body (skips
/// `100 Continue` and proxy `200 Connection established` blocks).
pub fn parse_curl_response(out: &[u8]) -> Result<HttpResp> {
    let mut rest = out;
    loop {
        let end = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| Error::Network("malformed HTTP response".into()))?;
        let head = String::from_utf8_lossy(&rest[..end]).into_owned();
        let body = &rest[end + 4..];
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::Network(format!("bad status line {status_line:?}")))?;
        if (status == 100
            || status == 103
            || (status == 200 && status_line.contains("Connection established")))
            && body.starts_with(b"HTTP/")
        {
            rest = body;
            continue;
        }
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        return Ok(HttpResp {
            status,
            headers,
            body: body.to_vec(),
        });
    }
}

/// `curl`, request on stdin.
#[derive(Debug, Clone, Default)]
pub struct CurlHttp {
    /// Extra CA bundle (a private ACME server such as Pebble).
    pub ca_file: Option<String>,
    pub max_secs: u64,
}

#[async_trait]
impl Http for CurlHttp {
    async fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResp> {
        if !(url.starts_with("https://") || url.starts_with("http://"))
            || url.contains([' ', '\n', '\r', '"'])
        {
            return Err(Error::Network(format!("refusing the URL {url:?}")));
        }
        let mut cfg = format!(
            "url = {}\nrequest = {}\ninclude\nsilent\nshow-error\nconnect-timeout = 10\nmax-time = {}\nuser-agent = \"Patronus-ACME/1.0\"\n",
            curl_quote(url),
            curl_quote(method),
            if self.max_secs == 0 { 30 } else { self.max_secs }
        );
        if method == "HEAD" {
            cfg.push_str("head\n");
        }
        if let Some(ca) = &self.ca_file {
            cfg.push_str(&format!("cacert = {}\n", curl_quote(ca)));
        }
        for (k, v) in headers {
            if k.contains([':', '\n', '\r']) || v.contains(['\n', '\r']) {
                return Err(Error::Network("bad header".into()));
            }
            cfg.push_str(&format!("header = {}\n", curl_quote(&format!("{k}: {v}"))));
        }
        if let Some(b) = body {
            let s = std::str::from_utf8(b)
                .map_err(|_| Error::Network("request body is not text".into()))?;
            cfg.push_str(&format!("data-binary = {}\n", curl_quote(s)));
        }
        let mut child = tokio::process::Command::new("curl")
            .args(["-K", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| Error::Service(format!("ACME needs the curl program: {e}")))?;
        if let Some(mut si) = child.stdin.take() {
            si.write_all(cfg.as_bytes())
                .await
                .map_err(|e| Error::Network(format!("curl stdin: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .await
            .map_err(|e| Error::Network(format!("curl: {e}")))?;
        if !out.status.success() {
            let e = String::from_utf8_lossy(&out.stderr);
            // never echo the request: only curl's own words
            return Err(Error::Network(format!(
                "{method} {}: {}",
                redact_url(url),
                e.trim()
            )));
        }
        parse_curl_response(&out.stdout)
    }
}

/// The URL without a query string (tokens sometimes travel there).
pub fn redact_url(u: &str) -> &str {
    u.split('?').next().unwrap_or(u)
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::sync::Mutex;

    /// A recorded request.
    #[derive(Debug, Clone)]
    pub struct Req {
        pub method: String,
        pub url: String,
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    /// Answers requests from a closure and records them.
    pub struct FakeHttp {
        pub log: Mutex<Vec<Req>>,
        #[allow(clippy::type_complexity)]
        pub handler: Box<dyn Fn(&Req) -> HttpResp + Send + Sync>,
    }

    impl FakeHttp {
        pub fn new(h: impl Fn(&Req) -> HttpResp + Send + Sync + 'static) -> Self {
            Self {
                log: Mutex::new(Vec::new()),
                handler: Box::new(h),
            }
        }
        pub fn requests(&self) -> Vec<Req> {
            self.log.lock().unwrap().clone()
        }
    }

    pub fn json_resp(status: u16, v: Value) -> HttpResp {
        HttpResp {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: v.to_string().into_bytes(),
        }
    }

    #[async_trait]
    impl Http for FakeHttp {
        async fn send(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            body: Option<&[u8]>,
        ) -> Result<HttpResp> {
            let r = Req {
                method: method.into(),
                url: url.into(),
                headers: headers.to_vec(),
                body: body
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default(),
            };
            let resp = (self.handler)(&r);
            self.log.lock().unwrap().push(r);
            Ok(resp)
        }
    }

    #[test]
    fn curl_output_is_split_into_status_headers_and_body() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nReplay-Nonce: abc\r\nLocation: https://x/y\r\n\r\n{\"a\":1}";
        let r = parse_curl_response(raw).unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.header("replay-nonce"), Some("abc"));
        assert_eq!(r.header("Location"), Some("https://x/y"));
        assert_eq!(r.json()["a"], 1);
        assert!(parse_curl_response(b"garbage").is_err());
    }

    #[test]
    fn curl_config_values_are_escaped() {
        assert_eq!(curl_quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(redact_url("https://h/p?token=abc"), "https://h/p");
    }
}
