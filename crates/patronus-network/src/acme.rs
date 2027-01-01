//! ACME (RFC 8555) client: Let's Encrypt, ZeroSSL or any other ACME CA, on top
//! of the certificate manager ([`crate::certmgr`]).
//!
//! Implemented here, from the RFC, with the pieces the image already has:
//! JWS (ES256, account key made and kept by `openssl`), `curl` for HTTP
//! ([`crate::acme_http`]), SHA-256 from the `sha2` crate. No ACME crate: none of
//! the ones around fits the router tier's dependency rules.
//!
//! Flow of an order: account (new or existing, keyed by directory + e-mail) ->
//! newOrder -> per authorization either HTTP-01 (the key authorization is
//! written to `<pki>/acme/challenges/<token>`, which the web UI's port-80
//! listener answers; the firewall opens port 80 on the WAN only while the order
//! is pending) or DNS-01 (a [`DnsProvider`] creates the `_acme-challenge` TXT
//! record, the TXT is looked up until it shows or the wait is over, then the
//! record is removed again) -> finalize with a fresh key's CSR -> download.
//!
//! Renewal ([`renew_due`]) runs from a task in the web UI: certificates whose
//! `acme_certs.auto_renew` is on and that expire within `acme.renew_days`
//! (default 30) are renewed after a random delay (jitter, so a fleet does not
//! hit the CA at the same second), failures back off 1 h, 2 h ... 12 h and are
//! shown on the certificate. Every outcome is a system event
//! (`acme_issued`, `acme_renewed`, `acme_failed`).

use crate::acme_dns::{self, b64url, CmdRunner, DnsProvider, SystemRunner};
use crate::acme_http::{hdrs, CurlHttp, Http, HttpResp};
use crate::certmgr::{
    self, audit_event, cert_dir, invalid, mkdir_private, now, openssl, pki_dir, write_cert_files,
    write_file, CertRow, KeySpec,
};
use async_trait::async_trait;
use patronus_config::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const ZEROSSL: &str = "https://acme.zerossl.com/v2/DV90";

/// Directory preset names the settings accept besides a URL.
pub const PRESETS: &[(&str, &str)] = &[
    ("letsencrypt", LETSENCRYPT),
    ("letsencrypt-staging", LETSENCRYPT_STAGING),
    ("zerossl", ZEROSSL),
];

pub fn directory_url(v: &str) -> Result<String> {
    let t = v.trim();
    if t.is_empty() {
        return Ok(LETSENCRYPT.into());
    }
    if let Some((_, u)) = PRESETS.iter().find(|(n, _)| *n == t) {
        return Ok((*u).into());
    }
    if t.starts_with("https://") && !t.contains([' ', '"', '\n']) && t.len() < 300 {
        return Ok(t.into());
    }
    Err(invalid(format!(
        "directory {t:?}: letsencrypt, letsencrypt-staging, zerossl or an https:// URL"
    )))
}

// ---------------------------------------------------------------------------
// settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AcmeSettings {
    /// Preset name or URL as stored.
    pub directory: String,
    pub directory_url: String,
    pub email: String,
    /// Extra CA bundle to trust for the ACME server itself (private CAs, Pebble).
    pub ca_file: String,
    pub renew_days: i64,
    pub jitter_secs: i64,
    pub poll_secs: u64,
    pub dns_wait_secs: u64,
    /// `host` or `host:port` of a resolver to ask whether the TXT record is
    /// visible; empty = just wait `dns_wait_secs`.
    pub dns_check_server: String,
    pub order_timeout_secs: u64,
    pub eab_kid: String,
    pub eab_hmac_set: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SettingsInput {
    pub directory: Option<String>,
    pub email: Option<String>,
    pub ca_file: Option<String>,
    pub renew_days: Option<i64>,
    pub jitter_secs: Option<i64>,
    pub poll_secs: Option<u64>,
    pub dns_wait_secs: Option<u64>,
    pub dns_check_server: Option<String>,
    pub order_timeout_secs: Option<u64>,
    pub eab_kid: Option<String>,
    /// External account binding HMAC key (ZeroSSL); stored as a 0600 file.
    pub eab_hmac: Option<String>,
}

const SK: &[(&str, &str)] = &[
    ("directory", "acme.directory"),
    ("email", "acme.email"),
    ("ca_file", "acme.ca_file"),
    ("renew_days", "acme.renew_days"),
    ("jitter_secs", "acme.jitter_secs"),
    ("poll_secs", "acme.poll_secs"),
    ("dns_wait_secs", "acme.dns_wait_secs"),
    ("dns_check_server", "acme.dns_check_server"),
    ("order_timeout_secs", "acme.order_timeout_secs"),
    ("eab_kid", "acme.eab_kid"),
];

pub async fn settings(store: &ConfigStore) -> Result<AcmeSettings> {
    // one statement for all keys (a statement per key took one pool connection each)
    let keys: Vec<&str> = SK.iter().map(|(_, k)| *k).collect();
    let vals = store.load_system_configs(&keys).await?;
    let mut m = std::collections::HashMap::new();
    for ((n, _), v) in SK.iter().zip(vals) {
        if let Some(v) = v {
            m.insert(*n, v);
        }
    }
    let g = |k: &str| m.get(k).cloned().unwrap_or_default();
    let num = |k: &str, d: i64| g(k).trim().parse::<i64>().unwrap_or(d);
    let directory = g("directory");
    Ok(AcmeSettings {
        directory_url: directory_url(&directory).unwrap_or_else(|_| LETSENCRYPT.into()),
        directory: if directory.is_empty() {
            "letsencrypt".into()
        } else {
            directory
        },
        email: g("email"),
        ca_file: g("ca_file"),
        renew_days: num("renew_days", 30).clamp(1, 89),
        jitter_secs: num("jitter_secs", 6 * 3600).clamp(0, 86400),
        poll_secs: num("poll_secs", 2).clamp(1, 60) as u64,
        dns_wait_secs: num("dns_wait_secs", 30).clamp(0, 600) as u64,
        dns_check_server: g("dns_check_server"),
        order_timeout_secs: num("order_timeout_secs", 300).clamp(10, 3600) as u64,
        eab_kid: g("eab_kid"),
        eab_hmac_set: acme_dns::read_secret("acme-eab").is_ok(),
    })
}

pub async fn save_settings(store: &ConfigStore, i: &SettingsInput) -> Result<AcmeSettings> {
    let mut w: Vec<(&str, String)> = Vec::new();
    if let Some(d) = &i.directory {
        directory_url(d)?;
        w.push(("acme.directory", d.trim().to_string()));
    }
    if let Some(e) = &i.email {
        let e = e.trim();
        if !e.is_empty() && (!e.contains('@') || e.contains([' ', '"', ',', '\n'])) {
            return Err(invalid("e-mail address"));
        }
        w.push(("acme.email", e.to_string()));
    }
    if let Some(f) = &i.ca_file {
        let f = f.trim();
        if !f.is_empty() && (!f.starts_with('/') || f.contains(['"', '\n'])) {
            return Err(invalid("ca_file: an absolute path"));
        }
        w.push(("acme.ca_file", f.to_string()));
    }
    for (name, key, v, lo, hi) in [
        ("renew_days", "acme.renew_days", i.renew_days, 1, 89),
        ("jitter_secs", "acme.jitter_secs", i.jitter_secs, 0, 86400),
        (
            "poll_secs",
            "acme.poll_secs",
            i.poll_secs.map(|v| v as i64),
            1,
            60,
        ),
        (
            "dns_wait_secs",
            "acme.dns_wait_secs",
            i.dns_wait_secs.map(|v| v as i64),
            0,
            600,
        ),
        (
            "order_timeout_secs",
            "acme.order_timeout_secs",
            i.order_timeout_secs.map(|v| v as i64),
            10,
            3600,
        ),
    ] {
        if let Some(v) = v {
            if !(lo..=hi).contains(&v) {
                return Err(invalid(format!("{name}: {lo} to {hi}")));
            }
            w.push((key, v.to_string()));
        }
    }
    if let Some(s) = &i.dns_check_server {
        let s = s.trim();
        if !s.is_empty()
            && !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
        {
            return Err(invalid("dns_check_server: host or host:port"));
        }
        w.push(("acme.dns_check_server", s.to_string()));
    }
    if let Some(k) = &i.eab_kid {
        if k.contains([' ', '"', '\n']) {
            return Err(invalid("eab_kid"));
        }
        w.push(("acme.eab_kid", k.trim().to_string()));
    }
    if let Some(h) = &i.eab_hmac {
        if h.trim().is_empty() {
            acme_dns::delete_secret("acme-eab");
        } else {
            acme_dns::write_secret("acme-eab", h)?;
        }
    }
    for (k, v) in w {
        store.save_system_config(k, &v).await?;
    }
    settings(store).await
}

// ---------------------------------------------------------------------------
// account key and JWS
// ---------------------------------------------------------------------------

/// The ES256 account key (a P-256 key in a 0600 PEM file).
#[derive(Debug, Clone)]
pub struct AccountKey {
    path: PathBuf,
    x: String,
    y: String,
}

fn der_len(b: &[u8]) -> Option<(usize, usize)> {
    let first = *b.first()?;
    if first < 0x80 {
        Some((first as usize, 1))
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 2 || b.len() < 1 + n {
            return None;
        }
        let mut l = 0usize;
        for x in &b[1..=n] {
            l = (l << 8) | *x as usize;
        }
        Some((l, 1 + n))
    }
}

/// `r || s` (32 bytes each) of a DER ECDSA signature.
pub fn ecdsa_der_to_raw(der: &[u8]) -> Result<Vec<u8>> {
    let bad = || Error::Service("unreadable ECDSA signature".into());
    if der.first() != Some(&0x30) {
        return Err(bad());
    }
    let (_, n) = der_len(&der[1..]).ok_or_else(bad)?;
    let mut p = 1 + n;
    let mut out = Vec::with_capacity(64);
    for _ in 0..2 {
        if der.get(p) != Some(&0x02) {
            return Err(bad());
        }
        let (l, n) = der_len(&der[p + 1..]).ok_or_else(bad)?;
        let start = p + 1 + n;
        let int = der.get(start..start + l).ok_or_else(bad)?;
        let int: &[u8] = {
            let mut i = int;
            while i.len() > 1 && i[0] == 0 {
                i = &i[1..];
            }
            i
        };
        if int.len() > 32 {
            return Err(bad());
        }
        out.extend(std::iter::repeat_n(0u8, 32 - int.len()));
        out.extend_from_slice(int);
        p = start + l;
    }
    Ok(out)
}

impl AccountKey {
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if !path.exists() {
            mkdir_private(path.parent().unwrap_or(Path::new(".")))?;
            certmgr::gen_key(KeySpec::Ec(256), path)?;
        }
        let spki = openssl(
            &[
                "pkey",
                "-in",
                path.to_str().unwrap_or_default(),
                "-pubout",
                "-outform",
                "DER",
            ],
            &[],
            None,
        )?;
        if spki.len() < 65 || spki[spki.len() - 65] != 0x04 {
            return Err(Error::Service(
                "the ACME account key is not a P-256 key".into(),
            ));
        }
        let pt = &spki[spki.len() - 64..];
        Ok(Self {
            path: path.to_path_buf(),
            x: b64url(&pt[..32]),
            y: b64url(&pt[32..]),
        })
    }
    pub fn jwk(&self) -> Value {
        json!({"crv": "P-256", "kty": "EC", "x": self.x, "y": self.y})
    }
    /// RFC 7638 thumbprint.
    pub fn thumbprint(&self) -> String {
        let t = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            self.x, self.y
        );
        b64url(&Sha256::digest(t.as_bytes()))
    }
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let der = openssl(
            &[
                "dgst",
                "-sha256",
                "-sign",
                self.path.to_str().unwrap_or_default(),
            ],
            &[],
            Some(data),
        )?;
        ecdsa_der_to_raw(&der)
    }
}

/// `token.thumbprint`
pub fn key_authorization(token: &str, thumbprint: &str) -> String {
    format!("{token}.{thumbprint}")
}

/// Value of the DNS-01 TXT record for a key authorization.
pub fn dns01_value(key_auth: &str) -> String {
    b64url(&Sha256::digest(key_auth.as_bytes()))
}

/// Where the DNS-01 record goes (`*.example.com` and `example.com` share it).
pub fn dns01_name(domain: &str) -> String {
    format!(
        "_acme-challenge.{}",
        domain.trim_start_matches("*.").trim_end_matches('.')
    )
}

// ---------------------------------------------------------------------------
// protocol client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

pub struct AcmeClient<'a> {
    http: &'a dyn Http,
    dir_url: String,
    dir: Option<Directory>,
    key: AccountKey,
    pub kid: Option<String>,
    nonce: Option<String>,
    pub poll: Duration,
}

/// `urn:ietf:params:acme:error:badNonce` -> `badNonce`
fn problem(r: &HttpResp) -> (String, String) {
    let j = r.json();
    let t = j["type"].as_str().unwrap_or_default();
    (
        t.rsplit(':').next().unwrap_or_default().to_string(),
        j["detail"].as_str().unwrap_or_default().to_string(),
    )
}

impl<'a> AcmeClient<'a> {
    pub fn new(http: &'a dyn Http, directory: &str, key: AccountKey, poll: Duration) -> Self {
        Self {
            http,
            dir_url: directory.into(),
            dir: None,
            key,
            kid: None,
            nonce: None,
            poll,
        }
    }
    pub fn thumbprint(&self) -> String {
        self.key.thumbprint()
    }

    async fn directory(&mut self) -> Result<Directory> {
        if let Some(d) = &self.dir {
            return Ok(d.clone());
        }
        let r = self.http.send("GET", &self.dir_url, &[], None).await?;
        if !r.ok() {
            return Err(Error::Service(format!(
                "ACME directory {} answered HTTP {}",
                self.dir_url, r.status
            )));
        }
        let j = r.json();
        let g = |k: &str| {
            j[k].as_str()
                .map(String::from)
                .ok_or_else(|| Error::Service(format!("the ACME directory has no {k}")))
        };
        let d = Directory {
            new_nonce: g("newNonce")?,
            new_account: g("newAccount")?,
            new_order: g("newOrder")?,
        };
        self.dir = Some(d.clone());
        Ok(d)
    }

    async fn take_nonce(&mut self) -> Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let d = self.directory().await?;
        let r = self.http.send("HEAD", &d.new_nonce, &[], None).await?;
        r.header("replay-nonce")
            .map(String::from)
            .ok_or_else(|| Error::Service("the ACME server sent no Replay-Nonce".into()))
    }

    fn jws(
        &self,
        url: &str,
        nonce: &str,
        payload: Option<&Value>,
        use_jwk: bool,
    ) -> Result<String> {
        let mut prot = json!({"alg": "ES256", "nonce": nonce, "url": url});
        if use_jwk {
            prot["jwk"] = self.key.jwk();
        } else {
            prot["kid"] = json!(self.kid.clone().unwrap_or_default());
        }
        let p = b64url(prot.to_string().as_bytes());
        let pl = match payload {
            Some(v) => b64url(v.to_string().as_bytes()),
            None => String::new(),
        };
        let sig = self.key.sign(format!("{p}.{pl}").as_bytes())?;
        Ok(json!({"protected": p, "payload": pl, "signature": b64url(&sig)}).to_string())
    }

    /// POST a JWS; `payload` None = POST-as-GET. A `badNonce` answer is retried once.
    pub async fn post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        use_jwk: bool,
    ) -> Result<HttpResp> {
        let mut last = None;
        for _ in 0..3 {
            let nonce = self.take_nonce().await?;
            let body = self.jws(url, &nonce, payload, use_jwk)?;
            let r = self
                .http
                .send(
                    "POST",
                    url,
                    &hdrs(&[
                        ("Content-Type", "application/jose+json"),
                        ("Accept", "application/json"),
                    ]),
                    Some(body.as_bytes()),
                )
                .await?;
            self.nonce = r.header("replay-nonce").map(String::from);
            if r.ok() {
                return Ok(r);
            }
            let (kind, detail) = problem(&r);
            if kind == "badNonce" {
                last = Some(format!("badNonce: {detail}"));
                continue;
            }
            return Err(Error::Service(format!(
                "ACME server refused ({} {}): {}",
                r.status,
                if kind.is_empty() { "error" } else { &kind },
                if detail.is_empty() {
                    r.text().chars().take(200).collect()
                } else {
                    detail
                }
            )));
        }
        Err(Error::Service(format!(
            "ACME server kept refusing the nonce ({})",
            last.unwrap_or_default()
        )))
    }

    /// Create the account, or fetch the existing one for this key; returns the account URL.
    pub async fn register(&mut self, email: &str, eab: Option<(&str, &[u8])>) -> Result<String> {
        let d = self.directory().await?;
        let mut payload = json!({"termsOfServiceAgreed": true});
        if !email.is_empty() {
            payload["contact"] = json!([format!("mailto:{email}")]);
        }
        if let Some((kid, hmac_key)) = eab {
            // RFC 8555 7.3.4: HS256 JWS of our account key's JWK, kid = the CA's key id
            let prot = b64url(
                json!({"alg": "HS256", "kid": kid, "url": d.new_account})
                    .to_string()
                    .as_bytes(),
            );
            let pl = b64url(self.key.jwk().to_string().as_bytes());
            let sig = acme_dns::hmac_sha256(hmac_key, format!("{prot}.{pl}").as_bytes());
            payload["externalAccountBinding"] =
                json!({"protected": prot, "payload": pl, "signature": b64url(&sig)});
        }
        let r = self.post(&d.new_account, Some(&payload), true).await?;
        let kid = r
            .header("location")
            .map(String::from)
            .ok_or_else(|| Error::Service("the ACME server sent no account URL".into()))?;
        self.kid = Some(kid.clone());
        Ok(kid)
    }

    pub async fn new_order(&mut self, domains: &[String]) -> Result<(String, Value)> {
        let d = self.directory().await?;
        let ids: Vec<Value> = domains
            .iter()
            .map(|n| json!({"type": "dns", "value": n}))
            .collect();
        let r = self
            .post(&d.new_order, Some(&json!({"identifiers": ids})), false)
            .await?;
        let url = r
            .header("location")
            .map(String::from)
            .ok_or_else(|| Error::Service("the ACME server sent no order URL".into()))?;
        Ok((url, r.json()))
    }

    async fn poll_status(
        &mut self,
        url: &str,
        until: &[&str],
        timeout: Duration,
        what: &str,
    ) -> Result<Value> {
        let end = std::time::Instant::now() + timeout;
        loop {
            let r = self.post(url, None, false).await?;
            let j = r.json();
            let st = j["status"].as_str().unwrap_or_default().to_string();
            if until.contains(&st.as_str()) {
                return Ok(j);
            }
            if st == "invalid" {
                // the reason sits on the failed challenge (authorization) or the order
                let err = j["error"]["detail"].as_str().map(String::from).or_else(|| {
                    j["challenges"].as_array().and_then(|c| {
                        c.iter()
                            .find_map(|c| c["error"]["detail"].as_str().map(String::from))
                    })
                });
                return Err(Error::Service(format!(
                    "ACME {what} was refused by the CA: {}",
                    err.unwrap_or_else(|| "invalid".into())
                )));
            }
            if std::time::Instant::now() >= end {
                return Err(Error::Service(format!(
                    "ACME {what} did not finish in time (status {st})"
                )));
            }
            tokio::time::sleep(self.poll).await;
        }
    }
}

// ---------------------------------------------------------------------------
// challenge solvers
// ---------------------------------------------------------------------------

#[async_trait]
pub trait Solver: Send + Sync {
    fn challenge_type(&self) -> &'static str;
    /// Make the challenge answerable. Returns a handle for cleanup.
    async fn present(&self, domain: &str, token: &str, key_auth: &str) -> Result<String>;
    /// Wait until the CA can be expected to see it (DNS propagation).
    async fn ready(&self, _domain: &str, _key_auth: &str) {}
    async fn cleanup(&self, domain: &str, token: &str, key_auth: &str, handle: &str);
}

pub fn challenge_dir() -> PathBuf {
    pki_dir().join("acme").join("challenges")
}

fn token_ok(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 200
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Answer for `GET /.well-known/acme-challenge/<token>` on port 80 (None = 404).
pub fn challenge_response(token: &str) -> Option<String> {
    if !token_ok(token) {
        return None;
    }
    std::fs::read_to_string(challenge_dir().join(token)).ok()
}

pub struct Http01;

#[async_trait]
impl Solver for Http01 {
    fn challenge_type(&self) -> &'static str {
        "http-01"
    }
    async fn present(&self, _domain: &str, token: &str, key_auth: &str) -> Result<String> {
        if !token_ok(token) {
            return Err(Error::Service(
                "the CA sent an unusable challenge token".into(),
            ));
        }
        mkdir_private(&challenge_dir())?;
        write_file(&challenge_dir().join(token), key_auth.as_bytes(), 0o644)?;
        Ok(token.to_string())
    }
    async fn cleanup(&self, _d: &str, token: &str, _k: &str, _h: &str) {
        if token_ok(token) {
            let _ = std::fs::remove_file(challenge_dir().join(token));
        }
    }
}

/// Asks a DNS server for TXT records (UDP).
#[async_trait]
pub trait TxtResolver: Send + Sync {
    async fn txt(&self, server: &str, name: &str) -> Result<Vec<String>>;
}

pub struct UdpResolver;

fn dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut q = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for l in name.trim_end_matches('.').split('.') {
        q.push(l.len().min(63) as u8);
        q.extend_from_slice(&l.as_bytes()[..l.len().min(63)]);
    }
    q.extend_from_slice(&[0, 0, 16, 0, 1]); // TXT IN
    q
}

fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let l = *b.get(p)?;
        if l == 0 {
            return Some(p + 1);
        }
        if l & 0xc0 == 0xc0 {
            return Some(p + 2);
        }
        p += 1 + l as usize;
    }
}

/// TXT strings in a DNS answer (each record's character-strings joined).
pub fn parse_txt_answer(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if b.len() < 12 {
        return out;
    }
    let (qd, an) = (
        u16::from_be_bytes([b[4], b[5]]) as usize,
        u16::from_be_bytes([b[6], b[7]]) as usize,
    );
    let mut p = 12;
    for _ in 0..qd {
        let Some(n) = skip_name(b, p) else { return out };
        p = n + 4;
    }
    for _ in 0..an {
        let Some(n) = skip_name(b, p) else { return out };
        p = n;
        if p + 10 > b.len() {
            return out;
        }
        let (t, rdlen) = (
            u16::from_be_bytes([b[p], b[p + 1]]),
            u16::from_be_bytes([b[p + 8], b[p + 9]]) as usize,
        );
        p += 10;
        if p + rdlen > b.len() {
            return out;
        }
        if t == 16 {
            let (mut q, end) = (p, p + rdlen);
            let mut s = String::new();
            while q < end {
                let l = b[q] as usize;
                if q + 1 + l > end {
                    break;
                }
                s.push_str(&String::from_utf8_lossy(&b[q + 1..q + 1 + l]));
                q += 1 + l;
            }
            out.push(s);
        }
        p += rdlen;
    }
    out
}

#[async_trait]
impl TxtResolver for UdpResolver {
    async fn txt(&self, server: &str, name: &str) -> Result<Vec<String>> {
        let addr = if (server.contains(':') && server.matches(':').count() == 1)
            || server.starts_with('[')
        {
            server.to_string()
        } else {
            format!("{server}:53")
        };
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| Error::Network(format!("dns: {e}")))?;
        sock.connect(&addr)
            .await
            .map_err(|e| Error::Network(format!("dns {addr}: {e}")))?;
        sock.send(&dns_query(name, 0x5a17))
            .await
            .map_err(|e| Error::Network(format!("dns: {e}")))?;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
            .await
            .map_err(|_| Error::Network(format!("dns {addr}: no answer")))?
            .map_err(|e| Error::Network(format!("dns: {e}")))?;
        Ok(parse_txt_answer(&buf[..n]))
    }
}

pub struct Dns01 {
    pub provider: Box<dyn DnsProvider>,
    pub wait: Duration,
    pub check_server: String,
    pub resolver: Arc<dyn TxtResolver>,
}

#[async_trait]
impl Solver for Dns01 {
    fn challenge_type(&self) -> &'static str {
        "dns-01"
    }
    async fn present(&self, domain: &str, _token: &str, key_auth: &str) -> Result<String> {
        self.provider
            .present(&dns01_name(domain), &dns01_value(key_auth))
            .await
    }
    async fn ready(&self, domain: &str, key_auth: &str) {
        let (name, want) = (dns01_name(domain), dns01_value(key_auth));
        let end = std::time::Instant::now() + self.wait;
        if self.check_server.is_empty() {
            tokio::time::sleep(self.wait).await;
            return;
        }
        loop {
            if let Ok(v) = self.resolver.txt(&self.check_server, &name).await {
                if v.contains(&want) {
                    return;
                }
            }
            if std::time::Instant::now() >= end {
                tracing::warn!(
                    "ACME: the TXT record for {name} is not visible yet; asking the CA anyway"
                );
                return;
            }
            tokio::time::sleep(Duration::from_secs(1).min(self.wait)).await;
        }
    }
    async fn cleanup(&self, domain: &str, _t: &str, key_auth: &str, handle: &str) {
        if let Err(e) = self
            .provider
            .cleanup(&dns01_name(domain), &dns01_value(key_auth), handle)
            .await
        {
            tracing::warn!("ACME: removing the TXT record of {domain}: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// one order
// ---------------------------------------------------------------------------

fn csr_der_and_key(domains: &[String], spec: KeySpec) -> Result<(Vec<u8>, String)> {
    let dir = pki_dir().join(format!(".csr-{}-{}", std::process::id(), now()));
    mkdir_private(&dir)?;
    let r = (|| {
        let (key, cnf) = (dir.join("k.pem"), dir.join("r.cnf"));
        certmgr::gen_key(spec, &key)?;
        let sans: Vec<String> = domains.iter().map(|d| format!("DNS:{d}")).collect();
        write_file(
            &cnf,
            format!(
                "[ req ]\ndistinguished_name = dn\nprompt = no\nreq_extensions = ext\n[ dn ]\nCN = x\n[ ext ]\nsubjectAltName = {}\n",
                sans.join(",")
            )
            .as_bytes(),
            0o600,
        )?;
        let cn0 = domains[0].trim_start_matches("*.");
        let subj = if cn0.len() <= 64 {
            format!("/CN={cn0}")
        } else {
            "/".to_string()
        };
        let der = openssl(
            &[
                "req",
                "-new",
                "-sha256",
                "-config",
                cnf.to_str().unwrap_or_default(),
                "-key",
                key.to_str().unwrap_or_default(),
                "-subj",
                &subj,
                "-outform",
                "DER",
            ],
            &[],
            None,
        )?;
        Ok((
            der,
            std::fs::read_to_string(&key).map_err(|e| Error::Service(format!("key: {e}")))?,
        ))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Run one order to the end: returns (certificate chain PEM, private key PEM).
pub async fn run_order(
    c: &mut AcmeClient<'_>,
    domains: &[String],
    solver: &dyn Solver,
    key_spec: KeySpec,
    timeout: Duration,
) -> Result<(String, String)> {
    let (order_url, order) = c.new_order(domains).await?;
    let authzs: Vec<String> = order["authorizations"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let finalize = order["finalize"].as_str().unwrap_or_default().to_string();
    if finalize.is_empty() {
        return Err(Error::Service("the ACME order has no finalize URL".into()));
    }
    let tp = c.thumbprint();
    // present every challenge first, then tell the CA, then wait: the CA checks them all
    let mut presented: Vec<(String, String, String, String)> = Vec::new(); // domain, token, key_auth, handle
    let res: Result<()> = async {
        let mut todo: Vec<(String, String, String)> = Vec::new(); // challenge url, authz url, ...
        for az in &authzs {
            let a = c.post(az, None, false).await?.json();
            if a["status"] == "valid" {
                continue; // a still-valid authorization is reused by the CA
            }
            let domain = a["identifier"]["value"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let wildcard = a["wildcard"].as_bool().unwrap_or(false);
            let ch = a["challenges"]
                .as_array()
                .and_then(|l| l.iter().find(|ch| ch["type"] == solver.challenge_type()))
                .ok_or_else(|| {
                    Error::Service(format!(
                        "the CA offers no {} challenge for {domain}",
                        solver.challenge_type()
                    ))
                })?
                .clone();
            let token = ch["token"].as_str().unwrap_or_default().to_string();
            let ka = key_authorization(&token, &tp);
            let dom = if wildcard {
                format!("*.{domain}")
            } else {
                domain
            };
            let h = solver.present(&dom, &token, &ka).await?;
            presented.push((dom.clone(), token, ka, h));
            todo.push((
                ch["url"].as_str().unwrap_or_default().to_string(),
                az.clone(),
                dom,
            ));
        }
        for ((_, _, ka, _), (_, _, dom)) in presented.iter().zip(todo.iter()) {
            solver.ready(dom, ka).await;
        }
        for (curl_, _, _) in &todo {
            c.post(curl_, Some(&json!({})), false).await?;
        }
        for (_, az, dom) in &todo {
            c.poll_status(az, &["valid"], timeout, &format!("authorization of {dom}"))
                .await?;
        }
        Ok(())
    }
    .await;
    for (dom, token, ka, h) in &presented {
        solver.cleanup(dom, token, ka, h).await;
    }
    res?;
    let (der, key_pem) = {
        let d = domains.to_vec();
        tokio::task::spawn_blocking(move || csr_der_and_key(&d, key_spec))
            .await
            .map_err(|e| Error::Service(format!("{e}")))??
    };
    c.post(&finalize, Some(&json!({"csr": b64url(&der)})), false)
        .await?;
    let done = c
        .poll_status(&order_url, &["valid"], timeout, "order")
        .await?;
    let cert_url = done["certificate"]
        .as_str()
        .ok_or_else(|| Error::Service("the finished ACME order has no certificate URL".into()))?
        .to_string();
    let r = c.post(&cert_url, None, false).await?;
    let pem = r.text();
    if !pem.contains("BEGIN CERTIFICATE") {
        return Err(Error::Service(
            "the CA's certificate download is not a PEM chain".into(),
        ));
    }
    Ok((pem, key_pem))
}

// ---------------------------------------------------------------------------
// environment, hooks
// ---------------------------------------------------------------------------

/// How to prove that you own a name (the page's drop-down and `--challenge` of `cert acme issue`).
pub const CHALLENGES: &[&str] = &["http-01", "dns-01"];

/// What the ACME code needs from the process around it.
#[async_trait]
pub trait Hooks: Send + Sync {
    /// The firewall rules must be re-applied (the HTTP-01 window opened or closed).
    async fn firewall_changed(&self) -> Result<()>;
    /// A certificate's files changed: reload/restart what uses it. Returns a
    /// line per thing that was done.
    async fn deployed(&self, cert_id: i64) -> Vec<String>;
}

pub struct NoHooks;

#[async_trait]
impl Hooks for NoHooks {
    async fn firewall_changed(&self) -> Result<()> {
        Ok(())
    }
    async fn deployed(&self, _cert_id: i64) -> Vec<String> {
        Vec::new()
    }
}

pub struct AcmeEnv {
    /// Builds the HTTP client for the ACME server (needs the `acme.ca_file` setting).
    pub http: Arc<dyn Http>,
    pub hooks: Arc<dyn Hooks>,
    pub runner: Arc<dyn CmdRunner>,
    pub resolver: Arc<dyn TxtResolver>,
    /// Test hook: poll interval override.
    pub poll: Option<Duration>,
}

impl AcmeEnv {
    /// curl + system programs; the ACME server's CA bundle comes from the settings.
    pub async fn system(store: &ConfigStore, hooks: Arc<dyn Hooks>) -> Result<Self> {
        let s = settings(store).await?;
        Ok(Self {
            http: Arc::new(CurlHttp {
                ca_file: (!s.ca_file.is_empty()).then(|| s.ca_file.clone()),
                max_secs: 60,
            }),
            hooks,
            runner: Arc::new(SystemRunner),
            resolver: Arc::new(UdpResolver),
            poll: None,
        })
    }
}

/// One order at a time: the HTTP-01 window and the account are shared state.
static ORDER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn set_http01_open(store: &ConfigStore, env: &AcmeEnv, open: bool) -> Result<()> {
    sqlx::query(
        "INSERT INTO lan_settings (key, value, updated_at) VALUES ('acme.http01_open', ?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(if open { "1" } else { "0" })
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("save acme.http01_open: {e}")))?;
    env.hooks.firewall_changed().await
}

// ---------------------------------------------------------------------------
// providers (stored)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderInput {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub config: Value,
    /// API token / key / key file; stored 0600, never returned. Absent = keep.
    #[serde(default)]
    pub secret: Option<String>,
}

pub async fn list_providers(store: &ConfigStore) -> Result<Vec<Value>> {
    let rows = sqlx::query("SELECT name, kind, config FROM acme_providers ORDER BY name")
        .fetch_all(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("read acme_providers: {e}")))?;
    Ok(rows
        .iter()
        .map(|r| {
            let n: String = r.get(0);
            json!({
                "name": n,
                "kind": r.get::<String, _>(1),
                "config": serde_json::from_str::<Value>(&r.get::<String, _>(2)).unwrap_or(Value::Null),
                "secret_set": acme_dns::read_secret(&n).is_ok(),
            })
        })
        .collect())
}

pub async fn save_provider(store: &ConfigStore, i: ProviderInput) -> Result<()> {
    if !acme_dns::KINDS.contains(&i.kind.as_str()) {
        return Err(invalid(format!(
            "provider kind {:?}: one of {:?}",
            i.kind,
            acme_dns::KINDS
        )));
    }
    let cfg = if i.config.is_null() {
        json!({})
    } else {
        i.config.clone()
    };
    if !cfg.is_object() {
        return Err(invalid("config: a JSON object"));
    }
    acme_dns::validate(&i.kind, &cfg)?;
    if let Some(s) = &i.secret {
        acme_dns::write_secret(&i.name, s)?;
    } else {
        acme_dns::read_secret(&i.name)
            .map_err(|_| invalid("secret: set the provider's API token/key"))?;
    }
    sqlx::query(
        "INSERT INTO acme_providers (name, kind, config, created_at) VALUES (?,?,?,?) \
         ON CONFLICT(name) DO UPDATE SET kind = excluded.kind, config = excluded.config",
    )
    .bind(&i.name)
    .bind(&i.kind)
    .bind(cfg.to_string())
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("save provider: {e}")))?;
    Ok(())
}

pub async fn delete_provider(store: &ConfigStore, name: &str) -> Result<()> {
    let used: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_certs WHERE provider = ?")
        .bind(name)
        .fetch_one(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("{e}")))?;
    if used > 0 {
        return Err(invalid(format!(
            "delete: {used} certificate(s) renew through this provider"
        )));
    }
    sqlx::query("DELETE FROM acme_providers WHERE name = ?")
        .bind(name)
        .execute(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("{e}")))?;
    acme_dns::delete_secret(name);
    Ok(())
}

async fn make_provider(
    store: &ConfigStore,
    env: &AcmeEnv,
    name: &str,
) -> Result<Box<dyn DnsProvider>> {
    let r = sqlx::query("SELECT kind, config FROM acme_providers WHERE name = ?")
        .bind(name)
        .fetch_optional(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("read acme_providers: {e}")))?
        .ok_or_else(|| invalid(format!("provider {name:?}: no such DNS provider")))?;
    let cfg: Value = serde_json::from_str(&r.get::<String, _>(1)).unwrap_or(Value::Null);
    acme_dns::build(
        &r.get::<String, _>(0),
        &cfg,
        &acme_dns::read_secret(name)?,
        env.http.clone(),
        env.runner.clone(),
    )
}

// ---------------------------------------------------------------------------
// request / renew
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeRequest {
    pub name: String,
    pub domains: Vec<String>,
    /// `http-01` (default) or `dns-01`.
    #[serde(default)]
    pub challenge: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default = "yes")]
    pub auto_renew: bool,
}

fn yes() -> bool {
    true
}

impl Default for AcmeRequest {
    fn default() -> Self {
        Self {
            name: String::new(),
            domains: Vec::new(),
            challenge: String::new(),
            provider: String::new(),
            key_type: String::new(),
            auto_renew: true,
        }
    }
}

fn check_domains(list: &[String], challenge: &str) -> Result<Vec<String>> {
    if list.is_empty() || list.len() > 100 {
        return Err(invalid("domains: 1 to 100 names"));
    }
    let mut out = Vec::new();
    for d in list {
        let t = d.trim().to_ascii_lowercase();
        if t.parse::<std::net::IpAddr>().is_ok() {
            return Err(invalid(format!(
                "domain {t:?}: certificates for IP addresses are not supported, use a name"
            )));
        }
        let norm = certmgr::normalize_sans(std::slice::from_ref(&t))?;
        let Some(n) = norm.first().and_then(|s| s.strip_prefix("DNS:")) else {
            return Err(invalid(format!("domain {t:?}: a host name")));
        };
        if n.starts_with("*.") && challenge != "dns-01" {
            return Err(invalid(format!(
                "domain {n:?}: a wildcard needs the DNS-01 challenge"
            )));
        }
        if !n.contains('.') {
            return Err(invalid(format!(
                "domain {n:?}: a public name with a dot, not a local host name"
            )));
        }
        if !out.contains(&n.to_string()) {
            out.push(n.to_string());
        }
    }
    Ok(out)
}

async fn account_for(store: &ConfigStore, c: &mut AcmeClient<'_>, s: &AcmeSettings) -> Result<i64> {
    let pool = store.pool()?;
    let id: i64 = match sqlx::query_scalar::<_, i64>(
        "SELECT id FROM acme_accounts WHERE directory = ? AND email = ?",
    )
    .bind(&s.directory_url)
    .bind(&s.email)
    .fetch_optional(pool)
    .await
    .map_err(|e| Error::Config(format!("read acme_accounts: {e}")))?
    {
        Some(i) => i,
        None => {
            sqlx::query("INSERT INTO acme_accounts (directory, email, created_at) VALUES (?,?,?)")
                .bind(&s.directory_url)
                .bind(&s.email)
                .bind(now())
                .execute(pool)
                .await
                .map_err(|e| Error::Config(format!("save account: {e}")))?
                .last_insert_rowid()
        }
    };
    // registering again with a known key returns the same account (RFC 8555 7.3.1),
    // and recreates it if the CA lost it
    let eab_key = if s.eab_kid.is_empty() {
        None
    } else {
        Some(acme_dns::read_secret("acme-eab")?)
    };
    let eab_bytes = match &eab_key {
        Some(k) => {
            use base64::Engine;
            let t = k.trim().replace('-', "+").replace('_', "/");
            let t = t.trim_end_matches('=');
            Some(
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(t)
                    .map_err(|_| invalid("eab_hmac: not base64"))?,
            )
        }
        None => None,
    };
    let kid = c
        .register(
            &s.email,
            eab_bytes.as_deref().map(|b| (s.eab_kid.as_str(), b)),
        )
        .await?;
    sqlx::query("UPDATE acme_accounts SET kid = ? WHERE id = ?")
        .bind(&kid)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| Error::Config(format!("save account: {e}")))?;
    Ok(id)
}

fn account_key_path(id: i64) -> PathBuf {
    pki_dir().join("acme").join(format!("account-{id}.pem"))
}

/// The account row for this directory + e-mail, creating row and key file;
/// the key file is read when the client is built.
async fn account_key(store: &ConfigStore, s: &AcmeSettings) -> Result<AccountKey> {
    let pool = store.pool()?;
    let id: i64 = match sqlx::query_scalar::<_, i64>(
        "SELECT id FROM acme_accounts WHERE directory = ? AND email = ?",
    )
    .bind(&s.directory_url)
    .bind(&s.email)
    .fetch_optional(pool)
    .await
    .map_err(|e| Error::Config(format!("read acme_accounts: {e}")))?
    {
        Some(i) => i,
        None => {
            sqlx::query("INSERT INTO acme_accounts (directory, email, created_at) VALUES (?,?,?)")
                .bind(&s.directory_url)
                .bind(&s.email)
                .bind(now())
                .execute(pool)
                .await
                .map_err(|e| Error::Config(format!("save account: {e}")))?
                .last_insert_rowid()
        }
    };
    let p = account_key_path(id);
    tokio::task::spawn_blocking(move || AccountKey::load_or_create(&p))
        .await
        .map_err(|e| Error::Service(format!("{e}")))?
}

async fn solver_for(
    store: &ConfigStore,
    env: &AcmeEnv,
    s: &AcmeSettings,
    challenge: &str,
    provider: &str,
) -> Result<Box<dyn Solver>> {
    Ok(match challenge {
        "http-01" => Box::new(Http01),
        "dns-01" => {
            if provider.is_empty() {
                return Err(invalid("provider: DNS-01 needs a DNS provider"));
            }
            Box::new(Dns01 {
                provider: make_provider(store, env, provider).await?,
                wait: Duration::from_secs(s.dns_wait_secs),
                check_server: s.dns_check_server.clone(),
                resolver: env.resolver.clone(),
            })
        }
        o => return Err(invalid(format!("challenge {o:?}: http-01 or dns-01"))),
    })
}

/// Contact the CA and get a certificate chain + key for `domains`.
async fn obtain(
    store: &ConfigStore,
    env: &AcmeEnv,
    domains: &[String],
    challenge: &str,
    provider: &str,
    key_spec: KeySpec,
) -> Result<(String, String)> {
    let _g = ORDER_LOCK.lock().await;
    let s = settings(store).await?;
    let key = account_key(store, &s).await?;
    let solver = solver_for(store, env, &s, challenge, provider).await?;
    let mut client = AcmeClient::new(
        env.http.as_ref(),
        &s.directory_url,
        key,
        env.poll.unwrap_or(Duration::from_secs(s.poll_secs)),
    );
    account_for(store, &mut client, &s).await?;
    if challenge == "http-01" {
        set_http01_open(store, env, true).await?;
    }
    let r = run_order(
        &mut client,
        domains,
        solver.as_ref(),
        key_spec,
        Duration::from_secs(s.order_timeout_secs),
    )
    .await;
    if challenge == "http-01" {
        if let Err(e) = set_http01_open(store, env, false).await {
            tracing::warn!("ACME: closing the HTTP-01 firewall window: {e}");
        }
    }
    r
}

fn split_chain(pem: &str) -> (String, String) {
    let certs: Vec<String> = certmgr::pem_blocks(pem)
        .into_iter()
        .filter(|(l, _)| l == "CERTIFICATE")
        .map(|(_, b)| b)
        .collect();
    (
        certs.first().cloned().unwrap_or_default(),
        certs.iter().skip(1).cloned().collect(),
    )
}

/// Order a new certificate.
pub async fn issue(store: &ConfigStore, env: &AcmeEnv, req: AcmeRequest) -> Result<CertRow> {
    certmgr::check_name(&req.name)?;
    let dup: i64 = sqlx::query_scalar("SELECT count(*) FROM pki_certs WHERE name = ?")
        .bind(&req.name)
        .fetch_one(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("{e}")))?;
    if dup > 0 {
        return Err(invalid(format!("name: {:?} already exists", req.name)));
    }
    let challenge = if req.challenge.is_empty() {
        "http-01".to_string()
    } else {
        req.challenge.clone()
    };
    let domains = check_domains(&req.domains, &challenge)?;
    let spec = KeySpec::parse(&req.key_type)?;
    // a DNS provider that does not exist is refused before the CA is bothered
    if challenge == "dns-01" {
        solver_for(
            store,
            env,
            &settings(store).await?,
            &challenge,
            &req.provider,
        )
        .await?;
    }
    let (pem, key_pem) = obtain(store, env, &domains, &challenge, &req.provider, spec).await?;
    let (leaf, chain) = split_chain(&pem);
    let info = certmgr::inspect(&leaf)?;
    let r = sqlx::query(
        "INSERT INTO pki_certs (name, source, ca_id, subject, sans, usage, key_type, has_key, serial, fingerprint, not_before, not_after, created_at) \
         VALUES (?, 'acme', NULL, ?, ?, 'server', ?, 1, ?, ?, ?, ?, ?)",
    )
    .bind(&req.name)
    .bind(&info.subject)
    .bind(serde_json::to_string(&info.sans).unwrap_or_default())
    .bind(&info.key_type)
    .bind(&info.serial)
    .bind(&info.fingerprint)
    .bind(info.not_before)
    .bind(info.not_after)
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("save certificate: {e}")))?;
    let id = r.last_insert_rowid();
    write_cert_files(id, &leaf, &chain, Some(&key_pem))?;
    let account: i64 = sqlx::query_scalar("SELECT id FROM acme_accounts ORDER BY id DESC LIMIT 1")
        .fetch_one(store.pool()?)
        .await
        .unwrap_or(0);
    sqlx::query(
        "INSERT INTO acme_certs (cert_id, account_id, domains, challenge, provider, key_type, auto_renew, status, last_attempt, renewed_at) \
         VALUES (?,?,?,?,?,?,?, 'valid', ?, ?)",
    )
    .bind(id)
    .bind(account)
    .bind(serde_json::to_string(&domains).unwrap_or_default())
    .bind(&challenge)
    .bind(&req.provider)
    .bind(spec.name())
    .bind(req.auto_renew as i64)
    .bind(now())
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("save ACME settings: {e}")))?;
    audit_event(
        store,
        "acme_issued",
        &req.name,
        "info",
        format!(
            "certificate {} issued for {} through ACME ({challenge})",
            req.name,
            domains.join(", ")
        ),
    )
    .await;
    certmgr::resolve_cert(store, &id.to_string()).await
}

/// Renew one ACME certificate now: new order, new key, same files, then deploy.
pub async fn renew(store: &ConfigStore, env: &AcmeEnv, key: &str) -> Result<CertRow> {
    let cert = certmgr::resolve_cert(store, key).await?;
    let a = sqlx::query(
        "SELECT domains, challenge, provider, key_type FROM acme_certs WHERE cert_id = ?",
    )
    .bind(cert.id)
    .fetch_optional(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("{e}")))?
    .ok_or_else(|| invalid("renew: this certificate does not come from ACME"))?;
    let domains: Vec<String> = serde_json::from_str(&a.get::<String, _>(0)).unwrap_or_default();
    let (challenge, provider) = (a.get::<String, _>(1), a.get::<String, _>(2));
    let spec = KeySpec::parse(&a.get::<String, _>(3))?;
    let was = cert.fingerprint.clone();
    sqlx::query("UPDATE acme_certs SET last_attempt = ? WHERE cert_id = ?")
        .bind(now())
        .bind(cert.id)
        .execute(store.pool()?)
        .await
        .ok();
    let res = obtain(store, env, &domains, &challenge, &provider, spec).await;
    let (pem, key_pem) = match res {
        Ok(v) => v,
        Err(e) => {
            let n: i64 = sqlx::query_scalar("SELECT renewals FROM acme_certs WHERE cert_id = ?")
                .bind(cert.id)
                .fetch_one(store.pool()?)
                .await
                .unwrap_or(0);
            // 1 h, 2 h, 4 h, 8 h, then every 12 h
            let backoff = (3600i64 << n.min(3)).min(12 * 3600);
            let _ = sqlx::query("UPDATE acme_certs SET status='failed', last_error=?, renew_after=? WHERE cert_id=?")
                .bind(e.to_string().chars().take(400).collect::<String>())
                .bind(now() + backoff)
                .bind(cert.id)
                .execute(store.pool()?)
                .await;
            audit_event(
                store,
                "acme_failed",
                &cert.name,
                "warning",
                format!("renewing {} failed: {e}", cert.name),
            )
            .await;
            return Err(e);
        }
    };
    let (leaf, chain) = split_chain(&pem);
    let info = certmgr::inspect(&leaf)?;
    write_cert_files(cert.id, &leaf, &chain, Some(&key_pem))?;
    sqlx::query("UPDATE pki_certs SET subject=?, sans=?, key_type=?, serial=?, fingerprint=?, not_before=?, not_after=?, warn_state='' WHERE id=?")
        .bind(&info.subject)
        .bind(serde_json::to_string(&info.sans).unwrap_or_default())
        .bind(&info.key_type)
        .bind(&info.serial)
        .bind(&info.fingerprint)
        .bind(info.not_before)
        .bind(info.not_after)
        .bind(cert.id)
        .execute(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("save certificate: {e}")))?;
    sqlx::query("UPDATE acme_certs SET status='valid', last_error='', renew_after=0, renewed_at=?, renewals=renewals+1 WHERE cert_id=?")
        .bind(now())
        .bind(cert.id)
        .execute(store.pool()?)
        .await
        .ok();
    let done = env.hooks.deployed(cert.id).await;
    audit_event(
        store,
        "acme_renewed",
        &cert.name,
        "info",
        format!(
            "acme_renewed: certificate {} renewed (serial {} -> {}), new expiry {}; deployed: {}",
            cert.name,
            cert.serial,
            info.serial,
            chrono::DateTime::from_timestamp(info.not_after, 0)
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_default(),
            if done.is_empty() {
                "nothing uses it".to_string()
            } else {
                done.join("; ")
            }
        ),
    )
    .await;
    tracing::info!(
        "acme_renewed: {} (fingerprint {} -> {})",
        cert.name,
        &was[..was.len().min(12)],
        &info.fingerprint[..info.fingerprint.len().min(12)]
    );
    certmgr::resolve_cert(store, &cert.id.to_string()).await
}

/// Certificates due for renewal now (name, id): auto-renew on, inside the
/// renewal window, past their back-off / jitter gate. A certificate that
/// just entered the window gets its gate set to a random moment within
/// `acme.jitter_secs`.
pub async fn due(store: &ConfigStore) -> Result<Vec<(i64, String)>> {
    let s = settings(store).await?;
    let n = now();
    let mut out = Vec::new();
    for c in certmgr::list_certs(store).await? {
        let Some(a) = &c.acme else { continue };
        if a["auto_renew"] != json!(true) || c.revoked_at.is_some() {
            continue;
        }
        // the window is `acme.renew_days`, but never more than a third of the certificate's
        // lifetime: a 6-day certificate renews with 2 days left, not on every pass of the task
        let window = (s.renew_days * 86400).min((c.not_after - c.not_before) / 3);
        if c.not_after - n > window {
            continue;
        }
        let gate: i64 = sqlx::query_scalar("SELECT renew_after FROM acme_certs WHERE cert_id = ?")
            .bind(c.id)
            .fetch_one(store.pool()?)
            .await
            .unwrap_or(0);
        if gate == 0 {
            // first sight inside the window: pick the jittered start
            let j = if s.jitter_secs > 0 {
                (u64::from_str_radix(&certmgr_random_hex(), 16).unwrap_or(0)
                    % (s.jitter_secs as u64)) as i64
            } else {
                0
            };
            let at = n + j;
            sqlx::query("UPDATE acme_certs SET renew_after = ? WHERE cert_id = ?")
                .bind(at.max(1))
                .bind(c.id)
                .execute(store.pool()?)
                .await
                .ok();
            if at > n {
                continue;
            }
        } else if gate > n {
            continue;
        }
        out.push((c.id, c.name.clone()));
    }
    Ok(out)
}

fn certmgr_random_hex() -> String {
    use std::io::Read;
    let mut b = [0u8; 4];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Renew everything that is due. Returns (name, error) per failure.
pub async fn renew_due(store: &ConfigStore, env: &AcmeEnv) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let list = match due(store).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("ACME: {e}");
            return out;
        }
    };
    for (id, name) in list {
        match renew(store, env, &id.to_string()).await {
            Ok(_) => out.push((name, None)),
            Err(e) => out.push((name, Some(e.to_string()))),
        }
    }
    out
}

/// Where a certificate's files live (for the hooks).
pub fn files_of(id: i64) -> (PathBuf, PathBuf) {
    (
        cert_dir(id).join("fullchain.pem"),
        cert_dir(id).join("key.pem"),
    )
}

#[cfg(test)]
mod tests;
