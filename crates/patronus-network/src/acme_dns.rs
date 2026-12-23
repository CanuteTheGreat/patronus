//! DNS-01 providers for ACME: create and remove the `_acme-challenge` TXT
//! record at the DNS host that serves the domain.
//!
//! One small trait ([`DnsProvider`]); the HTTP providers (Cloudflare,
//! DigitalOcean, GoDaddy, Route 53, Google Cloud DNS) speak through the
//! [`Http`] trait so tests check the exact request shapes against fakes, and
//! the lane runs Cloudflare against a mock server. RFC 2136 (any BIND /
//! Knot / PowerDNS that takes TSIG-signed dynamic updates) uses `nsupdate`.
//!
//! A provider's secret (API token, key pair, service-account JSON, TSIG key)
//! is read from a 0600 file under `<pki>/acme/secrets/<provider name>`; it
//! never appears in the database, in an API answer, in a log or in `ps`.

use crate::acme_http::{hdrs, Http, HttpResp};
use crate::certmgr::{self, mkdir_private, pki_dir, write_file};
use async_trait::async_trait;
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Provider kinds this build knows.
pub const KINDS: &[&str] = &[
    "cloudflare",
    "digitalocean",
    "godaddy",
    "route53",
    "gcloud",
    "rfc2136",
];

#[async_trait]
pub trait DnsProvider: Send + Sync {
    fn kind(&self) -> &'static str;
    /// Create the TXT record `fqdn` (no trailing dot) = `value`. Returns a
    /// handle for [`DnsProvider::cleanup`].
    async fn present(&self, fqdn: &str, value: &str) -> Result<String>;
    async fn cleanup(&self, fqdn: &str, value: &str, handle: &str) -> Result<()>;
}

pub fn secrets_dir() -> PathBuf {
    pki_dir().join("acme").join("secrets")
}

fn check_provider_name(n: &str) -> Result<()> {
    if n.is_empty()
        || n.len() > 48
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(certmgr::invalid(
            "provider name: 1 to 48 letters, digits, '_' or '-'",
        ));
    }
    Ok(())
}

pub fn write_secret(name: &str, secret: &str) -> Result<()> {
    check_provider_name(name)?;
    if secret.trim().is_empty() {
        return Err(certmgr::invalid("secret: it is empty"));
    }
    mkdir_private(&secrets_dir())?;
    write_file(&secrets_dir().join(name), secret.trim().as_bytes(), 0o600)
}

pub fn read_secret(name: &str) -> Result<String> {
    check_provider_name(name)?;
    std::fs::read_to_string(secrets_dir().join(name))
        .map(|s| s.trim().to_string())
        .map_err(|_| {
            Error::Config(format!(
                "the secret of DNS provider {name:?} is not stored (set it again)"
            ))
        })
}

pub fn delete_secret(name: &str) {
    if check_provider_name(name).is_ok() {
        let _ = std::fs::remove_file(secrets_dir().join(name));
    }
}

/// Name relative to `zone` (`_acme-challenge.www.example.com` in zone
/// `example.com` -> `_acme-challenge.www`).
pub fn relative_name(fqdn: &str, zone: &str) -> Result<String> {
    let (f, z) = (
        fqdn.trim_end_matches('.').to_ascii_lowercase(),
        zone.trim_end_matches('.').to_ascii_lowercase(),
    );
    f.strip_suffix(&format!(".{z}"))
        .map(String::from)
        .ok_or_else(|| certmgr::invalid(format!("domain: {fqdn} is not inside the zone {zone}")))
}

fn cfg_str(c: &Value, k: &str) -> String {
    c.get(k)
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn api_base(c: &Value, default: &str) -> Result<String> {
    let u = cfg_str(c, "api_url");
    let u = if u.is_empty() { default.to_string() } else { u };
    if !(u.starts_with("https://") || u.starts_with("http://")) || u.contains([' ', '"', '\n']) {
        return Err(certmgr::invalid("api_url: an http(s) URL"));
    }
    Ok(u.trim_end_matches('/').to_string())
}

fn fail(provider: &str, what: &str, r: &HttpResp) -> Error {
    // the body of a failed API call names the problem and never echoes our token
    let b = r.text();
    let b: String = b.chars().take(300).collect();
    Error::Service(format!(
        "{provider}: {what} failed (HTTP {}): {}",
        r.status,
        b.trim()
    ))
}

fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Build a provider from its stored row.
pub fn build(
    kind: &str,
    config: &Value,
    secret: &str,
    http: Arc<dyn Http>,
    runner: Arc<dyn CmdRunner>,
) -> Result<Box<dyn DnsProvider>> {
    Ok(match kind {
        "cloudflare" => Box::new(Cloudflare::new(config, secret, http)?),
        "digitalocean" => Box::new(DigitalOcean::new(config, secret, http)?),
        "godaddy" => Box::new(GoDaddy::new(config, secret, http)?),
        "route53" => Box::new(Route53::new(config, secret, http)?),
        "gcloud" => Box::new(GCloud::new(config, secret, http, runner)?),
        "rfc2136" => Box::new(Rfc2136::new(config, secret, runner)?),
        o => {
            return Err(certmgr::invalid(format!(
                "provider kind {o:?}: one of {KINDS:?}"
            )))
        }
    })
}

/// Check a provider configuration without a secret (the API calls this when
/// the provider is saved).
pub fn validate(kind: &str, config: &Value) -> Result<()> {
    let dummy = Arc::new(crate::acme_http::CurlHttp::default());
    let secret = match kind {
        "godaddy" => "k:s",
        "route53" => "AKID:secret",
        "gcloud" => "{\"client_email\":\"a@b\",\"private_key\":\"x\",\"token_uri\":\"https://t\"}",
        "rfc2136" => "c2VjcmV0",
        _ => "x",
    };
    build(kind, config, secret, dummy, Arc::new(SystemRunner)).map(|_| ())
}

// ---------------------------------------------------------------------------
// Cloudflare
// ---------------------------------------------------------------------------

pub struct Cloudflare {
    http: Arc<dyn Http>,
    token: String,
    api: String,
    zone_id: String,
    zone: String,
}

impl Cloudflare {
    pub fn new(c: &Value, token: &str, http: Arc<dyn Http>) -> Result<Self> {
        Ok(Self {
            http,
            token: token.trim().to_string(),
            api: api_base(c, "https://api.cloudflare.com/client/v4")?,
            zone_id: cfg_str(c, "zone_id"),
            zone: cfg_str(c, "zone"),
        })
    }
    fn auth(&self) -> Vec<(String, String)> {
        hdrs(&[
            ("Authorization", &format!("Bearer {}", self.token)),
            ("Content-Type", "application/json"),
        ])
    }
    async fn zone_for(&self, fqdn: &str) -> Result<String> {
        if !self.zone_id.is_empty() {
            return Ok(self.zone_id.clone());
        }
        // the zone is named, or found by walking up the labels of the name
        let labels: Vec<&str> = fqdn
            .trim_end_matches('.')
            .trim_start_matches("_acme-challenge.")
            .split('.')
            .collect();
        let mut cands: Vec<String> = Vec::new();
        if !self.zone.is_empty() {
            cands.push(self.zone.clone());
        } else {
            for i in 0..labels.len().saturating_sub(1) {
                cands.push(labels[i..].join("."));
            }
        }
        for z in cands {
            let r = self
                .http
                .send(
                    "GET",
                    &format!("{}/zones?name={}", self.api, urlenc(&z)),
                    &self.auth(),
                    None,
                )
                .await?;
            if !r.ok() {
                return Err(fail("Cloudflare", "zone lookup", &r));
            }
            if let Some(id) = r.json()["result"][0]["id"].as_str() {
                return Ok(id.to_string());
            }
        }
        Err(Error::Service(format!(
            "Cloudflare: no zone for {fqdn} is reachable with this token (name the zone in the provider settings)"
        )))
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    fn kind(&self) -> &'static str {
        "cloudflare"
    }
    async fn present(&self, fqdn: &str, value: &str) -> Result<String> {
        let zid = self.zone_for(fqdn).await?;
        let body = json!({"type": "TXT", "name": fqdn, "content": value, "ttl": 120}).to_string();
        let r = self
            .http
            .send(
                "POST",
                &format!("{}/zones/{zid}/dns_records", self.api),
                &self.auth(),
                Some(body.as_bytes()),
            )
            .await?;
        let j = r.json();
        if !r.ok() || j["success"] == json!(false) {
            return Err(fail("Cloudflare", "creating the TXT record", &r));
        }
        let rid = j["result"]["id"].as_str().unwrap_or_default();
        Ok(format!("{zid}/{rid}"))
    }
    async fn cleanup(&self, _fqdn: &str, _value: &str, handle: &str) -> Result<()> {
        let Some((zid, rid)) = handle.split_once('/') else {
            return Ok(());
        };
        if rid.is_empty() {
            return Ok(());
        }
        let r = self
            .http
            .send(
                "DELETE",
                &format!("{}/zones/{zid}/dns_records/{rid}", self.api),
                &self.auth(),
                None,
            )
            .await?;
        if !r.ok() {
            return Err(fail("Cloudflare", "removing the TXT record", &r));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DigitalOcean
// ---------------------------------------------------------------------------

pub struct DigitalOcean {
    http: Arc<dyn Http>,
    token: String,
    api: String,
    domain: String,
}

impl DigitalOcean {
    pub fn new(c: &Value, token: &str, http: Arc<dyn Http>) -> Result<Self> {
        let domain = cfg_str(c, "domain");
        if domain.is_empty() {
            return Err(certmgr::invalid(
                "DigitalOcean: set \"domain\" (the zone, e.g. example.com)",
            ));
        }
        Ok(Self {
            http,
            token: token.trim().into(),
            api: api_base(c, "https://api.digitalocean.com")?,
            domain,
        })
    }
    fn auth(&self) -> Vec<(String, String)> {
        hdrs(&[
            ("Authorization", &format!("Bearer {}", self.token)),
            ("Content-Type", "application/json"),
        ])
    }
}

#[async_trait]
impl DnsProvider for DigitalOcean {
    fn kind(&self) -> &'static str {
        "digitalocean"
    }
    async fn present(&self, fqdn: &str, value: &str) -> Result<String> {
        let rel = relative_name(fqdn, &self.domain)?;
        let body = json!({"type": "TXT", "name": rel, "data": value, "ttl": 30}).to_string();
        let r = self
            .http
            .send(
                "POST",
                &format!("{}/v2/domains/{}/records", self.api, self.domain),
                &self.auth(),
                Some(body.as_bytes()),
            )
            .await?;
        if !r.ok() {
            return Err(fail("DigitalOcean", "creating the TXT record", &r));
        }
        Ok(r.json()["domain_record"]["id"]
            .to_string()
            .trim_matches('"')
            .to_string())
    }
    async fn cleanup(&self, _fqdn: &str, _value: &str, handle: &str) -> Result<()> {
        if handle.is_empty() || handle == "null" {
            return Ok(());
        }
        let r = self
            .http
            .send(
                "DELETE",
                &format!("{}/v2/domains/{}/records/{handle}", self.api, self.domain),
                &self.auth(),
                None,
            )
            .await?;
        if !r.ok() {
            return Err(fail("DigitalOcean", "removing the TXT record", &r));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// GoDaddy
// ---------------------------------------------------------------------------

pub struct GoDaddy {
    http: Arc<dyn Http>,
    key: String,
    api: String,
    domain: String,
}

impl GoDaddy {
    /// `secret` = `key:secret` of the developer API key.
    pub fn new(c: &Value, secret: &str, http: Arc<dyn Http>) -> Result<Self> {
        let domain = cfg_str(c, "domain");
        if domain.is_empty() {
            return Err(certmgr::invalid(
                "GoDaddy: set \"domain\" (the zone, e.g. example.com)",
            ));
        }
        if !secret.contains(':') {
            return Err(certmgr::invalid(
                "GoDaddy: the secret is KEY:SECRET of the API key",
            ));
        }
        Ok(Self {
            http,
            key: secret.trim().into(),
            api: api_base(c, "https://api.godaddy.com")?,
            domain,
        })
    }
    fn auth(&self) -> Vec<(String, String)> {
        hdrs(&[
            ("Authorization", &format!("sso-key {}", self.key)),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ])
    }
}

#[async_trait]
impl DnsProvider for GoDaddy {
    fn kind(&self) -> &'static str {
        "godaddy"
    }
    async fn present(&self, fqdn: &str, value: &str) -> Result<String> {
        let rel = relative_name(fqdn, &self.domain)?;
        // PATCH adds a record and keeps the others (a wildcard order needs two TXT values at one name)
        let body = json!([{"type": "TXT", "name": rel, "data": value, "ttl": 600}]).to_string();
        let r = self
            .http
            .send(
                "PATCH",
                &format!("{}/v1/domains/{}/records", self.api, self.domain),
                &self.auth(),
                Some(body.as_bytes()),
            )
            .await?;
        if !r.ok() {
            return Err(fail("GoDaddy", "creating the TXT record", &r));
        }
        Ok(rel)
    }
    async fn cleanup(&self, _fqdn: &str, _value: &str, handle: &str) -> Result<()> {
        let r = self
            .http
            .send(
                "DELETE",
                &format!(
                    "{}/v1/domains/{}/records/TXT/{}",
                    self.api,
                    self.domain,
                    urlenc(handle)
                ),
                &self.auth(),
                None,
            )
            .await?;
        if !r.ok() {
            return Err(fail("GoDaddy", "removing the TXT record", &r));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// shared: a record set that holds several TXT values (Route 53, Google)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RrSets(Mutex<HashMap<String, Vec<String>>>);

impl RrSets {
    /// Add `value`; returns (values before, values after).
    fn add(&self, fqdn: &str, value: &str) -> (Vec<String>, Vec<String>) {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let e = m.entry(fqdn.to_string()).or_default();
        let before = e.clone();
        if !e.iter().any(|v| v == value) {
            e.push(value.to_string());
        }
        (before, e.clone())
    }
    fn remove(&self, fqdn: &str, value: &str) -> (Vec<String>, Vec<String>) {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let e = m.entry(fqdn.to_string()).or_default();
        let before = e.clone();
        e.retain(|v| v != value);
        let after = e.clone();
        if after.is_empty() {
            m.remove(fqdn);
        }
        (before, after)
    }
}

fn txt_quote(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

// ---------------------------------------------------------------------------
// Route 53 (AWS Signature Version 4)
// ---------------------------------------------------------------------------

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > 64 {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let (mut ipad, mut opad) = (vec![0x36u8; 64], vec![0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut h = Sha256::new();
    h.update(&ipad);
    h.update(msg);
    let inner = h.finalize();
    let mut h = Sha256::new();
    h.update(&opad);
    h.update(inner);
    h.finalize().to_vec()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// AWS Signature V4. `headers` are the headers to sign (name, value; any
/// case, must include `host` and `x-amz-date`). Returns the `Authorization`
/// header value.
#[allow(clippy::too_many_arguments)]
pub fn sigv4_authorization(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    amz_date: &str,
) -> String {
    let mut hs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                v.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    hs.sort();
    let canon_headers: String = hs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed = hs
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let creq = format!(
        "{method}\n{path}\n{query}\n{canon_headers}\n{signed}\n{}",
        hex(&Sha256::digest(payload))
    );
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(creq.as_bytes()))
    );
    let k = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k = hmac_sha256(&k, region.as_bytes());
    let k = hmac_sha256(&k, service.as_bytes());
    let k = hmac_sha256(&k, b"aws4_request");
    let sig = hex(&hmac_sha256(&k, sts.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"
    )
}

pub struct Route53 {
    http: Arc<dyn Http>,
    akid: String,
    secret: String,
    session: String,
    api: String,
    zone_id: String,
    zone: String,
    sets: RrSets,
    /// Test hook: fixed `YYYYMMDDTHHMMSSZ`.
    pub fixed_date: Option<String>,
    pub sync_wait_secs: u64,
}

fn xml_text(x: &str, tag: &str) -> Option<String> {
    let (o, c) = (format!("<{tag}>"), format!("</{tag}>"));
    let a = x.find(&o)? + o.len();
    let b = x[a..].find(&c)? + a;
    Some(x[a..b].to_string())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

impl Route53 {
    /// `secret` = `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`.
    pub fn new(c: &Value, secret: &str, http: Arc<dyn Http>) -> Result<Self> {
        let p: Vec<&str> = secret.trim().splitn(3, ':').collect();
        if p.len() < 2 || p[0].is_empty() || p[1].is_empty() {
            return Err(certmgr::invalid(
                "Route 53: the secret is ACCESS_KEY_ID:SECRET_ACCESS_KEY",
            ));
        }
        let (zone_id, zone) = (cfg_str(c, "zone_id"), cfg_str(c, "zone"));
        if zone_id.is_empty() && zone.is_empty() {
            return Err(certmgr::invalid(
                "Route 53: set \"zone\" (example.com) or \"zone_id\"",
            ));
        }
        Ok(Self {
            http,
            akid: p[0].into(),
            secret: p[1].into(),
            session: p.get(2).map(|s| s.to_string()).unwrap_or_default(),
            api: api_base(c, "https://route53.amazonaws.com")?,
            zone_id,
            zone,
            sets: RrSets::default(),
            fixed_date: None,
            sync_wait_secs: 120,
        })
    }
    fn host(&self) -> String {
        self.api
            .split("://")
            .nth(1)
            .unwrap_or_default()
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string()
    }
    async fn call(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: Option<&str>,
    ) -> Result<HttpResp> {
        let date = self
            .fixed_date
            .clone()
            .unwrap_or_else(|| chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string());
        let host = self.host();
        let mut sign: Vec<(&str, &str)> = vec![("host", &host), ("x-amz-date", &date)];
        if !self.session.is_empty() {
            sign.push(("x-amz-security-token", &self.session));
        }
        if body.is_some() {
            sign.push(("content-type", "text/xml"));
        }
        let auth = sigv4_authorization(
            method,
            path,
            query,
            &sign,
            body.unwrap_or("").as_bytes(),
            &self.akid,
            &self.secret,
            "us-east-1",
            "route53",
            &date,
        );
        let mut h: Vec<(String, String)> = sign
            .iter()
            .filter(|(k, _)| *k != "host")
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        h.push(("Authorization".into(), auth));
        let url = if query.is_empty() {
            format!("{}{path}", self.api)
        } else {
            format!("{}{path}?{query}", self.api)
        };
        self.http
            .send(method, &url, &h, body.map(|b| b.as_bytes()))
            .await
    }
    async fn zone_for(&self) -> Result<String> {
        if !self.zone_id.is_empty() {
            return Ok(self.zone_id.trim_start_matches("/hostedzone/").to_string());
        }
        let dns = format!("{}.", self.zone.trim_end_matches('.'));
        let r = self
            .call(
                "GET",
                "/2013-04-01/hostedzonesbyname",
                &format!("dnsname={}&maxitems=1", urlenc(&dns)),
                None,
            )
            .await?;
        if !r.ok() {
            return Err(fail("Route 53", "zone lookup", &r));
        }
        let x = r.text();
        let name = xml_text(&x, "Name").unwrap_or_default();
        if !name.eq_ignore_ascii_case(&dns) {
            return Err(Error::Service(format!(
                "Route 53: no hosted zone named {} for these credentials",
                self.zone
            )));
        }
        let id = xml_text(&x, "Id").unwrap_or_default();
        Ok(id.trim_start_matches("/hostedzone/").to_string())
    }
    fn change_xml(action: &str, fqdn: &str, values: &[String]) -> String {
        let rr: String = values
            .iter()
            .map(|v| {
                format!(
                    "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                    xml_escape(&txt_quote(v))
                )
            })
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>{action}</Action><ResourceRecordSet><Name>{}.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>{rr}</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
            xml_escape(fqdn)
        )
    }
    async fn change(&self, zid: &str, xml: &str) -> Result<()> {
        let r = self
            .call(
                "POST",
                &format!("/2013-04-01/hostedzone/{zid}/rrset/"),
                "",
                Some(xml),
            )
            .await?;
        if !r.ok() {
            return Err(fail("Route 53", "changing the record set", &r));
        }
        // wait until the change is INSYNC (every Route 53 name server has it)
        let x = r.text();
        if let Some(cid) = xml_text(&x, "Id").map(|i| i.trim_start_matches("/change/").to_string())
        {
            let end =
                std::time::Instant::now() + std::time::Duration::from_secs(self.sync_wait_secs);
            loop {
                let s = self
                    .call("GET", &format!("/2013-04-01/change/{cid}"), "", None)
                    .await?;
                if xml_text(&s.text(), "Status").as_deref() == Some("INSYNC")
                    || std::time::Instant::now() >= end
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for Route53 {
    fn kind(&self) -> &'static str {
        "route53"
    }
    async fn present(&self, fqdn: &str, value: &str) -> Result<String> {
        let zid = self.zone_for().await?;
        let (_, after) = self.sets.add(fqdn, value);
        self.change(&zid, &Self::change_xml("UPSERT", fqdn, &after))
            .await?;
        Ok(zid)
    }
    async fn cleanup(&self, fqdn: &str, value: &str, handle: &str) -> Result<()> {
        let (before, after) = self.sets.remove(fqdn, value);
        if before.is_empty() {
            return Ok(());
        }
        let xml = if after.is_empty() {
            Self::change_xml("DELETE", fqdn, &before)
        } else {
            Self::change_xml("UPSERT", fqdn, &after)
        };
        self.change(handle, &xml).await
    }
}

// ---------------------------------------------------------------------------
// Google Cloud DNS (service account, OAuth JWT bearer)
// ---------------------------------------------------------------------------

/// Runs external programs (`nsupdate`, `openssl` for the JWT) so tests can fake them.
#[async_trait]
pub trait CmdRunner: Send + Sync {
    /// Returns stdout. `files` are written 0600 first (name, content) into a
    /// private temp dir whose path replaces `{dir}` in `args`.
    async fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
        files: &[(String, Vec<u8>)],
    ) -> Result<Vec<u8>>;
}

pub struct SystemRunner;

#[async_trait]
impl CmdRunner for SystemRunner {
    async fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
        files: &[(String, Vec<u8>)],
    ) -> Result<Vec<u8>> {
        let dir = pki_dir().join(format!(".run-{}-{}", std::process::id(), certmgr::now()));
        mkdir_private(&dir)?;
        let (program, args, stdin, files) = (
            program.to_string(),
            args.to_vec(),
            stdin.to_vec(),
            files.to_vec(),
        );
        let d2 = dir.clone();
        let r = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            use std::io::Write;
            for (n, c) in &files {
                write_file(&d2.join(n), c, 0o600)?;
            }
            let args: Vec<String> = args
                .iter()
                .map(|a| a.replace("{dir}", d2.to_str().unwrap_or_default()))
                .collect();
            let mut child = std::process::Command::new(&program)
                .args(&args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| {
                    Error::Service(format!(
                        "this DNS provider needs the {program} program: {e}"
                    ))
                })?;
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(&stdin);
            }
            let out = child
                .wait_with_output()
                .map_err(|e| Error::Service(format!("{program}: {e}")))?;
            if out.status.success() {
                Ok(out.stdout)
            } else {
                let e = String::from_utf8_lossy(&out.stderr);
                let o = String::from_utf8_lossy(&out.stdout);
                Err(Error::Service(format!(
                    "{program} failed: {} {}",
                    e.trim(),
                    o.trim()
                )))
            }
        })
        .await
        .map_err(|e| Error::Service(format!("{e}")))?;
        let _ = std::fs::remove_dir_all(&dir);
        r
    }
}

pub fn b64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub struct GCloud {
    http: Arc<dyn Http>,
    runner: Arc<dyn CmdRunner>,
    sa: Value,
    api: String,
    project: String,
    zone: String,
    sets: RrSets,
    pub fixed_time: Option<i64>,
}

impl GCloud {
    /// `secret` = the service-account key file (JSON).
    pub fn new(
        c: &Value,
        secret: &str,
        http: Arc<dyn Http>,
        runner: Arc<dyn CmdRunner>,
    ) -> Result<Self> {
        let sa: Value = serde_json::from_str(secret).map_err(|_| {
            certmgr::invalid("Google Cloud DNS: the secret is the service account's JSON key file")
        })?;
        for k in ["client_email", "private_key", "token_uri"] {
            if sa
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .is_empty()
            {
                return Err(certmgr::invalid(format!(
                    "Google Cloud DNS: the key file has no {k}"
                )));
            }
        }
        let (project, zone) = (cfg_str(c, "project"), cfg_str(c, "zone"));
        if project.is_empty() || zone.is_empty() {
            return Err(certmgr::invalid(
                "Google Cloud DNS: set \"project\" and \"zone\" (the managed zone's name)",
            ));
        }
        Ok(Self {
            http,
            runner,
            sa,
            api: api_base(c, "https://dns.googleapis.com")?,
            project,
            zone,
            sets: RrSets::default(),
            fixed_time: None,
        })
    }
    async fn token(&self) -> Result<String> {
        let iat = self.fixed_time.unwrap_or_else(certmgr::now);
        let hdr = b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = b64url(
            json!({
                "iss": self.sa["client_email"],
                "scope": "https://www.googleapis.com/auth/ndev.clouddns.readwrite",
                "aud": self.sa["token_uri"],
                "iat": iat, "exp": iat + 3600
            })
            .to_string()
            .as_bytes(),
        );
        let input = format!("{hdr}.{claims}");
        let key = self.sa["private_key"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let sig = self
            .runner
            .run(
                "openssl",
                &[
                    "dgst".into(),
                    "-sha256".into(),
                    "-sign".into(),
                    "{dir}/k.pem".into(),
                ],
                input.as_bytes(),
                &[("k.pem".into(), key.into_bytes())],
            )
            .await?;
        let jwt = format!("{input}.{}", b64url(&sig));
        let body = format!(
            "grant_type={}&assertion={jwt}",
            urlenc("urn:ietf:params:oauth:grant-type:jwt-bearer")
        );
        let uri = self.sa["token_uri"].as_str().unwrap_or_default();
        let r = self
            .http
            .send(
                "POST",
                uri,
                &hdrs(&[("Content-Type", "application/x-www-form-urlencoded")]),
                Some(body.as_bytes()),
            )
            .await?;
        if !r.ok() {
            return Err(fail("Google Cloud DNS", "getting an access token", &r));
        }
        r.json()["access_token"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| {
                Error::Service("Google Cloud DNS: the token answer has no access_token".into())
            })
    }
    fn rrset(fqdn: &str, values: &[String]) -> Value {
        json!({"name": format!("{fqdn}."), "type": "TXT", "ttl": 60, "rrdatas": values.iter().map(|v| txt_quote(v)).collect::<Vec<_>>()})
    }
    async fn change(&self, body: Value) -> Result<()> {
        let tok = self.token().await?;
        let r = self
            .http
            .send(
                "POST",
                &format!(
                    "{}/dns/v1/projects/{}/managedZones/{}/changes",
                    self.api, self.project, self.zone
                ),
                &hdrs(&[
                    ("Authorization", &format!("Bearer {tok}")),
                    ("Content-Type", "application/json"),
                ]),
                Some(body.to_string().as_bytes()),
            )
            .await?;
        if !r.ok() {
            return Err(fail("Google Cloud DNS", "changing the record set", &r));
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for GCloud {
    fn kind(&self) -> &'static str {
        "gcloud"
    }
    async fn present(&self, fqdn: &str, value: &str) -> Result<String> {
        let (before, after) = self.sets.add(fqdn, value);
        let mut b = json!({"additions": [Self::rrset(fqdn, &after)]});
        if !before.is_empty() {
            b["deletions"] = json!([Self::rrset(fqdn, &before)]);
        }
        self.change(b).await?;
        Ok(String::new())
    }
    async fn cleanup(&self, fqdn: &str, value: &str, _h: &str) -> Result<()> {
        let (before, after) = self.sets.remove(fqdn, value);
        if before.is_empty() {
            return Ok(());
        }
        let mut b = json!({"deletions": [Self::rrset(fqdn, &before)]});
        if !after.is_empty() {
            b["additions"] = json!([Self::rrset(fqdn, &after)]);
        }
        self.change(b).await
    }
}

// ---------------------------------------------------------------------------
// RFC 2136 dynamic update (nsupdate, TSIG)
// ---------------------------------------------------------------------------

pub struct Rfc2136 {
    runner: Arc<dyn CmdRunner>,
    server: String,
    port: u16,
    zone: String,
    key_name: String,
    algorithm: String,
    secret: String,
}

fn dns_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

impl Rfc2136 {
    /// `secret` = the TSIG key, base64.
    pub fn new(c: &Value, secret: &str, runner: Arc<dyn CmdRunner>) -> Result<Self> {
        let server = cfg_str(c, "server");
        let zone = cfg_str(c, "zone");
        let key_name = cfg_str(c, "key_name");
        let alg = cfg_str(c, "algorithm");
        let algorithm = if alg.is_empty() {
            "hmac-sha256".to_string()
        } else {
            alg
        };
        let port = c.get("port").and_then(|p| p.as_u64()).unwrap_or(53);
        if !dns_word(&server) || !dns_word(&zone) || !dns_word(&key_name) {
            return Err(certmgr::invalid(
                "RFC 2136: set \"server\", \"zone\" and \"key_name\" (host names / addresses only)",
            ));
        }
        if ![
            "hmac-sha256",
            "hmac-sha384",
            "hmac-sha512",
            "hmac-sha1",
            "hmac-md5",
        ]
        .contains(&algorithm.as_str())
        {
            return Err(certmgr::invalid(
                "RFC 2136: algorithm hmac-sha256, hmac-sha384, hmac-sha512 or hmac-sha1",
            ));
        }
        let secret = secret.trim().to_string();
        if secret.is_empty()
            || !secret
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        {
            return Err(certmgr::invalid(
                "RFC 2136: the secret is the TSIG key in base64",
            ));
        }
        Ok(Self {
            runner,
            server,
            port: port.min(65535) as u16,
            zone,
            key_name,
            algorithm,
            secret,
        })
    }
    pub fn script(&self, action: &str, fqdn: &str, value: &str) -> Result<String> {
        if !dns_word(fqdn) || value.contains(['"', '\n', '\\']) {
            return Err(certmgr::invalid("RFC 2136: bad record"));
        }
        let upd = if action == "add" {
            format!("update add {fqdn}. 120 TXT \"{value}\"")
        } else {
            format!("update delete {fqdn}. TXT \"{value}\"")
        };
        Ok(format!(
            "server {} {}\nzone {}.\n{upd}\nsend\n",
            self.server,
            self.port,
            self.zone.trim_end_matches('.')
        ))
    }
    pub fn key_file(&self) -> String {
        format!(
            "key \"{}\" {{ algorithm {}; secret \"{}\"; }};\n",
            self.key_name, self.algorithm, self.secret
        )
    }
    async fn run(&self, action: &str, fqdn: &str, value: &str) -> Result<()> {
        let script = self.script(action, fqdn, value)?;
        self.runner
            .run(
                "nsupdate",
                &["-k".into(), "{dir}/tsig.key".into()],
                script.as_bytes(),
                &[("tsig.key".into(), self.key_file().into_bytes())],
            )
            .await
            .map(|_| ())
    }
}

#[async_trait]
impl DnsProvider for Rfc2136 {
    fn kind(&self) -> &'static str {
        "rfc2136"
    }
    async fn present(&self, fqdn: &str, value: &str) -> Result<String> {
        self.run("add", fqdn, value).await?;
        Ok(String::new())
    }
    async fn cleanup(&self, fqdn: &str, value: &str, _h: &str) -> Result<()> {
        self.run("delete", fqdn, value).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme_http::fake::{json_resp, FakeHttp};

    fn http_ok() -> Arc<FakeHttp> {
        Arc::new(FakeHttp::new(|r| {
            if r.method == "GET" && r.url.contains("/zones?name=") {
                if r.url.ends_with("name=example.com") {
                    json_resp(200, json!({"success": true, "result": [{"id": "ZONE1"}]}))
                } else {
                    json_resp(200, json!({"success": true, "result": []}))
                }
            } else {
                json_resp(200, json!({"success": true, "result": {"id": "REC9"}}))
            }
        }))
    }

    #[tokio::test]
    async fn cloudflare_finds_the_zone_and_creates_then_deletes_the_txt_record() {
        let h = http_ok();
        let cf = Cloudflare::new(
            &json!({"api_url": "http://cf.test/client/v4"}),
            "tok-123",
            h.clone(),
        )
        .unwrap();
        let handle = cf
            .present("_acme-challenge.www.example.com", "VALUE")
            .await
            .unwrap();
        assert_eq!(handle, "ZONE1/REC9");
        cf.cleanup("_acme-challenge.www.example.com", "VALUE", &handle)
            .await
            .unwrap();
        let rq = h.requests();
        // walks up: www.example.com, example.com (found)
        assert_eq!(
            rq[0].url,
            "http://cf.test/client/v4/zones?name=www.example.com"
        );
        assert_eq!(rq[1].url, "http://cf.test/client/v4/zones?name=example.com");
        assert_eq!(rq[2].method, "POST");
        assert_eq!(
            rq[2].url,
            "http://cf.test/client/v4/zones/ZONE1/dns_records"
        );
        let b: Value = serde_json::from_str(&rq[2].body).unwrap();
        assert_eq!(
            b,
            json!({"type":"TXT","name":"_acme-challenge.www.example.com","content":"VALUE","ttl":120})
        );
        assert!(rq[2]
            .headers
            .contains(&("Authorization".into(), "Bearer tok-123".into())));
        assert_eq!(rq[3].method, "DELETE");
        assert_eq!(
            rq[3].url,
            "http://cf.test/client/v4/zones/ZONE1/dns_records/REC9"
        );
        // the token is never in a URL
        assert!(rq.iter().all(|r| !r.url.contains("tok-123")));
    }

    #[tokio::test]
    async fn cloudflare_errors_name_the_step_and_not_the_token() {
        let h = Arc::new(FakeHttp::new(|_| {
            json_resp(
                403,
                json!({"success": false, "errors": [{"code": 9109, "message": "Invalid access token"}]}),
            )
        }));
        let cf = Cloudflare::new(&json!({"zone_id": "Z"}), "sekrit-token", h).unwrap();
        let e = cf
            .present("_acme-challenge.example.com", "V")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("creating the TXT record")
                && e.contains("403")
                && e.contains("Invalid access token"),
            "{e}"
        );
        assert!(!e.contains("sekrit-token"));
    }

    #[tokio::test]
    async fn digitalocean_uses_the_relative_name() {
        let h = Arc::new(FakeHttp::new(|_| {
            json_resp(201, json!({"domain_record": {"id": 4242}}))
        }));
        let p = DigitalOcean::new(
            &json!({"domain": "example.com", "api_url": "http://do.test"}),
            "dop_v1_x",
            h.clone(),
        )
        .unwrap();
        let hd = p
            .present("_acme-challenge.www.example.com", "V")
            .await
            .unwrap();
        assert_eq!(hd, "4242");
        p.cleanup("", "", &hd).await.unwrap();
        let rq = h.requests();
        assert_eq!(rq[0].url, "http://do.test/v2/domains/example.com/records");
        assert_eq!(
            serde_json::from_str::<Value>(&rq[0].body).unwrap(),
            json!({"type":"TXT","name":"_acme-challenge.www","data":"V","ttl":30})
        );
        assert_eq!(rq[1].method, "DELETE");
        assert_eq!(
            rq[1].url,
            "http://do.test/v2/domains/example.com/records/4242"
        );
        assert!(p.present("_acme-challenge.other.org", "V").await.is_err());
    }

    #[tokio::test]
    async fn godaddy_appends_with_patch_and_signs_with_the_key_pair() {
        let h = Arc::new(FakeHttp::new(|_| HttpResp {
            status: 200,
            ..Default::default()
        }));
        let p = GoDaddy::new(
            &json!({"domain": "example.com", "api_url": "http://gd.test"}),
            "KEY:SECRET",
            h.clone(),
        )
        .unwrap();
        let hd = p.present("_acme-challenge.example.com", "V").await.unwrap();
        p.cleanup("", "", &hd).await.unwrap();
        let rq = h.requests();
        assert_eq!(
            (rq[0].method.as_str(), rq[0].url.as_str()),
            ("PATCH", "http://gd.test/v1/domains/example.com/records")
        );
        assert_eq!(
            serde_json::from_str::<Value>(&rq[0].body).unwrap(),
            json!([{"type":"TXT","name":"_acme-challenge","data":"V","ttl":600}])
        );
        assert!(rq[0]
            .headers
            .contains(&("Authorization".into(), "sso-key KEY:SECRET".into())));
        assert_eq!(
            (rq[1].method.as_str(), rq[1].url.as_str()),
            (
                "DELETE",
                "http://gd.test/v1/domains/example.com/records/TXT/_acme-challenge"
            )
        );
        assert!(GoDaddy::new(&json!({"domain": "example.com"}), "nocolon", http_ok()).is_err());
    }

    #[test]
    fn hmac_matches_rfc4231_and_sigv4_matches_the_aws_documentation_example() {
        // RFC 4231 test case 2
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // AWS "Signature Version 4 signing process" worked example (IAM ListUsers)
        let auth = sigv4_authorization(
            "GET",
            "/",
            "Action=ListUsers&Version=2010-05-08",
            &[
                (
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                ),
                ("host", "iam.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
            ],
            b"",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "iam",
            "20150830T123600Z",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[tokio::test]
    async fn route53_upserts_two_values_at_one_name_and_deletes_when_empty() {
        let h = Arc::new(FakeHttp::new(|r| {
            if r.url.contains("hostedzonesbyname") {
                HttpResp { status: 200, body: b"<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z9</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>".to_vec(), ..Default::default() }
            } else if r.method == "POST" {
                HttpResp { status: 200, body: b"<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>".to_vec(), ..Default::default() }
            } else {
                HttpResp { status: 200, body: b"<GetChangeResponse><ChangeInfo><Status>INSYNC</Status></ChangeInfo></GetChangeResponse>".to_vec(), ..Default::default() }
            }
        }));
        let mut p = Route53::new(
            &json!({"zone": "example.com", "api_url": "http://r53.test"}),
            "AKID:SECRETKEY",
            h.clone(),
        )
        .unwrap();
        p.fixed_date = Some("20260101T000000Z".into());
        let z = p
            .present("_acme-challenge.example.com", "V1")
            .await
            .unwrap();
        p.present("_acme-challenge.example.com", "V2")
            .await
            .unwrap();
        p.cleanup("_acme-challenge.example.com", "V1", &z)
            .await
            .unwrap();
        p.cleanup("_acme-challenge.example.com", "V2", &z)
            .await
            .unwrap();
        let rq = h.requests();
        let posts: Vec<_> = rq.iter().filter(|r| r.method == "POST").collect();
        assert_eq!(posts.len(), 4);
        assert_eq!(
            posts[0].url,
            "http://r53.test/2013-04-01/hostedzone/Z9/rrset/"
        );
        assert!(
            posts[0].body.contains("<Action>UPSERT</Action>")
                && posts[0].body.contains("&quot;V1&quot;")
        );
        // second value: one record set with both values
        assert!(
            posts[1].body.contains("&quot;V1&quot;") && posts[1].body.contains("&quot;V2&quot;")
        );
        // removing V1 keeps V2, removing V2 deletes the (now single) set
        assert!(
            posts[2].body.contains("UPSERT")
                && !posts[2].body.contains("V1")
                && posts[2].body.contains("V2")
        );
        assert!(posts[3].body.contains("<Action>DELETE</Action>") && posts[3].body.contains("V2"));
        let a = posts[0]
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap();
        assert!(a.1.starts_with("AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/route53/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature="), "{}", a.1);
        assert!(!a.1.contains("SECRETKEY"));
        assert!(Route53::new(&json!({"zone": "e.com"}), "nocolon", h).is_err());
    }

    type RunLog = Vec<(String, Vec<String>, String, Vec<(String, String)>)>;
    struct FakeRun(Mutex<RunLog>);
    #[async_trait]
    impl CmdRunner for FakeRun {
        async fn run(
            &self,
            program: &str,
            args: &[String],
            stdin: &[u8],
            files: &[(String, Vec<u8>)],
        ) -> Result<Vec<u8>> {
            self.0.lock().unwrap().push((
                program.into(),
                args.to_vec(),
                String::from_utf8_lossy(stdin).into_owned(),
                files
                    .iter()
                    .map(|(n, c)| (n.clone(), String::from_utf8_lossy(c).into_owned()))
                    .collect(),
            ));
            Ok(b"SIGNATURE".to_vec())
        }
    }

    #[tokio::test]
    async fn gcloud_signs_a_jwt_gets_a_token_and_posts_a_change() {
        let h = Arc::new(FakeHttp::new(|r| {
            if r.url == "http://oauth.test/token" {
                json_resp(200, json!({"access_token": "ya29.tok"}))
            } else {
                json_resp(200, json!({"status": "pending"}))
            }
        }));
        let run = Arc::new(FakeRun(Mutex::new(vec![])));
        let sa = json!({"client_email": "svc@proj.iam", "private_key": "PEMKEY", "token_uri": "http://oauth.test/token"}).to_string();
        let mut p = GCloud::new(
            &json!({"project": "proj", "zone": "zone-1", "api_url": "http://dns.test"}),
            &sa,
            h.clone(),
            run.clone(),
        )
        .unwrap();
        p.fixed_time = Some(1_800_000_000);
        p.present("_acme-challenge.example.com", "V1")
            .await
            .unwrap();
        p.cleanup("_acme-challenge.example.com", "V1", "")
            .await
            .unwrap();
        let rq = h.requests();
        assert_eq!(rq[0].url, "http://oauth.test/token");
        assert!(rq[0].body.starts_with(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion="
        ));
        let jwt = rq[0].body.split("assertion=").nth(1).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2], b64url(b"SIGNATURE"));
        use base64::Engine;
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["iss"], "svc@proj.iam");
        assert_eq!(claims["exp"], 1_800_003_600_i64);
        assert_eq!(
            claims["scope"],
            "https://www.googleapis.com/auth/ndev.clouddns.readwrite"
        );
        assert_eq!(
            rq[1].url,
            "http://dns.test/dns/v1/projects/proj/managedZones/zone-1/changes"
        );
        assert!(rq[1]
            .headers
            .contains(&("Authorization".into(), "Bearer ya29.tok".into())));
        assert_eq!(
            serde_json::from_str::<Value>(&rq[1].body).unwrap(),
            json!({"additions":[{"name":"_acme-challenge.example.com.","type":"TXT","ttl":60,"rrdatas":["\"V1\""]}]})
        );
        assert_eq!(
            serde_json::from_str::<Value>(&rq[3].body).unwrap(),
            json!({"deletions":[{"name":"_acme-challenge.example.com.","type":"TXT","ttl":60,"rrdatas":["\"V1\""]}]})
        );
        // the private key went to openssl as a file, not on the command line
        let calls = run.0.lock().unwrap();
        assert_eq!(calls[0].0, "openssl");
        assert!(!calls[0].1.join(" ").contains("PEMKEY"));
        assert_eq!(calls[0].3[0], ("k.pem".to_string(), "PEMKEY".to_string()));
    }

    #[tokio::test]
    async fn rfc2136_builds_an_nsupdate_script_and_a_private_key_file() {
        let run = Arc::new(FakeRun(Mutex::new(vec![])));
        let p = Rfc2136::new(&json!({"server": "192.0.2.53", "zone": "example.com", "key_name": "acme", "port": 5353}), "c2VjcmV0c2VjcmV0", run.clone()).unwrap();
        p.present("_acme-challenge.example.com", "VAL")
            .await
            .unwrap();
        p.cleanup("_acme-challenge.example.com", "VAL", "")
            .await
            .unwrap();
        let c = run.0.lock().unwrap();
        assert_eq!(c[0].0, "nsupdate");
        assert_eq!(c[0].1, ["-k", "{dir}/tsig.key"]);
        assert_eq!(c[0].2, "server 192.0.2.53 5353\nzone example.com.\nupdate add _acme-challenge.example.com. 120 TXT \"VAL\"\nsend\n");
        assert_eq!(c[1].2, "server 192.0.2.53 5353\nzone example.com.\nupdate delete _acme-challenge.example.com. TXT \"VAL\"\nsend\n");
        assert_eq!(
            c[0].3[0].1,
            "key \"acme\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0\"; };\n"
        );
        assert!(
            !c[0].1.join(" ").contains("c2VjcmV0"),
            "the TSIG secret must not be an argument"
        );
        drop(c);
        assert!(Rfc2136::new(
            &json!({"server": "a b", "zone": "e.com", "key_name": "k"}),
            "c2VjcmV0",
            run.clone()
        )
        .is_err());
        assert!(Rfc2136::new(
            &json!({"server": "a", "zone": "e.com", "key_name": "k", "algorithm": "rot13"}),
            "c2VjcmV0",
            run.clone()
        )
        .is_err());
        assert!(p.script("add", "x.example.com", "a\"b").is_err());
    }

    #[test]
    fn provider_config_is_validated_and_unknown_kinds_refused() {
        assert!(validate("cloudflare", &json!({})).is_ok());
        assert!(validate("digitalocean", &json!({})).is_err());
        assert!(validate("route53", &json!({"zone": "example.com"})).is_ok());
        assert!(validate("godaddy", &json!({"domain": "e.com"})).is_ok());
        assert!(validate("gcloud", &json!({"project": "p", "zone": "z"})).is_ok());
        assert!(validate(
            "rfc2136",
            &json!({"server": "1.2.3.4", "zone": "e.com", "key_name": "k"})
        )
        .is_ok());
        assert!(validate("nope", &json!({}))
            .unwrap_err()
            .to_string()
            .contains("provider kind"));
        assert!(validate("cloudflare", &json!({"api_url": "ftp://x"})).is_err());
    }

    #[test]
    fn secrets_are_files_with_mode_600() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        // PKI dir for this test only: serialised with the other tests that set it
        let _g = crate::certmgr::ENV_LOCK.blocking_lock();
        std::env::set_var("PATRONUS_PKI_DIR", d.path());
        write_secret("cf-main", "  tok-abc \n").unwrap();
        let p = secrets_dir().join("cf-main");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(read_secret("cf-main").unwrap(), "tok-abc");
        assert!(write_secret("../x", "a").is_err());
        assert!(write_secret("ok", "  ").is_err());
        delete_secret("cf-main");
        assert!(read_secret("cf-main")
            .unwrap_err()
            .to_string()
            .contains("not stored"));
        std::env::remove_var("PATRONUS_PKI_DIR");
    }
}
