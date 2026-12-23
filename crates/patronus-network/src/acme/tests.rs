//! ACME tests against a fake CA that speaks RFC 8555 closely enough to catch
//! protocol mistakes: it checks every JWS signature, the URL and a fresh,
//! single-use nonce in every request, validates challenges from what the
//! client really published (the challenge file, the Cloudflare TXT record) and
//! signs the CSR it is given with a real CA key. The real thing (Pebble) is
//! in the netlab lane `lane-y-acme.sh`.

use super::*;
use crate::acme_http::fake::{json_resp, FakeHttp, Req};
use crate::certmgr::{inspect, list_certs, ENV_LOCK};
use base64::Engine;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::Mutex;

fn have_openssl() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap_or_default()
}

fn raw_to_der(raw: &[u8]) -> Vec<u8> {
    let int = |b: &[u8]| {
        let mut v: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
        if v.is_empty() || v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut o = vec![0x02, v.len() as u8];
        o.extend(v);
        o
    };
    let mut body = int(&raw[..32]);
    body.extend(int(&raw[32..]));
    let mut o = vec![0x30, body.len() as u8];
    o.extend(body);
    o
}

fn jwk_thumb(jwk: &Value) -> String {
    let t = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    b64url(&Sha256::digest(t.as_bytes()))
}

fn verify_es256(jwk: &Value, data: &[u8], raw_sig: &[u8], tmp: &Path) -> bool {
    let mut spki = hex_dec("3059301306072a8648ce3d020106082a8648ce3d030107034200");
    spki.push(4);
    spki.extend(unb64(jwk["x"].as_str().unwrap()));
    spki.extend(unb64(jwk["y"].as_str().unwrap()));
    let n = format!(
        "{:x}",
        Sha256::digest(data)
            .iter()
            .fold(0u64, |a, b| a.wrapping_mul(31).wrapping_add(*b as u64))
    );
    let (pk, sig, dat) = (
        tmp.join(format!("p{n}")),
        tmp.join(format!("s{n}")),
        tmp.join(format!("d{n}")),
    );
    std::fs::write(&pk, spki).unwrap();
    std::fs::write(&sig, raw_to_der(raw_sig)).unwrap();
    std::fs::write(&dat, data).unwrap();
    Command::new("openssl")
        .args([
            "dgst",
            "-sha256",
            "-verify",
            pk.to_str().unwrap(),
            "-keyform",
            "DER",
            "-signature",
            sig.to_str().unwrap(),
            dat.to_str().unwrap(),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn hex_dec(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

struct Authz {
    domain: String,
    wildcard: bool,
    status: String,
    error: String,
    tok_http: String,
    tok_dns: String,
}

#[derive(Default)]
struct Srv {
    nonces: HashSet<String>,
    nonce_n: u32,
    accounts: HashMap<String, Value>,
    authz: Vec<Authz>,
    orders: Vec<(Vec<usize>, String, Option<String>)>,
    txt: Vec<(String, String, String)>, // record id, name, value
    txt_n: u32,
    bad_nonce_once: bool,
    cf_forbidden: bool,
    refuse_validation: bool,
    posts: Vec<(String, Value)>,
    eab: Vec<Value>,
}

struct Fake {
    st: Mutex<Srv>,
    dir: PathBuf,
}

const A: &str = "https://acme.test";
const CF: &str = "http://cf.test/client/v4";

fn problem(status: u16, t: &str, d: &str, nonce: &str) -> HttpResp {
    let mut r = json_resp(
        status,
        json!({"type": format!("urn:ietf:params:acme:error:{t}"), "detail": d}),
    );
    r.headers.push(("replay-nonce".into(), nonce.into()));
    r
}

impl Fake {
    fn new(dir: &Path) -> Arc<Self> {
        std::fs::create_dir_all(dir).unwrap();
        let ok = |a: &[&str]| {
            assert!(Command::new("openssl")
                .args(a)
                .output()
                .unwrap()
                .status
                .success())
        };
        ok(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "30",
            "-subj",
            "/CN=Fake ACME Test CA",
            "-keyout",
            dir.join("ca.key").to_str().unwrap(),
            "-out",
            dir.join("ca.crt").to_str().unwrap(),
        ]);
        Arc::new(Self {
            st: Mutex::new(Srv::default()),
            dir: dir.to_path_buf(),
        })
    }

    fn fresh(st: &mut Srv) -> String {
        st.nonce_n += 1;
        let n = format!("nonce-{}", st.nonce_n);
        st.nonces.insert(n.clone());
        n
    }

    fn sign_csr(&self, csr_der: &[u8]) -> String {
        let d = &self.dir;
        let (der, pem, out) = (d.join("c.der"), d.join("c.pem"), d.join("leaf.pem"));
        std::fs::write(&der, csr_der).unwrap();
        let o = |a: &[&str]| {
            let r = Command::new("openssl").args(a).output().unwrap();
            assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
        };
        o(&[
            "req",
            "-inform",
            "DER",
            "-in",
            der.to_str().unwrap(),
            "-outform",
            "PEM",
            "-out",
            pem.to_str().unwrap(),
        ]);
        o(&[
            "x509",
            "-req",
            "-in",
            pem.to_str().unwrap(),
            "-CA",
            d.join("ca.crt").to_str().unwrap(),
            "-CAkey",
            d.join("ca.key").to_str().unwrap(),
            "-set_serial",
            &format!(
                "0x{:x}{:04x}",
                crate::certmgr::now(),
                SERIAL.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            ),
            "-days",
            "60",
            "-copy_extensions",
            "copy",
            "-out",
            out.to_str().unwrap(),
        ]);
        format!(
            "{}{}",
            std::fs::read_to_string(&out).unwrap(),
            std::fs::read_to_string(d.join("ca.crt")).unwrap()
        )
    }

    fn handle(&self, r: &Req) -> HttpResp {
        let mut st = self.st.lock().unwrap();
        let url = r.url.clone();
        if url.starts_with(CF) {
            return self.cloudflare(&mut st, r);
        }
        let path = url.strip_prefix(A).unwrap_or("");
        match (r.method.as_str(), path) {
            ("GET", "/dir") => {
                return json_resp(
                    200,
                    json!({"newNonce": format!("{A}/nonce"), "newAccount": format!("{A}/acct"), "newOrder": format!("{A}/order")}),
                )
            }
            ("HEAD", "/nonce") => {
                let mut x = HttpResp {
                    status: 200,
                    ..Default::default()
                };
                x.headers
                    .push(("replay-nonce".into(), Self::fresh(&mut st)));
                return x;
            }
            _ => {}
        }
        // everything else is a JWS POST
        assert_eq!(r.method, "POST", "{} {}", r.method, r.url);
        assert!(
            r.headers
                .contains(&("Content-Type".into(), "application/jose+json".into())),
            "JWS content type"
        );
        let j: Value = serde_json::from_str(&r.body).unwrap();
        let prot_b = j["protected"].as_str().unwrap();
        let prot: Value = serde_json::from_slice(&unb64(prot_b)).unwrap();
        let next = |st: &mut Srv| Self::fresh(st);
        assert_eq!(prot["alg"], "ES256");
        assert_eq!(
            prot["url"], url,
            "the JWS url header must equal the request URL"
        );
        let nonce = prot["nonce"].as_str().unwrap().to_string();
        if st.bad_nonce_once {
            st.bad_nonce_once = false;
            let n = next(&mut st);
            return problem(400, "badNonce", "JWS has an invalid anti-replay nonce", &n);
        }
        assert!(
            st.nonces.remove(&nonce),
            "nonce {nonce} reused or never issued"
        );
        let jwk = if let Some(k) = prot.get("jwk") {
            assert!(prot.get("kid").is_none());
            k.clone()
        } else {
            let kid = prot["kid"].as_str().expect("kid or jwk");
            st.accounts
                .get(kid)
                .unwrap_or_else(|| panic!("unknown kid {kid}"))
                .clone()
        };
        let sig = unb64(j["signature"].as_str().unwrap());
        let signing_input = format!("{prot_b}.{}", j["payload"].as_str().unwrap());
        assert!(
            verify_es256(&jwk, signing_input.as_bytes(), &sig, &self.dir),
            "bad JWS signature on {}",
            r.url
        );
        let payload: Option<Value> = {
            let p = unb64(j["payload"].as_str().unwrap());
            if p.is_empty() {
                None
            } else {
                Some(serde_json::from_slice(&p).unwrap())
            }
        };
        st.posts
            .push((path.to_string(), payload.clone().unwrap_or(Value::Null)));
        let rn = next(&mut st);
        let resp = |status: u16, mut v: HttpResp| {
            v.status = status;
            v.headers.push(("replay-nonce".into(), rn.clone()));
            v
        };
        let body = |v: Value| HttpResp {
            body: v.to_string().into_bytes(),
            ..Default::default()
        };
        let tp = jwk_thumb(&jwk);
        match path {
            "/acct" => {
                let p = payload.unwrap();
                assert_eq!(p["termsOfServiceAgreed"], true);
                if let Some(e) = p.get("externalAccountBinding") {
                    st.eab.push(e.clone());
                }
                let kid = format!("{A}/acct/{tp}");
                let existed = st.accounts.insert(kid.clone(), jwk).is_some();
                let mut x = body(json!({"status": "valid", "contact": p["contact"]}));
                x.headers.push(("location".into(), kid));
                resp(if existed { 200 } else { 201 }, x)
            }
            "/order" => {
                let ids = payload.unwrap()["identifiers"].as_array().unwrap().clone();
                let mut az = Vec::new();
                for i in ids {
                    let v = i["value"].as_str().unwrap().to_string();
                    let wild = v.starts_with("*.");
                    let n = st.authz.len();
                    st.authz.push(Authz {
                        domain: v.trim_start_matches("*.").to_string(),
                        wildcard: wild,
                        status: "pending".into(),
                        error: String::new(),
                        tok_http: format!("httptok{n}"),
                        tok_dns: format!("dnstok{n}"),
                    });
                    az.push(n);
                }
                st.orders.push((az.clone(), "pending".into(), None));
                let oid = st.orders.len() - 1;
                let mut x = body(
                    json!({"status": "pending", "authorizations": az.iter().map(|n| format!("{A}/authz/{n}")).collect::<Vec<_>>(), "finalize": format!("{A}/finalize/{oid}")}),
                );
                x.headers
                    .push(("location".into(), format!("{A}/order/{oid}")));
                resp(201, x)
            }
            p if p.starts_with("/authz/") => {
                let a = &st.authz[p[7..].parse::<usize>().unwrap()];
                let n: usize = p[7..].parse().unwrap();
                let mut v = json!({"status": a.status, "identifier": {"type": "dns", "value": a.domain}, "challenges": [
                    {"type": "http-01", "url": format!("{A}/chall/{n}/http-01"), "token": a.tok_http, "status": a.status},
                    {"type": "dns-01", "url": format!("{A}/chall/{n}/dns-01"), "token": a.tok_dns, "status": a.status}]});
                if a.wildcard {
                    v["wildcard"] = json!(true);
                }
                if a.status == "invalid" {
                    v["challenges"][0]["error"] = json!({"detail": a.error});
                    v["challenges"][1]["error"] = json!({"detail": a.error});
                }
                resp(200, body(v))
            }
            p if p.starts_with("/chall/") => {
                let parts: Vec<&str> = p[7..].split('/').collect();
                let n: usize = parts[0].parse().unwrap();
                assert_eq!(payload.unwrap(), json!({}));
                let (domain, tok_h, tok_d) = (
                    st.authz[n].domain.clone(),
                    st.authz[n].tok_http.clone(),
                    st.authz[n].tok_dns.clone(),
                );
                let ok = if st.refuse_validation {
                    Err("The CA could not validate (test refusal)".to_string())
                } else if parts[1] == "http-01" {
                    let want = format!("{tok_h}.{tp}");
                    match std::fs::read_to_string(challenge_dir().join(&tok_h)) {
                        Ok(got) if got == want => Ok(()),
                        _ => Err(format!("no matching key authorization at http://{domain}/.well-known/acme-challenge/{tok_h}")),
                    }
                } else {
                    let want = dns01_value(&format!("{tok_d}.{tp}"));
                    let name = format!("_acme-challenge.{domain}");
                    if st.txt.iter().any(|(_, n, v)| *n == name && *v == want) {
                        Ok(())
                    } else {
                        Err(format!("no TXT record {name} with the expected value"))
                    }
                };
                match ok {
                    Ok(()) => st.authz[n].status = "valid".into(),
                    Err(e) => {
                        st.authz[n].status = "invalid".into();
                        st.authz[n].error = e;
                    }
                }
                resp(200, body(json!({"status": "processing", "url": url})))
            }
            p if p.starts_with("/finalize/") => {
                let oid: usize = p[10..].parse().unwrap();
                assert!(
                    st.orders[oid]
                        .0
                        .iter()
                        .all(|a| st.authz[*a].status == "valid"),
                    "finalize before the authorizations are valid"
                );
                let csr = unb64(payload.unwrap()["csr"].as_str().unwrap());
                let chain = self.sign_csr(&csr);
                st.orders[oid].1 = "valid".into();
                st.orders[oid].2 = Some(chain);
                resp(200, body(json!({"status": "valid"})))
            }
            p if p.starts_with("/order/") => {
                let oid: usize = p[7..].parse().unwrap();
                let (az, status, cert) = st.orders[oid].clone();
                let any_invalid = az.iter().any(|a| st.authz[*a].status == "invalid");
                let status = if any_invalid {
                    "invalid".to_string()
                } else {
                    status
                };
                let mut v = json!({"status": status});
                if cert.is_some() {
                    v["certificate"] = json!(format!("{A}/cert/{oid}"));
                }
                resp(200, body(v))
            }
            p if p.starts_with("/cert/") => {
                let oid: usize = p[6..].parse().unwrap();
                let mut x = HttpResp {
                    body: st.orders[oid].2.clone().unwrap().into_bytes(),
                    ..Default::default()
                };
                x.headers.push((
                    "content-type".into(),
                    "application/pem-certificate-chain".into(),
                ));
                resp(200, x)
            }
            other => panic!("unexpected ACME URL {other}"),
        }
    }

    fn cloudflare(&self, st: &mut Srv, r: &Req) -> HttpResp {
        assert!(r
            .headers
            .contains(&("Authorization".into(), "Bearer cf-token-xyz".into())));
        if st.cf_forbidden {
            return json_resp(
                403,
                json!({"success": false, "errors": [{"message": "Authentication error"}]}),
            );
        }
        let path = r.url.strip_prefix(CF).unwrap();
        if r.method == "GET" && path.starts_with("/zones?name=") {
            return if &path[12..] == "example.org" {
                json_resp(
                    200,
                    json!({"success": true, "result": [{"id": "zone-org"}]}),
                )
            } else {
                json_resp(200, json!({"success": true, "result": []}))
            };
        }
        if r.method == "POST" && path == "/zones/zone-org/dns_records" {
            let b: Value = serde_json::from_str(&r.body).unwrap();
            assert_eq!(b["type"], "TXT");
            st.txt_n += 1;
            let id = format!("rec{}", st.txt_n);
            st.txt.push((
                id.clone(),
                b["name"].as_str().unwrap().into(),
                b["content"].as_str().unwrap().into(),
            ));
            return json_resp(200, json!({"success": true, "result": {"id": id}}));
        }
        if r.method == "DELETE" {
            let id = path.rsplit('/').next().unwrap();
            st.txt.retain(|(i, _, _)| i != id);
            return json_resp(200, json!({"success": true, "result": {"id": id}}));
        }
        panic!("unexpected Cloudflare call {} {}", r.method, r.url)
    }
}

struct Recorder {
    calls: Mutex<Vec<String>>,
    store: Arc<ConfigStore>,
}

#[async_trait]
impl Hooks for Recorder {
    async fn firewall_changed(&self) -> Result<()> {
        let v: Option<String> =
            sqlx::query_scalar("SELECT value FROM lan_settings WHERE key = 'acme.http01_open'")
                .fetch_optional(self.store.pool()?)
                .await
                .unwrap();
        self.calls
            .lock()
            .unwrap()
            .push(format!("firewall:{}", v.unwrap_or_default()));
        Ok(())
    }
    async fn deployed(&self, id: i64) -> Vec<String> {
        self.calls.lock().unwrap().push(format!("deployed:{id}"));
        vec![format!("reloaded the web UI certificate {id}")]
    }
}

struct Rig {
    _d: tempfile::TempDir,
    store: Arc<ConfigStore>,
    fake: Arc<Fake>,
    env: AcmeEnv,
    rec: Arc<Recorder>,
}

async fn rig() -> Rig {
    let d = tempfile::tempdir().unwrap();
    std::env::set_var("PATRONUS_PKI_DIR", d.path().join("pki"));
    let store = Arc::new(ConfigStore::open(d.path().join("c.db")).await.unwrap());
    let fake = Fake::new(&d.path().join("fakeca"));
    let f2 = fake.clone();
    let http = Arc::new(FakeHttp::new(move |r| f2.handle(r)));
    let rec = Arc::new(Recorder {
        calls: Mutex::new(vec![]),
        store: store.clone(),
    });
    let env = AcmeEnv {
        http,
        hooks: rec.clone(),
        runner: Arc::new(SystemRunner),
        resolver: Arc::new(UdpResolver),
        poll: Some(Duration::from_millis(5)),
    };
    save_settings(
        &store,
        &SettingsInput {
            directory: Some(format!("{A}/dir")),
            email: Some("admin@example.org".into()),
            jitter_secs: Some(0),
            dns_wait_secs: Some(0),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    Rig {
        _d: d,
        store,
        fake,
        env,
        rec,
    }
}

#[tokio::test]
async fn http01_issues_opens_the_firewall_only_while_pending_and_cleans_up() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    let c = issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "web-le".into(),
            domains: vec!["router.example.org".into()],
            auto_renew: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(c.source, "acme");
    assert_eq!(c.status, "ok");
    assert!(
        c.sans.contains(&"DNS:router.example.org".to_string()),
        "{:?}",
        c.sans
    );
    assert!(c.has_key);
    let a = c.acme.clone().unwrap();
    assert_eq!(
        (a["challenge"].as_str(), a["status"].as_str()),
        (Some("http-01"), Some("valid"))
    );
    // key matches the issued certificate, files exist, key is private
    let (full, key) = files_of(c.id);
    assert!(certmgr::key_matches_cert(
        &std::fs::read_to_string(&key).unwrap(),
        &std::fs::read_to_string(&full).unwrap()
    )
    .unwrap());
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(account_key_path(1))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    // the firewall window: opened (1) before the order, closed (0) after; nothing left on disk
    assert_eq!(*r.rec.calls.lock().unwrap(), ["firewall:1", "firewall:0"]);
    assert_eq!(
        std::fs::read_dir(challenge_dir())
            .map(|d| d.count())
            .unwrap_or(0),
        0,
        "challenge files are removed"
    );
    let open: String =
        sqlx::query_scalar("SELECT value FROM lan_settings WHERE key='acme.http01_open'")
            .fetch_one(r.store.pool().unwrap())
            .await
            .unwrap();
    assert_eq!(open, "0");
    // the account was registered once with the e-mail, EAB absent
    {
        let st = r.fake.st.lock().unwrap();
        assert_eq!(st.posts[0].0, "/acct");
        assert_eq!(
            st.posts[0].1["contact"],
            json!(["mailto:admin@example.org"])
        );
        assert!(st.eab.is_empty());
    }
    let ev: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, subject FROM system_events WHERE kind LIKE 'acme_%'")
            .fetch_all(r.store.pool().unwrap())
            .await
            .unwrap();
    assert_eq!(ev, [("acme_issued".to_string(), "web-le".to_string())]);
    // a second certificate re-uses the account
    issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "second".into(),
            domains: vec!["two.example.org".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_accounts")
        .fetch_one(r.store.pool().unwrap())
        .await
        .unwrap();
    assert_eq!(n, 1);
    std::env::remove_var("PATRONUS_PKI_DIR");
}

#[tokio::test]
async fn http01_refusal_reports_the_cas_reason_closes_the_window_and_stores_nothing() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    r.fake.st.lock().unwrap().refuse_validation = true;
    let e = issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "x".into(),
            domains: vec!["router.example.org".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        e.contains("refused by the CA") && e.contains("could not validate"),
        "{e}"
    );
    assert_eq!(*r.rec.calls.lock().unwrap(), ["firewall:1", "firewall:0"]);
    assert!(list_certs(&r.store).await.unwrap().is_empty());
    assert_eq!(
        std::fs::read_dir(challenge_dir())
            .map(|d| d.count())
            .unwrap_or(0),
        0
    );
    // bad input never reaches the CA
    let before = r.fake.st.lock().unwrap().posts.len();
    for (domains, why) in [
        (
            vec!["*.example.org".to_string()],
            "wildcard needs the DNS-01",
        ),
        (vec!["192.0.2.1".to_string()], "IP addresses"),
        (vec!["localhost".to_string()], "with a dot"),
        (vec![], "1 to 100"),
        (vec!["bad name".to_string()], "Invalid"),
    ] {
        let e = issue(
            &r.store,
            &r.env,
            AcmeRequest {
                name: "y".into(),
                domains,
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains(why), "{e} / {why}");
    }
    assert!(issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "y".into(),
            domains: vec!["a.example.org".into()],
            challenge: "dns-01".into(),
            provider: "nope".into(),
            ..Default::default()
        }
    )
    .await
    .unwrap_err()
    .to_string()
    .contains("no such DNS provider"));
    assert_eq!(r.fake.st.lock().unwrap().posts.len(), before);
    std::env::remove_var("PATRONUS_PKI_DIR");
}

#[tokio::test]
async fn dns01_with_cloudflare_creates_and_removes_the_txt_record_wildcard_too() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    save_provider(
        &r.store,
        ProviderInput {
            name: "cf".into(),
            kind: "cloudflare".into(),
            config: json!({"api_url": CF}),
            secret: Some("cf-token-xyz".into()),
        },
    )
    .await
    .unwrap();
    let c = issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "wild".into(),
            domains: vec!["example.org".into(), "*.example.org".into()],
            challenge: "dns-01".into(),
            provider: "cf".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        c.sans.contains(&"DNS:*.example.org".to_string())
            && c.sans.contains(&"DNS:example.org".to_string()),
        "{:?}",
        c.sans
    );
    // both authorizations used the same TXT name; both records are gone again
    {
        let st = r.fake.st.lock().unwrap();
        assert!(
            st.txt.is_empty(),
            "TXT records must be removed: {:?}",
            st.txt
        );
        assert_eq!(st.txt_n, 2);
        let doms: Vec<&str> = st.authz.iter().map(|a| a.domain.as_str()).collect();
        assert_eq!(doms, ["example.org", "example.org"]);
        assert!(st.authz.iter().all(|a| a.status == "valid"));
    }
    // no HTTP-01 window for DNS-01
    assert!(r.rec.calls.lock().unwrap().is_empty());
    // the provider list never shows the token
    let l = serde_json::to_string(&list_providers(&r.store).await.unwrap()).unwrap();
    assert!(l.contains("\"secret_set\":true") && !l.contains("cf-token-xyz"));
    // a failing DNS API: error with the provider's step, challenge cleanup, nothing stored
    r.fake.st.lock().unwrap().cf_forbidden = true;
    let e = issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "w2".into(),
            domains: vec!["example.org".into()],
            challenge: "dns-01".into(),
            provider: "cf".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        e.contains("Cloudflare") && e.contains("403") && !e.contains("cf-token-xyz"),
        "{e}"
    );
    assert_eq!(list_certs(&r.store).await.unwrap().len(), 1);
    assert!(
        delete_provider(&r.store, "cf").await.is_err(),
        "in use by a certificate"
    );
    std::env::remove_var("PATRONUS_PKI_DIR");
}

#[tokio::test]
async fn renewal_waits_for_the_window_replaces_files_in_place_and_deploys() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    let c = issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "web-le".into(),
            domains: vec!["router.example.org".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    r.rec.calls.lock().unwrap().clear();
    // 60-day certificate, window 30 days: not due
    assert!(due(&r.store).await.unwrap().is_empty());
    assert!(renew_due(&r.store, &r.env).await.is_empty());
    // inside the window: due; jitter 0 -> now
    sqlx::query("UPDATE pki_certs SET not_before = not_before - 4320000, not_after = ? WHERE id = ?")
        .bind(now() + 20 * 86400)
        .bind(c.id)
        .execute(r.store.pool().unwrap())
        .await
        .unwrap();
    assert_eq!(due(&r.store).await.unwrap(), [(c.id, "web-le".to_string())]);
    let old_key = std::fs::read_to_string(files_of(c.id).1).unwrap();
    let res = renew_due(&r.store, &r.env).await;
    assert_eq!(res, [("web-le".to_string(), None)]);
    let c2 = certmgr::resolve_cert(&r.store, "web-le").await.unwrap();
    assert_eq!(c2.id, c.id);
    assert_ne!(c2.fingerprint, c.fingerprint, "a new certificate");
    assert_ne!(c2.serial, c.serial);
    assert!(c2.days_left > 55, "{}", c2.days_left);
    assert_eq!(c2.status, "ok");
    let (full, key) = files_of(c.id);
    assert_ne!(
        std::fs::read_to_string(&key).unwrap(),
        old_key,
        "the key is rotated"
    );
    assert_eq!(
        inspect(&std::fs::read_to_string(&full).unwrap())
            .unwrap()
            .fingerprint,
        c2.fingerprint
    );
    assert!(certmgr::key_matches_cert(
        &std::fs::read_to_string(&key).unwrap(),
        &std::fs::read_to_string(&full).unwrap()
    )
    .unwrap());
    assert_eq!(c2.acme.as_ref().unwrap()["renewals"], 1);
    // deployed once, after the files were in place
    assert_eq!(
        r.rec
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.starts_with("deployed:"))
            .count(),
        1
    );
    let (kind, detail): (String, String) =
        sqlx::query_as("SELECT kind, detail FROM system_events WHERE kind = 'acme_renewed'")
            .fetch_one(r.store.pool().unwrap())
            .await
            .unwrap();
    assert_eq!(kind, "acme_renewed");
    assert!(
        detail.contains("web-le") && detail.contains("reloaded the web UI certificate"),
        "{detail}"
    );
    // out of the window again
    assert!(due(&r.store).await.unwrap().is_empty());

    // a failed renewal keeps the old certificate, shows the error and backs off
    sqlx::query("UPDATE pki_certs SET not_before = not_before - 4320000, not_after = ? WHERE id = ?")
        .bind(now() + 5 * 86400)
        .bind(c.id)
        .execute(r.store.pool().unwrap())
        .await
        .unwrap();
    r.fake.st.lock().unwrap().refuse_validation = true;
    let res = renew_due(&r.store, &r.env).await;
    assert!(res[0].1.as_ref().unwrap().contains("refused by the CA"));
    let c3 = list_certs(&r.store).await.unwrap().remove(0);
    assert_eq!(c3.fingerprint, c2.fingerprint);
    let a = c3.acme.unwrap();
    assert_eq!(a["status"], "failed");
    assert!(a["last_error"]
        .as_str()
        .unwrap()
        .contains("refused by the CA"));
    assert!(
        due(&r.store).await.unwrap().is_empty(),
        "backing off for an hour"
    );
    let gate: i64 = sqlx::query_scalar("SELECT renew_after FROM acme_certs")
        .fetch_one(r.store.pool().unwrap())
        .await
        .unwrap();
    assert!(
        gate > now() + 3000 && gate <= now() + 7300,
        "{}",
        gate - now()
    );
    assert!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM system_events WHERE kind='acme_failed'")
            .fetch_one(r.store.pool().unwrap())
            .await
            .unwrap()
            == 1
    );
    // the gate passes and the CA recovers: renewed
    r.fake.st.lock().unwrap().refuse_validation = false;
    sqlx::query("UPDATE acme_certs SET renew_after = ?")
        .bind(now() - 1)
        .execute(r.store.pool().unwrap())
        .await
        .unwrap();
    assert_eq!(renew_due(&r.store, &r.env).await[0].1, None);
    assert_eq!(
        certmgr::resolve_cert(&r.store, "web-le")
            .await
            .unwrap()
            .acme
            .unwrap()["status"],
        "valid"
    );
    // not an ACME certificate
    certmgr::create_ca(
        &r.store,
        certmgr::CaInput {
            name: "ca".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    certmgr::issue_cert(
        &r.store,
        certmgr::IssueInput {
            name: "own".into(),
            ca: "ca".into(),
            cn: "own.example".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(renew(&r.store, &r.env, "own")
        .await
        .unwrap_err()
        .to_string()
        .contains("does not come from ACME"));
    std::env::remove_var("PATRONUS_PKI_DIR");
}

#[tokio::test]
async fn a_short_lived_certificate_renews_at_a_third_of_its_life_not_on_every_pass() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    let c = issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "short".into(),
            domains: vec!["router.example.org".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let set = |nb: i64, na: i64| {
        let pool = r.store.pool().unwrap().clone();
        async move {
            sqlx::query("UPDATE pki_certs SET not_before = ?, not_after = ? WHERE id = ?")
                .bind(nb)
                .bind(na)
                .bind(c.id)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let n = now();
    // 6-day certificate with 5 days left: inside the 30-day setting, but not inside a third of its life
    set(n - 86400, n + 5 * 86400).await;
    assert!(due(&r.store).await.unwrap().is_empty());
    // 1.9 days left of 6: due
    set(n - 4 * 86400 - 3600, n + 2 * 86400 - 4 * 3600).await;
    assert_eq!(due(&r.store).await.unwrap().len(), 1);
}

#[tokio::test]
async fn jitter_gate_is_set_when_a_certificate_enters_the_window() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    let c = issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "j".into(),
            domains: vec!["j.example.org".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    save_settings(
        &r.store,
        &SettingsInput {
            jitter_secs: Some(86400),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    sqlx::query("UPDATE pki_certs SET not_before = not_before - 4320000, not_after = ? WHERE id = ?")
        .bind(now() + 10 * 86400)
        .bind(c.id)
        .execute(r.store.pool().unwrap())
        .await
        .unwrap();
    let d = due(&r.store).await.unwrap();
    let gate: i64 = sqlx::query_scalar("SELECT renew_after FROM acme_certs")
        .fetch_one(r.store.pool().unwrap())
        .await
        .unwrap();
    assert!(
        gate >= now() && gate <= now() + 86400,
        "gate {}",
        gate - now()
    );
    // due only when the jittered moment has come
    assert_eq!(d.is_empty(), gate > now());
    sqlx::query("UPDATE acme_certs SET renew_after = ?")
        .bind(now() + 1000)
        .execute(r.store.pool().unwrap())
        .await
        .unwrap();
    assert!(due(&r.store).await.unwrap().is_empty());
    sqlx::query("UPDATE acme_certs SET renew_after = ?")
        .bind(now() - 1)
        .execute(r.store.pool().unwrap())
        .await
        .unwrap();
    assert_eq!(due(&r.store).await.unwrap().len(), 1);
    // auto-renew off: never
    sqlx::query("UPDATE acme_certs SET auto_renew = 0")
        .execute(r.store.pool().unwrap())
        .await
        .unwrap();
    assert!(due(&r.store).await.unwrap().is_empty());
    std::env::remove_var("PATRONUS_PKI_DIR");
}

#[tokio::test]
async fn a_bad_nonce_is_retried_with_the_fresh_one() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    r.fake.st.lock().unwrap().bad_nonce_once = true;
    issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "n".into(),
            domains: vec!["n.example.org".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    std::env::remove_var("PATRONUS_PKI_DIR");
}

#[tokio::test]
async fn external_account_binding_is_a_valid_hs256_jws_of_the_account_key() {
    if !have_openssl() {
        return;
    }
    let _g = ENV_LOCK.lock().await;
    let r = rig().await;
    let hmac_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(b"0123456789abcdef0123456789abcdef");
    save_settings(
        &r.store,
        &SettingsInput {
            eab_kid: Some("kid-77".into()),
            eab_hmac: Some(hmac_b64),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(settings(&r.store).await.unwrap().eab_hmac_set);
    issue(
        &r.store,
        &r.env,
        AcmeRequest {
            name: "z".into(),
            domains: vec!["z.example.org".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let st = r.fake.st.lock().unwrap();
    let e = &st.eab[0];
    let prot = e["protected"].as_str().unwrap();
    let p: Value = serde_json::from_slice(&unb64(prot)).unwrap();
    assert_eq!(
        (p["alg"].as_str(), p["kid"].as_str()),
        (Some("HS256"), Some("kid-77"))
    );
    assert_eq!(p["url"], format!("{A}/acct"));
    let want = b64url(&acme_dns::hmac_sha256(
        b"0123456789abcdef0123456789abcdef",
        format!("{prot}.{}", e["payload"].as_str().unwrap()).as_bytes(),
    ));
    assert_eq!(e["signature"], want);
    let jwk: Value = serde_json::from_slice(&unb64(e["payload"].as_str().unwrap())).unwrap();
    assert_eq!(jwk["kty"], "EC");
    std::env::remove_var("PATRONUS_PKI_DIR");
}

#[test]
fn key_authorization_and_dns_value_follow_rfc_8555() {
    if !have_openssl() {
        return;
    }
    assert_eq!(key_authorization("tok", "tp"), "tok.tp");
    // b64url(sha256("tok.tp")), computed independently with openssl
    let out = Command::new("sh").args(["-c", "printf 'tok.tp' | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='"]).output().unwrap();
    assert_eq!(
        dns01_value("tok.tp"),
        String::from_utf8(out.stdout).unwrap()
    );
    assert_eq!(dns01_name("*.example.org"), "_acme-challenge.example.org");
    assert_eq!(
        dns01_name("www.example.org."),
        "_acme-challenge.www.example.org"
    );
}

#[test]
fn account_key_signs_es256_and_the_thumbprint_is_rfc7638() {
    if !have_openssl() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let k = AccountKey::load_or_create(&d.path().join("a.pem")).unwrap();
    let jwk = k.jwk();
    assert_eq!(jwk["crv"], "P-256");
    assert_eq!(unb64(jwk["x"].as_str().unwrap()).len(), 32);
    assert_eq!(k.thumbprint(), jwk_thumb(&jwk));
    for msg in [&b"a"[..], b"another message", &[0u8; 300]] {
        let sig = k.sign(msg).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(verify_es256(&jwk, msg, &sig, d.path()));
        assert!(!verify_es256(&jwk, b"tampered", &sig, d.path()));
    }
    // the same file gives the same key
    assert_eq!(
        AccountKey::load_or_create(&d.path().join("a.pem"))
            .unwrap()
            .thumbprint(),
        k.thumbprint()
    );
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(d.path().join("a.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    // DER -> raw: short integers are left-padded
    assert_eq!(ecdsa_der_to_raw(&[0x30, 6, 2, 1, 5, 2, 1, 7]).unwrap(), {
        let mut v = vec![0u8; 64];
        v[31] = 5;
        v[63] = 7;
        v
    });
    assert!(ecdsa_der_to_raw(&[1, 2, 3]).is_err());
}

#[test]
fn directory_presets_and_settings_are_validated() {
    assert_eq!(directory_url("").unwrap(), LETSENCRYPT);
    assert_eq!(
        directory_url("letsencrypt-staging").unwrap(),
        LETSENCRYPT_STAGING
    );
    assert_eq!(directory_url("zerossl").unwrap(), ZEROSSL);
    assert_eq!(
        directory_url("https://ca.internal/acme/dir").unwrap(),
        "https://ca.internal/acme/dir"
    );
    assert!(directory_url("http://ca.internal/dir").is_err());
    assert!(directory_url("nonsense").is_err());
}

#[tokio::test]
async fn settings_round_trip_and_refuse_bad_values() {
    let d = tempfile::tempdir().unwrap();
    let st = ConfigStore::open(d.path().join("c.db")).await.unwrap();
    let s = settings(&st).await.unwrap();
    assert_eq!(
        (s.directory.as_str(), s.renew_days, s.dns_wait_secs),
        ("letsencrypt", 30, 30)
    );
    let s = save_settings(
        &st,
        &SettingsInput {
            directory: Some("zerossl".into()),
            renew_days: Some(21),
            email: Some("a@b.example".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        (s.directory_url.as_str(), s.renew_days, s.email.as_str()),
        (ZEROSSL, 21, "a@b.example")
    );
    for bad in [
        SettingsInput {
            renew_days: Some(0),
            ..Default::default()
        },
        SettingsInput {
            renew_days: Some(90),
            ..Default::default()
        },
        SettingsInput {
            directory: Some("ftp://x".into()),
            ..Default::default()
        },
        SettingsInput {
            email: Some("no at sign".into()),
            ..Default::default()
        },
        SettingsInput {
            ca_file: Some("relative.pem".into()),
            ..Default::default()
        },
        SettingsInput {
            dns_check_server: Some("a b".into()),
            ..Default::default()
        },
    ] {
        assert!(save_settings(&st, &bad).await.is_err());
    }
    assert_eq!(
        settings(&st).await.unwrap().renew_days,
        21,
        "a refused save changes nothing"
    );
}

#[test]
fn txt_answers_parse_and_queries_are_well_formed() {
    let q = dns_query("_acme-challenge.example.org", 0x1234);
    assert_eq!(&q[..4], &[0x12, 0x34, 1, 0]);
    assert_eq!(&q[q.len() - 4..], &[0, 16, 0, 1]);
    // answer: header + question + one TXT RR (pointer name) with two strings
    let mut a = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    a.extend_from_slice(&q[12..]);
    a.extend_from_slice(&[
        0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 9, 3, b'a', b'b', b'c', 4, b'd', b'e', b'f', b'g',
    ]);
    assert_eq!(parse_txt_answer(&a), ["abcdefg"]);
    assert!(parse_txt_answer(&a[..20]).is_empty());
}

#[tokio::test]
async fn the_udp_resolver_asks_a_server_and_dns01_waits_for_the_record() {
    let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = srv.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(0u32));
    let s2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = srv.recv_from(&mut buf).await.unwrap();
            let mut a = buf[..n].to_vec();
            a[2] = 0x81;
            a[3] = 0x80;
            let count = {
                let mut c = s2.lock().unwrap();
                *c += 1;
                *c
            };
            // the record "appears" on the second query
            if count >= 2 {
                a[7] = 1;
                let v = b"the-value";
                a.extend_from_slice(&[
                    0xc0,
                    0x0c,
                    0,
                    16,
                    0,
                    1,
                    0,
                    0,
                    0,
                    60,
                    0,
                    (v.len() + 1) as u8,
                    v.len() as u8,
                ]);
                a.extend_from_slice(v);
            }
            srv.send_to(&a, from).await.unwrap();
        }
    });
    let r = UdpResolver;
    assert!(r
        .txt(&addr, "_acme-challenge.example.org")
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        r.txt(&addr, "_acme-challenge.example.org").await.unwrap(),
        ["the-value"]
    );
    // the solver's readiness poll: returns as soon as the value is seen
    struct Nop;
    #[async_trait]
    impl DnsProvider for Nop {
        fn kind(&self) -> &'static str {
            "nop"
        }
        async fn present(&self, _: &str, _: &str) -> Result<String> {
            Ok(String::new())
        }
        async fn cleanup(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }
    struct Fixed(String);
    #[async_trait]
    impl TxtResolver for Fixed {
        async fn txt(&self, _: &str, _: &str) -> Result<Vec<String>> {
            Ok(vec![self.0.clone()])
        }
    }
    let s = Dns01 {
        provider: Box::new(Nop),
        wait: Duration::from_secs(5),
        check_server: "x".into(),
        resolver: Arc::new(Fixed(dns01_value("t.p"))),
    };
    let t0 = std::time::Instant::now();
    s.ready("example.org", "t.p").await;
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "returns once the TXT is visible"
    );
    let s = Dns01 {
        provider: Box::new(Nop),
        wait: Duration::from_millis(1200),
        check_server: "x".into(),
        resolver: Arc::new(Fixed("other".into())),
    };
    let t0 = std::time::Instant::now();
    s.ready("example.org", "t.p").await;
    assert!(
        t0.elapsed() >= Duration::from_millis(1100),
        "gives up after the wait, not before"
    );
}

#[test]
fn http01_challenge_answers_only_safe_tokens_from_the_challenge_dir() {
    let d = tempfile::tempdir().unwrap();
    let _g = ENV_LOCK.blocking_lock();
    std::env::set_var("PATRONUS_PKI_DIR", d.path());
    std::fs::create_dir_all(challenge_dir()).unwrap();
    std::fs::write(challenge_dir().join("abc-DEF_1"), "abc-DEF_1.thumb").unwrap();
    std::fs::write(d.path().join("secret"), "nope").unwrap();
    assert_eq!(
        challenge_response("abc-DEF_1").as_deref(),
        Some("abc-DEF_1.thumb")
    );
    assert_eq!(challenge_response("missing"), None);
    for bad in [
        "../secret",
        "a/b",
        "",
        "a b",
        "..",
        "x\0y",
        &"a".repeat(300),
    ] {
        assert_eq!(challenge_response(bad), None, "{bad:?}");
    }
    std::env::remove_var("PATRONUS_PKI_DIR");
}

static SERIAL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
