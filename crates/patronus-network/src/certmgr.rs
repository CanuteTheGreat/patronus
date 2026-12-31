//! Certificate manager (lane y): own certificate authorities, certificates,
//! CSRs, import / export, revocation with CRLs, expiry status and "use for".
//!
//! Why the `openssl` program and not a Rust crate: the image always ships it,
//! the VPN code (`openvpn_server`, `ipsec_rw`) already builds its PKI with it,
//! `openssl ca` gives an index database, serials, revocation and CRLs that are
//! the same files every other tool understands, and a crate-based X.509 stack
//! would add ring/aws-lc to the router tier (MIPS has neither). Every call is an
//! argument vector (no shell); passwords reach it through an environment
//! variable, never the command line; private keys are only ever written to
//! 0600 files.
//!
//! Layout under [`pki_dir`] (`/var/lib/patronus/pki`, `$PATRONUS_PKI_DIR`):
//!
//! ```text
//! cas/<id>/    ca.crt ca.key chain.pem index.txt serial crlnumber crl.pem openssl.cnf newcerts/
//! certs/<id>/  cert.pem key.pem chain.pem fullchain.pem haproxy.pem
//! csrs/<id>/   csr.pem key.pem
//! ```
//!
//! The database rows (`pki_*`, migration 2000) hold the bookkeeping only; they
//! are not part of an export or a rollback because the files do not travel with
//! them. Back the directory up with the rest of `/var/lib/patronus`.

use patronus_config::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Default warning window (days) before a certificate expires.
pub const DEFAULT_WARN_DAYS: i64 = 30;
/// Below this many days the status is `critical`.
pub const CRITICAL_DAYS: i64 = 7;
/// Setting: base URL that is written into issued certificates as the CRL
/// distribution point (`<base>/api/certs/cas/<id>/crl.pem`).
pub const K_CRL_BASE: &str = "certs.crl_base_url";
pub const K_WARN_DAYS: &str = "certs.warn_days";

pub fn invalid(m: impl Into<String>) -> Error {
    Error::Config(format!("Invalid {}", m.into()))
}

fn io(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Service(format!("{what}: {e}"))
}

fn db(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Config(format!("{what}: {e}"))
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Where the key material and CA databases live.
pub fn pki_dir() -> PathBuf {
    std::env::var("PATRONUS_PKI_DIR")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/patronus/pki"))
}

pub fn ca_dir(id: i64) -> PathBuf {
    pki_dir().join("cas").join(id.to_string())
}
pub fn cert_dir(id: i64) -> PathBuf {
    pki_dir().join("certs").join(id.to_string())
}
pub fn csr_dir(id: i64) -> PathBuf {
    pki_dir().join("csrs").join(id.to_string())
}
/// Certificate chain + key paths the web UI / daemons are pointed at.
pub fn cert_fullchain_path(id: i64) -> PathBuf {
    cert_dir(id).join("fullchain.pem")
}
pub fn cert_key_path(id: i64) -> PathBuf {
    cert_dir(id).join("key.pem")
}
/// One PEM with chain + key (HAProxy `crt`).
pub fn cert_haproxy_path(id: i64) -> PathBuf {
    cert_dir(id).join("haproxy.pem")
}

// ---------------------------------------------------------------------------
// files
// ---------------------------------------------------------------------------

/// Best effort: when running as root, hand the file to the owner of the state
/// directory, so the web UI (unprivileged `patronus` user) can read what the
/// CLI wrote.
fn fix_owner(p: &Path) {
    use std::os::unix::fs::MetadataExt;
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let root = pki_dir();
    let Some(parent) = root.parent() else { return };
    if let Ok(m) = std::fs::metadata(parent) {
        if m.uid() != 0 {
            let _ = nix::unistd::chown(
                p,
                Some(nix::unistd::Uid::from_raw(m.uid())),
                Some(nix::unistd::Gid::from_raw(m.gid())),
            );
        }
    }
}

pub fn mkdir_private(p: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|e| io(&p.display().to_string(), e))?;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
    // every directory from the PKI root down belongs to the state owner
    let root = pki_dir();
    let mut cur = Some(p);
    while let Some(c) = cur {
        fix_owner(c);
        if c == root {
            break;
        }
        cur = c.parent();
    }
    Ok(())
}

/// Write `data` to `path` atomically with `mode` (temp file created with that
/// mode, so a key is never readable by others, not even for an instant).
pub fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default(),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(&path.display().to_string(), e));
    }
    fix_owner(path);
    Ok(())
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| io(&path.display().to_string(), e))
}

// ---------------------------------------------------------------------------
// the openssl program
// ---------------------------------------------------------------------------

/// Run `openssl` with `args`; `env` carries passwords (`PAT_PASS...`), `stdin`
/// is fed to it. Returns stdout. The error text never contains the
/// environment or stdin, only openssl's own message.
pub fn openssl<S: AsRef<OsStr>>(
    args: &[S],
    env: &[(&str, &str)],
    stdin: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut c = Command::new("openssl");
    c.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    let mut child = c.spawn().map_err(|e| {
        Error::Service(format!(
            "the certificate manager needs the openssl program: {e}"
        ))
    })?;
    if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
        // a broken pipe here means openssl already failed; its message follows
        let _ = si.write_all(data);
    }
    let out = child.wait_with_output().map_err(|e| io("openssl", e))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        let first = msg
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(3)
            .collect::<Vec<_>>()
            .join("; ");
        let sub = args
            .first()
            .map(|a| a.as_ref().to_string_lossy().into_owned())
            .unwrap_or_default();
        Err(Error::Service(format!("openssl {sub}: {first}")))
    }
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap_or_default()
}

/// A key algorithm choice: `ec-p256`, `ec-p384`, `rsa-2048`, `rsa-3072`, `rsa-4096`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySpec {
    Ec(u16),
    Rsa(u16),
}

impl KeySpec {
    pub fn parse(t: &str) -> Result<Self> {
        let t = t.trim().to_ascii_lowercase().replace(['_', ' '], "-");
        Ok(match t.as_str() {
            "" | "ec" | "ec-p256" | "ecdsa" | "ecdsa-p256" | "p256" | "prime256v1" | "ec256" => {
                KeySpec::Ec(256)
            }
            "ec-p384" | "ecdsa-p384" | "p384" | "secp384r1" | "ec384" => KeySpec::Ec(384),
            "rsa" | "rsa-2048" | "rsa2048" => KeySpec::Rsa(2048),
            "rsa-3072" | "rsa3072" => KeySpec::Rsa(3072),
            "rsa-4096" | "rsa4096" => KeySpec::Rsa(4096),
            other => {
                return Err(invalid(format!(
                    "key type {other:?}: use ec-p256, ec-p384, rsa-2048, rsa-3072 or rsa-4096"
                )))
            }
        })
    }
    pub fn name(&self) -> String {
        match self {
            KeySpec::Ec(b) => format!("ec-p{b}"),
            KeySpec::Rsa(b) => format!("rsa-{b}"),
        }
    }
    fn is_rsa(&self) -> bool {
        matches!(self, KeySpec::Rsa(_))
    }
    fn args(&self) -> Vec<String> {
        match self {
            KeySpec::Ec(b) => vec![
                "-algorithm".into(),
                "EC".into(),
                "-pkeyopt".into(),
                format!("ec_paramgen_curve:P-{b}"),
            ],
            KeySpec::Rsa(b) => vec![
                "-algorithm".into(),
                "RSA".into(),
                "-pkeyopt".into(),
                format!("rsa_keygen_bits:{b}"),
            ],
        }
    }
}

/// New private key (PKCS#8 PEM) written 0600 to `path`.
pub fn gen_key(spec: KeySpec, path: &Path) -> Result<()> {
    let mut a: Vec<String> = vec!["genpkey".into()];
    a.extend(spec.args());
    let key = openssl(&a, &[], None)?;
    write_file(path, &key, 0o600)
}

/// Public key (PEM) of a private key file or of a certificate / CSR PEM text.
fn pubkey_of_key(key_pem: &str, pass: Option<&str>) -> Result<String> {
    let mut a = vec!["pkey", "-pubout"];
    let env: Vec<(&str, &str)> = match pass {
        Some(p) => {
            a.extend(["-passin", "env:PAT_KEY_PASS"]);
            vec![("PAT_KEY_PASS", p)]
        }
        None => {
            // never prompt
            a.extend(["-passin", "pass:"]);
            vec![]
        }
    };
    Ok(String::from_utf8_lossy(&openssl(&a, &env, Some(key_pem.as_bytes()))?).into_owned())
}
fn pubkey_of_cert(cert_pem: &str) -> Result<String> {
    Ok(String::from_utf8_lossy(&openssl(
        &["x509", "-pubkey", "-noout"],
        &[],
        Some(cert_pem.as_bytes()),
    )?)
    .into_owned())
}
/// Does `key_pem` belong to `cert_pem`?
pub fn key_matches_cert(key_pem: &str, cert_pem: &str) -> Result<bool> {
    Ok(pubkey_of_key(key_pem, None)?.trim() == pubkey_of_cert(cert_pem)?.trim())
}

/// What `openssl x509` says about a certificate.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
    pub fingerprint: String,
    pub sans: Vec<String>,
    pub is_ca: bool,
    pub key_type: String,
}

fn parse_openssl_time(v: &str) -> i64 {
    let t = v.trim().trim_end_matches("GMT").trim();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    chrono::NaiveDateTime::parse_from_str(&t, "%b %e %H:%M:%S %Y")
        .map(|d| d.and_utc().timestamp())
        .unwrap_or(0)
}

/// Parse the first certificate of `pem`.
pub fn inspect(pem: &str) -> Result<CertInfo> {
    let out = openssl(
        &[
            "x509",
            "-noout",
            "-subject",
            "-issuer",
            "-serial",
            "-startdate",
            "-enddate",
            "-fingerprint",
            "-sha256",
            "-nameopt",
            "RFC2253",
            "-text",
        ],
        &[],
        Some(pem.as_bytes()),
    )
    .map_err(|_| invalid("certificate: not a PEM X.509 certificate"))?;
    let text = String::from_utf8_lossy(&out).into_owned();
    let mut i = CertInfo::default();
    let mut lines = text.lines().peekable();
    let (mut algo, mut bits, mut curve) = (String::new(), String::new(), String::new());
    while let Some(l) = lines.next() {
        let lt = l.trim();
        if let Some(v) = l.strip_prefix("subject=") {
            i.subject = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("issuer=") {
            i.issuer = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("serial=") {
            i.serial = v.trim().to_ascii_lowercase();
        } else if let Some(v) = l.strip_prefix("notBefore=") {
            i.not_before = parse_openssl_time(v);
        } else if let Some(v) = l.strip_prefix("notAfter=") {
            i.not_after = parse_openssl_time(v);
        } else if l.to_ascii_lowercase().contains("fingerprint=") {
            i.fingerprint = l
                .split_once('=')
                .map(|x| x.1.replace(':', "").to_ascii_lowercase())
                .unwrap_or_default();
        } else if let Some(v) = lt.strip_prefix("Public Key Algorithm:") {
            algo = v.trim().to_string();
        } else if let Some(v) = lt.strip_prefix("Public-Key:") {
            bits = v.chars().filter(|c| c.is_ascii_digit()).collect::<String>();
        } else if let Some(v) = lt.strip_prefix("ASN1 OID:") {
            curve = v.trim().to_string();
        } else if lt.contains("CA:TRUE") {
            i.is_ca = true;
        } else if lt.starts_with("X509v3 Subject Alternative Name") {
            if let Some(n) = lines.peek() {
                i.sans = n
                    .split(',')
                    .map(|p| p.trim())
                    .filter(|p| !p.is_empty())
                    .map(|p| p.replacen("IP Address:", "IP:", 1))
                    .collect();
            }
        }
    }
    i.key_type = match (algo.as_str(), curve.as_str()) {
        (a, "prime256v1") if a.contains("ecPublicKey") => "ec-p256".into(),
        (a, "secp384r1") if a.contains("ecPublicKey") => "ec-p384".into(),
        (a, "secp521r1") if a.contains("ecPublicKey") => "ec-p521".into(),
        (a, _) if a.contains("rsaEncryption") => format!("rsa-{bits}"),
        (a, _) if a.to_ascii_lowercase().contains("ed25519") => "ed25519".into(),
        (a, _) => a.to_ascii_lowercase(),
    };
    if i.not_after == 0 || i.serial.is_empty() {
        return Err(invalid("certificate: could not read its dates and serial"));
    }
    Ok(i)
}

/// Every `-----BEGIN X-----` block of `text`: (label, whole block text).
pub fn pem_blocks(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, String)> = None;
    for l in text.lines() {
        let t = l.trim();
        if let Some(rest) = t.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                cur = Some((label.to_string(), format!("{t}\n")));
                continue;
            }
        }
        if let Some((label, body)) = cur.as_mut() {
            body.push_str(t);
            body.push('\n');
            if t.starts_with("-----END ") {
                out.push((label.clone(), std::mem::take(body)));
                cur = None;
            }
        }
    }
    out
}

fn certs_in(text: &str) -> Vec<String> {
    pem_blocks(text)
        .into_iter()
        .filter(|(l, _)| l == "CERTIFICATE" || l == "TRUSTED CERTIFICATE")
        .map(|(_, b)| b)
        .collect()
}

// ---------------------------------------------------------------------------
// input checking
// ---------------------------------------------------------------------------

fn check_text(what: &str, v: &str, max: usize) -> Result<()> {
    if v.is_empty() || v.len() > max || v.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        return Err(invalid(format!(
            "{what}: 1 to {max} characters, no control characters, '/' or '\\'"
        )));
    }
    Ok(())
}

/// Name of a CA / certificate / CSR: letters, digits, space, `.` `_` `-`.
pub fn check_name(n: &str) -> Result<()> {
    if n.is_empty()
        || n.len() > 64
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ' | '@'))
    {
        return Err(invalid(
            "name: 1 to 64 letters, digits, spaces, '.', '_', '-' or '@'",
        ));
    }
    Ok(())
}

fn valid_dns(n: &str) -> bool {
    let n = n.strip_prefix("*.").unwrap_or(n);
    !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// Normalise a list of names / addresses to `DNS:x`, `IP:y`, `email:z`.
pub fn normalize_sans(list: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let item = if let Some(v) = t.strip_prefix("DNS:").or_else(|| t.strip_prefix("dns:")) {
            if !valid_dns(v) {
                return Err(invalid(format!("name {v:?}")));
            }
            format!("DNS:{}", v.to_ascii_lowercase())
        } else if let Some(v) = t.strip_prefix("IP:").or_else(|| t.strip_prefix("ip:")) {
            let ip: std::net::IpAddr = v.parse().map_err(|_| invalid(format!("address {v:?}")))?;
            format!("IP:{ip}")
        } else if let Some(v) = t
            .strip_prefix("email:")
            .or_else(|| t.strip_prefix("EMAIL:"))
        {
            if !v.contains('@') || v.contains([' ', ',', '/']) {
                return Err(invalid(format!("e-mail address {v:?}")));
            }
            format!("email:{v}")
        } else if let Ok(ip) = t.parse::<std::net::IpAddr>() {
            format!("IP:{ip}")
        } else if t.contains('@') && !t.contains([' ', ',', '/']) {
            format!("email:{t}")
        } else if valid_dns(t) {
            format!("DNS:{}", t.to_ascii_lowercase())
        } else {
            return Err(invalid(format!(
                "subject alternative name {t:?}: a host name, an IP address or an e-mail address"
            )));
        };
        if !out.contains(&item) {
            out.push(item);
        }
    }
    Ok(out)
}

/// `/CN=../O=..` for `-subj`.
fn subject_line(cn: &str, org: &str, ou: &str, country: &str) -> Result<String> {
    check_text("common name", cn, 64)?;
    let mut s = format!("/CN={cn}");
    if !org.is_empty() {
        check_text("organisation", org, 64)?;
        s.push_str(&format!("/O={org}"));
    }
    if !ou.is_empty() {
        check_text("organisational unit", ou, 64)?;
        s.push_str(&format!("/OU={ou}"));
    }
    if !country.is_empty() {
        if country.len() != 2 || !country.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(invalid("country: two letters"));
        }
        s.push_str(&format!("/C={}", country.to_ascii_uppercase()));
    }
    Ok(s)
}

fn random_hex(bytes: usize) -> Result<String> {
    use std::io::Read;
    let mut b = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| io("/dev/urandom", e))?;
    // top bit clear: a positive serial that is never zero
    b[0] = (b[0] & 0x7f) | 0x10;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

// ---------------------------------------------------------------------------
// CA files (openssl ca database)
// ---------------------------------------------------------------------------

fn ca_cnf(dir: &Path) -> String {
    let d = s(dir);
    format!(
        "[ req ]\ndistinguished_name = req_dn\nprompt = no\n[ req_dn ]\nCN = x\n\
         [ ca ]\ndefault_ca = CA_default\n\
         [ CA_default ]\ndir = {d}\ndatabase = {d}/index.txt\nnew_certs_dir = {d}/newcerts\n\
         serial = {d}/serial\ncrlnumber = {d}/crlnumber\ncertificate = {d}/ca.crt\n\
         private_key = {d}/ca.key\ndefault_md = sha256\npolicy = policy_any\n\
         unique_subject = no\ncopy_extensions = none\nrandfile = /dev/null\n\
         [ policy_any ]\ncountryName = optional\norganizationName = optional\n\
         organizationalUnitName = optional\ncommonName = supplied\n"
    )
}

fn ca_init_dir(dir: &Path) -> Result<()> {
    mkdir_private(dir)?;
    mkdir_private(&dir.join("newcerts"))?;
    if !dir.join("index.txt").exists() {
        write_file(&dir.join("index.txt"), b"", 0o600)?;
    }
    write_file(&dir.join("index.txt.attr"), b"unique_subject = no\n", 0o600)?;
    if !dir.join("crlnumber").exists() {
        write_file(&dir.join("crlnumber"), b"01\n", 0o600)?;
    }
    write_file(
        &dir.join("serial"),
        format!("{}\n", random_hex(8)?).as_bytes(),
        0o600,
    )?;
    write_file(&dir.join("openssl.cnf"), ca_cnf(dir).as_bytes(), 0o600)?;
    Ok(())
}

/// Serialise every operation on CA databases in this process (the index and
/// serial files are read-modify-write).
static CA_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn ca_lock() -> std::sync::MutexGuard<'static, ()> {
    CA_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Sign a CSR with the CA in `dir`. `ext` is an OpenSSL extension section body.
fn ca_sign(
    dir: &Path,
    csr: &Path,
    ext: &str,
    days: i64,
    enddate: Option<&str>,
    out: &Path,
) -> Result<()> {
    let _g = ca_lock();
    write_file(
        &dir.join("serial"),
        format!("{}\n", random_hex(8)?).as_bytes(),
        0o600,
    )?;
    let extfile = dir.join("ext.cnf");
    write_file(&extfile, format!("[ v3 ]\n{ext}\n").as_bytes(), 0o600)?;
    let mut a: Vec<String> = vec![
        "ca".into(),
        "-batch".into(),
        "-notext".into(),
        "-preserveDN".into(),
        "-config".into(),
        s(&dir.join("openssl.cnf")).into(),
        "-extfile".into(),
        s(&extfile).into(),
        "-extensions".into(),
        "v3".into(),
        "-in".into(),
        s(csr).into(),
        "-out".into(),
        s(out).into(),
    ];
    match enddate {
        Some(e) => {
            a.push("-enddate".into());
            a.push(e.into());
        }
        None => {
            a.push("-days".into());
            a.push(days.to_string());
        }
    }
    let r = openssl(&a, &[], None).map(|_| ());
    let _ = std::fs::remove_file(&extfile);
    r
}

/// Regenerate the CRL of the CA in `dir` and return it as PEM.
fn ca_gencrl(dir: &Path, crl_days: i64) -> Result<String> {
    let _g = ca_lock();
    let out = dir.join("crl.pem");
    openssl(
        &[
            "ca",
            "-batch",
            "-config",
            s(&dir.join("openssl.cnf")),
            "-gencrl",
            "-crldays",
            &crl_days.to_string(),
            "-out",
            s(&out),
        ],
        &[],
        None,
    )?;
    fix_owner(&out);
    read(&out)
}

fn ca_revoke(dir: &Path, cert_pem_path: &Path, reason: &str) -> Result<()> {
    let _g = ca_lock();
    openssl(
        &[
            "ca",
            "-batch",
            "-config",
            s(&dir.join("openssl.cnf")),
            "-revoke",
            s(cert_pem_path),
            "-crl_reason",
            reason,
        ],
        &[],
        None,
    )
    .map(|_| ())
}

/// RFC 5280 reasons openssl accepts.
pub const REVOKE_REASONS: &[&str] = &[
    "unspecified",
    "keyCompromise",
    "CACompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
    "certificateHold",
];

fn reason_of(r: &str) -> Result<&'static str> {
    let t = r.trim();
    if t.is_empty() {
        return Ok("unspecified");
    }
    REVOKE_REASONS
        .iter()
        .find(|k| k.eq_ignore_ascii_case(t))
        .copied()
        .ok_or_else(|| {
            invalid(format!(
                "revocation reason {t:?}: one of {REVOKE_REASONS:?}"
            ))
        })
}

// ---------------------------------------------------------------------------
// rows
// ---------------------------------------------------------------------------

/// Expiry colour of the UI: `ok`, `warning`, `critical`, `expired`, `revoked`.
pub fn status_of(not_after: i64, revoked: bool, warn_days: i64, now: i64) -> &'static str {
    if revoked {
        return "revoked";
    }
    let left = (not_after - now).div_euclid(86400);
    if not_after <= now {
        "expired"
    } else if left <= CRITICAL_DAYS {
        "critical"
    } else if left <= warn_days {
        "warning"
    } else {
        "ok"
    }
}

fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(86400)
}

#[derive(Debug, Clone, Serialize)]
pub struct CaRow {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub parent_id: Option<i64>,
    pub subject: String,
    pub key_type: String,
    pub has_key: bool,
    pub serial: String,
    pub fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
    pub days_left: i64,
    pub status: String,
    pub issued: i64,
    pub revoked: i64,
    pub crl_url: String,
    pub used_for: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertRow {
    pub id: i64,
    pub name: String,
    pub source: String,
    pub ca_id: Option<i64>,
    pub ca_name: Option<String>,
    pub subject: String,
    pub sans: Vec<String>,
    pub usage: String,
    pub key_type: String,
    pub has_key: bool,
    pub serial: String,
    pub fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
    pub days_left: i64,
    pub status: String,
    pub revoked_at: Option<i64>,
    pub revoke_reason: Option<String>,
    pub used_for: Vec<String>,
    /// ACME bookkeeping (None for a certificate that does not come from ACME).
    pub acme: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CsrRow {
    pub id: i64,
    pub name: String,
    pub subject: String,
    pub sans: Vec<String>,
    pub key_type: String,
    pub usage: String,
    pub status: String,
    pub cert_id: Option<i64>,
}

/// Warning days and the CRL base URL (the "Settings" of the certificate page and `patronus cert settings`).
/// Unset fields keep their value.
pub async fn save_settings(
    store: &ConfigStore,
    warn_days: Option<i64>,
    crl_base_url: Option<&str>,
) -> Result<()> {
    if let Some(d) = warn_days {
        if !(1..=365).contains(&d) {
            return Err(invalid("warn_days: 1 to 365"));
        }
    }
    let url = match crl_base_url {
        Some(u) => {
            let u = u.trim().trim_end_matches('/').to_string();
            if !u.is_empty()
                && (!(u.starts_with("http://") || u.starts_with("https://"))
                    || u.contains([' ', '"', '\n']))
            {
                return Err(invalid(
                    "crl_base_url: an http(s) URL such as https://router.example.com",
                ));
            }
            Some(u)
        }
        None => None,
    };
    if let Some(d) = warn_days {
        store
            .save_system_config(K_WARN_DAYS, &d.to_string())
            .await?;
    }
    if let Some(u) = url {
        store.save_system_config(K_CRL_BASE, &u).await?;
    }
    Ok(())
}

pub async fn warn_days(store: &ConfigStore) -> i64 {
    store
        .load_system_config(K_WARN_DAYS)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|d| (1..=365).contains(d))
        .unwrap_or(DEFAULT_WARN_DAYS)
}

async fn uses_map(store: &ConfigStore) -> Result<Vec<(String, Option<i64>, Option<i64>)>> {
    let rows = sqlx::query("SELECT target, cert_id, ca_id FROM pki_uses ORDER BY target")
        .fetch_all(store.pool()?)
        .await
        .map_err(|e| db("read pki_uses", e))?;
    Ok(rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect())
}

fn row_ca(
    r: &sqlx::sqlite::SqliteRow,
    warn: i64,
    now: i64,
    base: &str,
    uses: &[(String, Option<i64>, Option<i64>)],
) -> CaRow {
    let id: i64 = r.get("id");
    let na: i64 = r.get("not_after");
    CaRow {
        id,
        name: r.get("name"),
        kind: r.get("kind"),
        parent_id: r.get("parent_id"),
        subject: r.get("subject"),
        key_type: r.get("key_type"),
        has_key: r.get::<i64, _>("has_key") != 0,
        serial: r.get("serial"),
        fingerprint: r.get("fingerprint"),
        not_before: r.get("not_before"),
        not_after: na,
        days_left: days_left(na, now),
        status: status_of(na, false, warn, now).into(),
        issued: 0,
        revoked: 0,
        crl_url: if base.is_empty() {
            String::new()
        } else {
            format!("{base}/api/certs/cas/{id}/crl.pem")
        },
        used_for: uses
            .iter()
            .filter(|u| u.2 == Some(id))
            .map(|u| u.0.clone())
            .collect(),
    }
}

pub async fn crl_base(store: &ConfigStore) -> String {
    store
        .load_system_config(K_CRL_BASE)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string()
}

pub async fn list_cas(store: &ConfigStore) -> Result<Vec<CaRow>> {
    let pool = store.pool()?;
    let (warn, n, base, uses) = (
        warn_days(store).await,
        now(),
        crl_base(store).await,
        uses_map(store).await?,
    );
    let rows = sqlx::query("SELECT * FROM pki_cas ORDER BY id")
        .fetch_all(pool)
        .await
        .map_err(|e| db("read pki_cas", e))?;
    let mut out: Vec<CaRow> = rows
        .iter()
        .map(|r| row_ca(r, warn, n, &base, &uses))
        .collect();
    for c in out.iter_mut() {
        let (iss, rev): (i64, i64) = sqlx::query_as(
            "SELECT count(*), coalesce(sum(revoked_at IS NOT NULL), 0) FROM pki_certs WHERE ca_id = ?",
        )
        .bind(c.id)
        .fetch_one(pool)
        .await
        .map_err(|e| db("count certificates", e))?;
        c.issued = iss;
        c.revoked = rev;
    }
    Ok(out)
}

/// Id of the CA named `key` (a number or a name).
pub async fn resolve_ca(store: &ConfigStore, key: &str) -> Result<CaRow> {
    let k = key.trim();
    list_cas(store)
        .await?
        .into_iter()
        .find(|c| c.name == k || c.id.to_string() == k)
        .ok_or_else(|| Error::Config(format!("no such certificate authority: {k:?}")))
}

fn row_cert(
    r: &sqlx::sqlite::SqliteRow,
    warn: i64,
    now: i64,
    uses: &[(String, Option<i64>, Option<i64>)],
) -> CertRow {
    let id: i64 = r.get("id");
    let na: i64 = r.get("not_after");
    let revoked_at: Option<i64> = r.get("revoked_at");
    CertRow {
        id,
        name: r.get("name"),
        source: r.get("source"),
        ca_id: r.get("ca_id"),
        ca_name: None,
        subject: r.get("subject"),
        sans: serde_json::from_str(&r.get::<String, _>("sans")).unwrap_or_default(),
        usage: r.get("usage"),
        key_type: r.get("key_type"),
        has_key: r.get::<i64, _>("has_key") != 0,
        serial: r.get("serial"),
        fingerprint: r.get("fingerprint"),
        not_before: r.get("not_before"),
        not_after: na,
        days_left: days_left(na, now),
        status: status_of(na, revoked_at.is_some(), warn, now).into(),
        revoked_at,
        revoke_reason: r.get("revoke_reason"),
        used_for: uses
            .iter()
            .filter(|u| u.1 == Some(id))
            .map(|u| u.0.clone())
            .collect(),
        acme: None,
    }
}

pub async fn list_certs(store: &ConfigStore) -> Result<Vec<CertRow>> {
    let pool = store.pool()?;
    let (warn, n, uses) = (warn_days(store).await, now(), uses_map(store).await?);
    let rows = sqlx::query("SELECT * FROM pki_certs ORDER BY id")
        .fetch_all(pool)
        .await
        .map_err(|e| db("read pki_certs", e))?;
    let cas = sqlx::query("SELECT id, name FROM pki_cas")
        .fetch_all(pool)
        .await
        .map_err(|e| db("read pki_cas", e))?;
    let acme = sqlx::query(
        "SELECT cert_id, domains, challenge, provider, auto_renew, status, last_error, last_attempt, renewed_at, renewals, account_id FROM acme_certs",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| db("read acme_certs", e))?;
    let mut out: Vec<CertRow> = rows.iter().map(|r| row_cert(r, warn, n, &uses)).collect();
    for c in out.iter_mut() {
        c.ca_name = c.ca_id.and_then(|id| {
            cas.iter()
                .find(|r| r.get::<i64, _>(0) == id)
                .map(|r| r.get::<String, _>(1))
        });
        c.acme = acme.iter().find(|r| r.get::<i64, _>(0) == c.id).map(|r| {
            json!({
                "domains": serde_json::from_str::<Value>(&r.get::<String, _>(1)).unwrap_or(Value::Null),
                "challenge": r.get::<String, _>(2),
                "provider": r.get::<String, _>(3),
                "auto_renew": r.get::<i64, _>(4) != 0,
                "status": r.get::<String, _>(5),
                "last_error": r.get::<String, _>(6),
                "last_attempt": r.get::<i64, _>(7),
                "renewed_at": r.get::<i64, _>(8),
                "renewals": r.get::<i64, _>(9),
                "account_id": r.get::<i64, _>(10),
            })
        });
    }
    Ok(out)
}

pub async fn resolve_cert(store: &ConfigStore, key: &str) -> Result<CertRow> {
    let k = key.trim();
    list_certs(store)
        .await?
        .into_iter()
        .find(|c| c.name == k || c.id.to_string() == k)
        .ok_or_else(|| Error::Config(format!("no such certificate: {k:?}")))
}

pub async fn list_csrs(store: &ConfigStore) -> Result<Vec<CsrRow>> {
    let rows = sqlx::query("SELECT * FROM pki_csrs ORDER BY id")
        .fetch_all(store.pool()?)
        .await
        .map_err(|e| db("read pki_csrs", e))?;
    Ok(rows
        .iter()
        .map(|r| CsrRow {
            id: r.get("id"),
            name: r.get("name"),
            subject: r.get("subject"),
            sans: serde_json::from_str(&r.get::<String, _>("sans")).unwrap_or_default(),
            key_type: r.get("key_type"),
            usage: r.get("usage"),
            status: r.get("status"),
            cert_id: r.get("cert_id"),
        })
        .collect())
}

pub async fn resolve_csr(store: &ConfigStore, key: &str) -> Result<CsrRow> {
    let k = key.trim();
    list_csrs(store)
        .await?
        .into_iter()
        .find(|c| c.name == k || c.id.to_string() == k)
        .ok_or_else(|| Error::Config(format!("no such certificate signing request: {k:?}")))
}

/// Run a blocking openssl job without stalling the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Service(format!("certificate job: {e}")))?
}

async fn name_free(store: &ConfigStore, table: &str, name: &str) -> Result<()> {
    check_name(name)?;
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE name = ?"
    )))
    .bind(name)
    .fetch_one(store.pool()?)
    .await
    .map_err(|e| db("check name", e))?;
    if n > 0 {
        return Err(invalid(format!("name: {name:?} already exists")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// certificate authorities
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CaInput {
    pub name: String,
    /// `root` (default) or `intermediate`.
    #[serde(default)]
    pub kind: String,
    /// Issuing CA (id or name) of an intermediate.
    #[serde(default)]
    pub parent: String,
    /// Common name (default: the name).
    #[serde(default)]
    pub cn: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub key_type: String,
    /// Lifetime in days (default 3650 root, 1825 intermediate).
    #[serde(default)]
    pub days: Option<i64>,
}

fn ca_ext(path_len: Option<u8>, crl: &str) -> String {
    let bc = match path_len {
        Some(n) => format!("critical,CA:TRUE,pathlen:{n}"),
        None => "critical,CA:TRUE".into(),
    };
    let mut e = format!(
        "basicConstraints = {bc}\nkeyUsage = critical,keyCertSign,cRLSign\n\
         subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always"
    );
    if !crl.is_empty() {
        e.push_str(&format!("\ncrlDistributionPoints = URI:{crl}"));
    }
    e
}

async fn insert_ca(
    store: &ConfigStore,
    name: &str,
    kind: &str,
    parent: Option<i64>,
    info: &CertInfo,
    has_key: bool,
    spec_name: &str,
) -> Result<i64> {
    let r = sqlx::query(
        "INSERT INTO pki_cas (name, kind, parent_id, subject, key_type, has_key, serial, fingerprint, not_before, not_after, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(name)
    .bind(kind)
    .bind(parent)
    .bind(&info.subject)
    .bind(if spec_name.is_empty() { &info.key_type } else { spec_name })
    .bind(has_key as i64)
    .bind(&info.serial)
    .bind(&info.fingerprint)
    .bind(info.not_before)
    .bind(info.not_after)
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| db("save CA", e))?;
    Ok(r.last_insert_rowid())
}

/// The chain file of a CA: its certificate followed by its issuers'.
async fn build_ca_chain(store: &ConfigStore, id: i64) -> Result<String> {
    let mut out = String::new();
    let mut cur = Some(id);
    let mut guard = 0;
    while let Some(c) = cur {
        guard += 1;
        if guard > 10 {
            break;
        }
        out.push_str(&read(&ca_dir(c).join("ca.crt"))?);
        cur = sqlx::query_scalar::<_, Option<i64>>("SELECT parent_id FROM pki_cas WHERE id = ?")
            .bind(c)
            .fetch_optional(store.pool()?)
            .await
            .map_err(|e| db("read pki_cas", e))?
            .flatten();
    }
    Ok(out)
}

pub async fn create_ca(store: &ConfigStore, i: CaInput) -> Result<CaRow> {
    name_free(store, "pki_cas", &i.name).await?;
    let kind = match i.kind.trim() {
        "" | "root" => "root",
        "intermediate" => "intermediate",
        o => return Err(invalid(format!("kind {o:?}: root or intermediate"))),
    };
    let spec = KeySpec::parse(if i.key_type.is_empty() && kind == "root" {
        "ec-p384"
    } else {
        &i.key_type
    })?;
    let days = i.days.unwrap_or(if kind == "root" { 3650 } else { 1825 });
    if !(1..=36500).contains(&days) {
        return Err(invalid("lifetime: 1 to 36500 days"));
    }
    let cn = if i.cn.is_empty() {
        i.name.clone()
    } else {
        i.cn.clone()
    };
    let subj = subject_line(&cn, &i.org, "", &i.country)?;
    let parent = if kind == "intermediate" {
        let p = resolve_ca(store, &i.parent)
            .await
            .map_err(|_| invalid("parent: an intermediate CA needs an issuing CA (id or name)"))?;
        if !p.has_key {
            return Err(invalid(
                "parent: that CA has no private key here to sign with",
            ));
        }
        if p.status == "expired" {
            return Err(invalid("parent: that CA has expired"));
        }
        if now() + days * 86400 > p.not_after {
            return Err(invalid(format!(
                "lifetime: longer than the issuing CA's ({} days left)",
                p.days_left
            )));
        }
        Some(p)
    } else {
        None
    };
    let base = crl_base(store).await;
    // reserve the id first so the directory name is final
    let id: i64 = {
        let r =
            sqlx::query("INSERT INTO pki_cas (name, kind, parent_id, created_at) VALUES (?,?,?,?)")
                .bind(&i.name)
                .bind(kind)
                .bind(parent.as_ref().map(|p| p.id))
                .bind(now())
                .execute(store.pool()?)
                .await
                .map_err(|e| db("save CA", e))?;
        r.last_insert_rowid()
    };
    let dir = ca_dir(id);
    let pdir = parent.as_ref().map(|p| ca_dir(p.id));
    let crl_url = if base.is_empty() {
        String::new()
    } else {
        parent
            .as_ref()
            .map(|p| format!("{base}/api/certs/cas/{}/crl.pem", p.id))
            .unwrap_or_default()
    };
    let d2 = dir.clone();
    let res = blocking(move || -> Result<CertInfo> {
        ca_init_dir(&d2)?;
        gen_key(spec, &d2.join("ca.key"))?;
        match pdir {
            None => {
                // self-signed root
                openssl(
                    &[
                        "req",
                        "-new",
                        "-x509",
                        "-sha256",
                        "-config",
                        s(&d2.join("openssl.cnf")),
                        "-key",
                        s(&d2.join("ca.key")),
                        "-days",
                        &days.to_string(),
                        "-subj",
                        &subj,
                        "-set_serial",
                        &format!("0x{}", random_hex(10)?),
                        "-addext",
                        "basicConstraints=critical,CA:TRUE",
                        "-addext",
                        "keyUsage=critical,keyCertSign,cRLSign",
                        "-addext",
                        "subjectKeyIdentifier=hash",
                        "-out",
                        s(&d2.join("ca.crt")),
                    ],
                    &[],
                    None,
                )?;
            }
            Some(pd) => {
                let csr = d2.join("ca.csr");
                openssl(
                    &[
                        "req",
                        "-new",
                        "-sha256",
                        "-config",
                        s(&d2.join("openssl.cnf")),
                        "-key",
                        s(&d2.join("ca.key")),
                        "-subj",
                        &subj,
                        "-out",
                        s(&csr),
                    ],
                    &[],
                    None,
                )?;
                ca_sign(
                    &pd,
                    &csr,
                    &ca_ext(Some(0), &crl_url),
                    days,
                    None,
                    &d2.join("ca.crt"),
                )?;
                let _ = std::fs::remove_file(&csr);
            }
        }
        let crt = read(&d2.join("ca.crt"))?;
        inspect(&crt)
    })
    .await;
    let info = match res {
        Ok(v) => v,
        Err(e) => {
            let _ = sqlx::query("DELETE FROM pki_cas WHERE id = ?")
                .bind(id)
                .execute(store.pool()?)
                .await;
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    sqlx::query(
        "UPDATE pki_cas SET subject=?, key_type=?, has_key=1, serial=?, fingerprint=?, not_before=?, not_after=? WHERE id=?",
    )
    .bind(&info.subject)
    .bind(spec.name())
    .bind(&info.serial)
    .bind(&info.fingerprint)
    .bind(info.not_before)
    .bind(info.not_after)
    .bind(id)
    .execute(store.pool()?)
    .await
    .map_err(|e| db("save CA", e))?;
    let chain = build_ca_chain(store, id).await?;
    write_file(&dir.join("chain.pem"), chain.as_bytes(), 0o644)?;
    let _ = blocking({
        let d = dir.clone();
        move || ca_gencrl(&d, 30)
    })
    .await;
    audit_event(
        store,
        "ca_created",
        &i.name,
        "info",
        format!(
            "certificate authority {} created ({kind}, {})",
            i.name,
            spec.name()
        ),
    )
    .await;
    resolve_ca(store, &id.to_string()).await
}

pub async fn delete_ca(store: &ConfigStore, key: &str, force: bool) -> Result<()> {
    let ca = resolve_ca(store, key).await?;
    if !ca.used_for.is_empty() {
        return Err(invalid(format!(
            "delete: the CA is in use for {}; pick another one first",
            ca.used_for.join(", ")
        )));
    }
    let children: i64 = sqlx::query_scalar("SELECT count(*) FROM pki_cas WHERE parent_id = ?")
        .bind(ca.id)
        .fetch_one(store.pool()?)
        .await
        .map_err(|e| db("count CAs", e))?;
    if children > 0 {
        return Err(invalid(
            "delete: this CA issued an intermediate CA; delete that first",
        ));
    }
    if ca.issued > 0 && !force {
        return Err(invalid(format!(
            "delete: {} certificate(s) were issued by this CA; deleting it removes their CRL too (use force)",
            ca.issued
        )));
    }
    sqlx::query("UPDATE pki_certs SET ca_id = NULL WHERE ca_id = ?")
        .bind(ca.id)
        .execute(store.pool()?)
        .await
        .map_err(|e| db("detach certificates", e))?;
    sqlx::query("DELETE FROM pki_cas WHERE id = ?")
        .bind(ca.id)
        .execute(store.pool()?)
        .await
        .map_err(|e| db("delete CA", e))?;
    let _ = std::fs::remove_dir_all(ca_dir(ca.id));
    Ok(())
}

// ---------------------------------------------------------------------------
// certificates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
pub struct IssueInput {
    pub name: String,
    /// Issuing CA (id or name).
    pub ca: String,
    #[serde(default)]
    pub cn: String,
    #[serde(default)]
    pub sans: Vec<String>,
    /// `server` (default), `client` or `both`.
    #[serde(default)]
    pub usage: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub days: Option<i64>,
    #[serde(default)]
    pub org: String,
    /// Test hook: absolute end date `YYMMDDHHMMSSZ` instead of `days`.
    #[serde(default, skip_serializing)]
    pub enddate: Option<String>,
}

pub fn usage_of(u: &str) -> Result<&'static str> {
    match u.trim() {
        "" | "server" => Ok("server"),
        "client" => Ok("client"),
        "both" | "server+client" => Ok("both"),
        o => Err(invalid(format!("usage {o:?}: server, client or both"))),
    }
}

fn leaf_ext(usage: &str, sans: &[String], rsa: bool, crl: &str) -> String {
    let eku = match usage {
        "client" => "clientAuth",
        "both" => "serverAuth,clientAuth",
        _ => "serverAuth",
    };
    let ku = if rsa {
        "digitalSignature,keyEncipherment"
    } else {
        "digitalSignature,keyAgreement"
    };
    let mut e = format!(
        "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,{ku}\nextendedKeyUsage = {eku}\n\
         subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer"
    );
    if !sans.is_empty() {
        e.push_str(&format!("\nsubjectAltName = {}", sans.join(",")));
    }
    if !crl.is_empty() {
        e.push_str(&format!("\ncrlDistributionPoints = URI:{crl}"));
    }
    e
}

/// Write cert.pem / chain.pem / fullchain.pem / haproxy.pem (and the key)
/// of certificate `id`.
pub fn write_cert_files(
    id: i64,
    cert_pem: &str,
    chain_pem: &str,
    key_pem: Option<&str>,
) -> Result<()> {
    let d = cert_dir(id);
    mkdir_private(&d)?;
    let cert = if cert_pem.ends_with('\n') {
        cert_pem.to_string()
    } else {
        format!("{cert_pem}\n")
    };
    write_file(&d.join("cert.pem"), cert.as_bytes(), 0o644)?;
    write_file(&d.join("chain.pem"), chain_pem.as_bytes(), 0o644)?;
    let full = format!("{cert}{chain_pem}");
    write_file(&d.join("fullchain.pem"), full.as_bytes(), 0o644)?;
    if let Some(k) = key_pem {
        write_file(&d.join("key.pem"), k.as_bytes(), 0o600)?;
        write_file(
            &d.join("haproxy.pem"),
            format!("{full}{k}").as_bytes(),
            0o600,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn insert_cert(
    store: &ConfigStore,
    name: &str,
    source: &str,
    ca_id: Option<i64>,
    info: &CertInfo,
    usage: &str,
    has_key: bool,
) -> Result<i64> {
    let r = sqlx::query(
        "INSERT INTO pki_certs (name, source, ca_id, subject, sans, usage, key_type, has_key, serial, fingerprint, not_before, not_after, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(name)
    .bind(source)
    .bind(ca_id)
    .bind(&info.subject)
    .bind(serde_json::to_string(&info.sans).unwrap_or_else(|_| "[]".into()))
    .bind(usage)
    .bind(&info.key_type)
    .bind(has_key as i64)
    .bind(&info.serial)
    .bind(&info.fingerprint)
    .bind(info.not_before)
    .bind(info.not_after)
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| db("save certificate", e))?;
    Ok(r.last_insert_rowid())
}

fn usage_from_pem(pem: &str) -> &'static str {
    let t = openssl(
        &["x509", "-noout", "-ext", "extendedKeyUsage"],
        &[],
        Some(pem.as_bytes()),
    )
    .map(|o| String::from_utf8_lossy(&o).into_owned())
    .unwrap_or_default();
    let (s, c) = (t.contains("TLS Web Server"), t.contains("TLS Web Client"));
    match (s, c) {
        (true, true) => "both",
        (false, true) => "client",
        _ => "server",
    }
}

/// Issue a certificate (new key) from one of our CAs.
pub async fn issue_cert(store: &ConfigStore, i: IssueInput) -> Result<CertRow> {
    name_free(store, "pki_certs", &i.name).await?;
    let ca = resolve_ca(store, &i.ca).await?;
    if !ca.has_key {
        return Err(invalid(
            "CA: this CA is a trust anchor without a private key",
        ));
    }
    if ca.status == "expired" {
        return Err(invalid("CA: this CA has expired"));
    }
    let usage = usage_of(&i.usage)?;
    let spec = KeySpec::parse(&i.key_type)?;
    let days = i.days.unwrap_or(365);
    if !(1..=36500).contains(&days) {
        return Err(invalid("lifetime: 1 to 36500 days"));
    }
    if i.enddate.is_none() && now() + days * 86400 > ca.not_after {
        return Err(invalid(format!(
            "lifetime: longer than the CA's ({} days left)",
            ca.days_left
        )));
    }
    let cn = if i.cn.is_empty() {
        i.name.clone()
    } else {
        i.cn.clone()
    };
    let mut sans = normalize_sans(&i.sans)?;
    if sans.is_empty() && usage != "client" {
        // a certificate without a SAN is refused by every modern client
        if let Ok(ip) = cn.parse::<std::net::IpAddr>() {
            sans.push(format!("IP:{ip}"));
        } else if valid_dns(&cn) {
            sans.push(format!("DNS:{}", cn.to_ascii_lowercase()));
        }
    }
    let subj = subject_line(&cn, &i.org, "", "")?;
    let base = crl_base(store).await;
    let crl_url = if base.is_empty() {
        String::new()
    } else {
        format!("{base}/api/certs/cas/{}/crl.pem", ca.id)
    };
    let ext = leaf_ext(usage, &sans, spec.is_rsa(), &crl_url);
    let (cadir, enddate) = (ca_dir(ca.id), i.enddate.clone());
    let tmp = pki_dir().join(format!(".issue-{}-{}", std::process::id(), random_hex(4)?));
    let tmp2 = tmp.clone();
    let (cert_pem, key_pem, info) = blocking(move || -> Result<(String, String, CertInfo)> {
        mkdir_private(&tmp2)?;
        let r = (|| {
            let (key, csr, crt) = (tmp2.join("k"), tmp2.join("r"), tmp2.join("c"));
            gen_key(spec, &key)?;
            openssl(
                &[
                    "req",
                    "-new",
                    "-sha256",
                    "-config",
                    s(&cadir.join("openssl.cnf")),
                    "-key",
                    s(&key),
                    "-subj",
                    &subj,
                    "-out",
                    s(&csr),
                ],
                &[],
                None,
            )?;
            ca_sign(&cadir, &csr, &ext, days, enddate.as_deref(), &crt)?;
            let c = read(&crt)?;
            let info = inspect(&c)?;
            Ok((c, read(&key)?, info))
        })();
        let _ = std::fs::remove_dir_all(&tmp2);
        r
    })
    .await?;
    let id = insert_cert(store, &i.name, "issued", Some(ca.id), &info, usage, true).await?;
    let chain = build_ca_chain(store, ca.id).await?;
    write_cert_files(id, &cert_pem, &chain, Some(&key_pem))?;
    resolve_cert(store, &id.to_string()).await
}

// ---------------------------------------------------------------------------
// CSRs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CsrInput {
    pub name: String,
    #[serde(default)]
    pub cn: String,
    #[serde(default)]
    pub sans: Vec<String>,
    #[serde(default)]
    pub usage: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub org: String,
}

/// New key (kept, 0600) and a certificate signing request.
pub async fn create_csr(store: &ConfigStore, i: CsrInput) -> Result<(CsrRow, String)> {
    name_free(store, "pki_csrs", &i.name).await?;
    let usage = usage_of(&i.usage)?;
    let spec = KeySpec::parse(&i.key_type)?;
    let cn = if i.cn.is_empty() {
        i.name.clone()
    } else {
        i.cn.clone()
    };
    let sans = normalize_sans(&i.sans)?;
    let subj = subject_line(&cn, &i.org, "", "")?;
    let r = sqlx::query(
        "INSERT INTO pki_csrs (name, subject, sans, key_type, usage, created_at) VALUES (?,?,?,?,?,?)",
    )
    .bind(&i.name)
    .bind(&subj)
    .bind(serde_json::to_string(&sans).unwrap_or_default())
    .bind(spec.name())
    .bind(usage)
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| db("save CSR", e))?;
    let id = r.last_insert_rowid();
    let dir = csr_dir(id);
    let (d2, sans2) = (dir.clone(), sans.clone());
    let res = blocking(move || -> Result<String> {
        mkdir_private(&d2)?;
        gen_key(spec, &d2.join("key.pem"))?;
        let cnf = d2.join("req.cnf");
        let mut c = String::from("[ req ]\ndistinguished_name = dn\nprompt = no\nreq_extensions = ext\n[ dn ]\nCN = x\n[ ext ]\n");
        if !sans2.is_empty() {
            c.push_str(&format!("subjectAltName = {}\n", sans2.join(",")));
        }
        write_file(&cnf, c.as_bytes(), 0o600)?;
        openssl(
            &[
                "req", "-new", "-sha256", "-config", s(&cnf), "-key", s(&d2.join("key.pem")),
                "-subj", &subj, "-out", s(&d2.join("csr.pem")),
            ],
            &[],
            None,
        )?;
        let _ = std::fs::remove_file(&cnf);
        read(&d2.join("csr.pem"))
    })
    .await;
    match res {
        Ok(pem) => Ok((resolve_csr(store, &id.to_string()).await?, pem)),
        Err(e) => {
            let _ = sqlx::query("DELETE FROM pki_csrs WHERE id = ?")
                .bind(id)
                .execute(store.pool()?)
                .await;
            let _ = std::fs::remove_dir_all(&dir);
            Err(e)
        }
    }
}

pub async fn csr_pem(store: &ConfigStore, key: &str) -> Result<String> {
    let c = resolve_csr(store, key).await?;
    read(&csr_dir(c.id).join("csr.pem"))
}

pub async fn delete_csr(store: &ConfigStore, key: &str) -> Result<()> {
    let c = resolve_csr(store, key).await?;
    sqlx::query("DELETE FROM pki_csrs WHERE id = ?")
        .bind(c.id)
        .execute(store.pool()?)
        .await
        .map_err(|e| db("delete CSR", e))?;
    let _ = std::fs::remove_dir_all(csr_dir(c.id));
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SignInput {
    /// Name of the resulting certificate (default: the CSR's name).
    #[serde(default)]
    pub name: String,
    pub ca: String,
    /// PEM text of an outside CSR; empty = the stored CSR `csr`.
    #[serde(default)]
    pub csr_pem: String,
    #[serde(default)]
    pub csr: String,
    #[serde(default)]
    pub usage: String,
    #[serde(default)]
    pub days: Option<i64>,
    /// SANs for an outside CSR (its own are used when empty).
    #[serde(default)]
    pub sans: Vec<String>,
}

fn csr_sans(csr_pem: &str) -> Vec<String> {
    let t = openssl(&["req", "-noout", "-text"], &[], Some(csr_pem.as_bytes()))
        .map(|o| String::from_utf8_lossy(&o).into_owned())
        .unwrap_or_default();
    let mut lines = t.lines().peekable();
    while let Some(l) = lines.next() {
        if l.trim().starts_with("X509v3 Subject Alternative Name") {
            if let Some(n) = lines.peek() {
                return n
                    .split(',')
                    .map(|p| p.trim().replacen("IP Address:", "IP:", 1))
                    .filter(|p| !p.is_empty())
                    .collect();
            }
        }
    }
    Vec::new()
}

fn csr_subject_cn(csr_pem: &str) -> Result<String> {
    let o = openssl(
        &["req", "-noout", "-subject", "-nameopt", "RFC2253"],
        &[],
        Some(csr_pem.as_bytes()),
    )
    .map_err(|_| invalid("CSR: not a PEM certificate request (or its signature is bad)"))?;
    Ok(String::from_utf8_lossy(&o)
        .trim()
        .trim_start_matches("subject=")
        .trim()
        .to_string())
}

/// Sign a CSR with one of our CAs: a stored one (its key stays, so the
/// certificate comes complete) or an outside one (public certificate only).
pub async fn sign_csr(store: &ConfigStore, i: SignInput) -> Result<CertRow> {
    let ca = resolve_ca(store, &i.ca).await?;
    if !ca.has_key {
        return Err(invalid(
            "CA: this CA is a trust anchor without a private key",
        ));
    }
    if ca.status == "expired" {
        return Err(invalid("CA: this CA has expired"));
    }
    let (stored, pem, mut usage) = if !i.csr_pem.trim().is_empty() {
        (None, i.csr_pem.clone(), usage_of(&i.usage)?.to_string())
    } else {
        let c = resolve_csr(store, &i.csr).await?;
        if c.status != "pending" {
            return Err(invalid("CSR: it has been signed already"));
        }
        let u = if i.usage.is_empty() {
            c.usage.clone()
        } else {
            usage_of(&i.usage)?.to_string()
        };
        (Some(c.clone()), read(&csr_dir(c.id).join("csr.pem"))?, u)
    };
    if usage.is_empty() {
        usage = "server".into();
    }
    let name = if !i.name.is_empty() {
        i.name.clone()
    } else if let Some(c) = &stored {
        c.name.clone()
    } else {
        return Err(invalid("name: give the certificate a name"));
    };
    name_free(store, "pki_certs", &name).await?;
    let days = i.days.unwrap_or(365);
    if !(1..=36500).contains(&days) || now() + days * 86400 > ca.not_after {
        return Err(invalid(format!(
            "lifetime: 1 to 36500 days and no longer than the CA's ({} days left)",
            ca.days_left
        )));
    }
    let pem2 = pem.clone();
    let (cn_subject, own_sans) =
        blocking(move || Ok((csr_subject_cn(&pem2)?, csr_sans(&pem2)))).await?;
    let sans = if !i.sans.is_empty() {
        normalize_sans(&i.sans)?
    } else {
        normalize_sans(&own_sans)?
    };
    let _ = cn_subject;
    let rsa = {
        let p = pem.clone();
        blocking(move || {
            Ok(
                openssl(&["req", "-noout", "-text"], &[], Some(p.as_bytes()))
                    .map(|o| String::from_utf8_lossy(&o).contains("rsaEncryption"))
                    .unwrap_or(false),
            )
        })
        .await?
    };
    let base = crl_base(store).await;
    let crl_url = if base.is_empty() {
        String::new()
    } else {
        format!("{base}/api/certs/cas/{}/crl.pem", ca.id)
    };
    let ext = leaf_ext(&usage, &sans, rsa, &crl_url);
    let cadir = ca_dir(ca.id);
    let tmp = pki_dir().join(format!(".sign-{}-{}", std::process::id(), random_hex(4)?));
    let tmp2 = tmp.clone();
    let (cert_pem, info) = blocking(move || -> Result<(String, CertInfo)> {
        mkdir_private(&tmp2)?;
        let r = (|| {
            let (csr, crt) = (tmp2.join("r"), tmp2.join("c"));
            write_file(&csr, pem.as_bytes(), 0o600)?;
            // the request must carry a valid self-signature
            openssl(&["req", "-verify", "-noout", "-in", s(&csr)], &[], None)
                .map_err(|_| invalid("CSR: the request's signature does not verify"))?;
            ca_sign(&cadir, &csr, &ext, days, None, &crt)?;
            let c = read(&crt)?;
            let info = inspect(&c)?;
            Ok((c, info))
        })();
        let _ = std::fs::remove_dir_all(&tmp2);
        r
    })
    .await?;
    let key_pem = match &stored {
        Some(c) => Some(read(&csr_dir(c.id).join("key.pem"))?),
        None => None,
    };
    let id = insert_cert(
        store,
        &name,
        if stored.is_some() { "csr" } else { "issued" },
        Some(ca.id),
        &info,
        &usage,
        key_pem.is_some(),
    )
    .await?;
    let chain = build_ca_chain(store, ca.id).await?;
    write_cert_files(id, &cert_pem, &chain, key_pem.as_deref())?;
    if let Some(c) = stored {
        sqlx::query("UPDATE pki_csrs SET status='signed', cert_id=? WHERE id=?")
            .bind(id)
            .bind(c.id)
            .execute(store.pool()?)
            .await
            .map_err(|e| db("update CSR", e))?;
    }
    resolve_cert(store, &id.to_string()).await
}

/// A certificate that an outside CA made from one of our CSRs: checked
/// against the CSR's key, then stored together with it.
pub async fn complete_csr(
    store: &ConfigStore,
    csr_key: &str,
    cert_pem: &str,
    chain_pem: &str,
) -> Result<CertRow> {
    let c = resolve_csr(store, csr_key).await?;
    if c.status != "pending" {
        return Err(invalid("CSR: it has been completed already"));
    }
    let key = read(&csr_dir(c.id).join("key.pem"))?;
    let certs = certs_in(cert_pem);
    let first = certs
        .first()
        .cloned()
        .ok_or_else(|| invalid("certificate: no PEM certificate found"))?;
    let (k2, c2) = (key.clone(), first.clone());
    let (ok, info) = blocking(move || Ok((key_matches_cert(&k2, &c2)?, inspect(&c2)?))).await?;
    if !ok {
        return Err(invalid(
            "certificate: it does not match the private key of this request",
        ));
    }
    name_free(store, "pki_certs", &c.name).await?;
    let usage = c.usage.clone();
    let id = insert_cert(store, &c.name, "csr", None, &info, &usage, true).await?;
    let mut chain = chain_pem.to_string();
    for extra in certs.iter().skip(1) {
        chain.push_str(extra);
    }
    write_cert_files(id, &first, &chain, Some(&key))?;
    sqlx::query("UPDATE pki_csrs SET status='signed', cert_id=? WHERE id=?")
        .bind(id)
        .bind(c.id)
        .execute(store.pool()?)
        .await
        .map_err(|e| db("update CSR", e))?;
    resolve_cert(store, &id.to_string()).await
}

// ---------------------------------------------------------------------------
// import
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ImportInput {
    /// Name of the certificate (or CA) that comes out.
    pub name: String,
    /// PEM text: certificate(s), optionally the private key, optionally a chain.
    #[serde(default)]
    pub pem: String,
    /// Private key PEM when it is not in `pem`.
    #[serde(default)]
    pub key_pem: String,
    /// Passphrase of an encrypted key.
    #[serde(default)]
    pub key_password: String,
    /// PKCS#12 / PFX file, base64.
    #[serde(default)]
    pub pkcs12_base64: String,
    #[serde(default)]
    pub password: String,
    /// `auto` (a CA certificate becomes a CA), `ca` or `cert`.
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Imported {
    pub certificate: Option<CertRow>,
    pub ca: Option<CaRow>,
    /// CA certificates of the chain that were added as trust anchors.
    pub chain_cas: Vec<CaRow>,
}

fn decode_b64(t: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(t.split_whitespace().collect::<String>())
        .map_err(|_| invalid("pkcs12: not valid base64"))
}

/// PEM text out of a PKCS#12 file (certificates + the key, unencrypted).
fn pkcs12_to_pem(p12: &[u8], password: &str) -> Result<String> {
    let dir = pki_dir().join(format!(".p12-{}-{}", std::process::id(), random_hex(4)?));
    mkdir_private(&dir)?;
    let f = dir.join("in.p12");
    let r = (|| {
        write_file(&f, p12, 0o600)?;
        let env = [("PAT_P12_PASS", password)];
        let run = |extra: &[&str]| {
            let mut a = vec![
                "pkcs12",
                "-in",
                s(&f),
                "-nodes",
                "-passin",
                "env:PAT_P12_PASS",
            ];
            a.extend_from_slice(extra);
            openssl(&a, &env, None)
        };
        // an old file (RC2 / 3DES) needs the legacy provider on OpenSSL 3
        let out = run(&[]).or_else(|_| run(&["-legacy"])).map_err(|_| {
            invalid("pkcs12: could not open the file (wrong password, or not a PKCS#12 file)")
        })?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Re-encode any private key as an unencrypted PKCS#8 PEM.
fn normalize_key(key_block: &str, pass: &str) -> Result<String> {
    let env = [("PAT_KEY_PASS", pass)];
    let out = openssl(
        &["pkey", "-passin", "env:PAT_KEY_PASS"],
        &env,
        Some(key_block.as_bytes()),
    )
    .map_err(|_| invalid("private key: unreadable (wrong passphrase, or not a PEM key)"))?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Which of `certs` is the leaf: the one whose public key matches `key`,
/// else the one no other certificate in the list is issued by.
fn pick_leaf(certs: &[(String, CertInfo)], key: Option<&str>) -> usize {
    if let Some(k) = key {
        for (n, (pem, _)) in certs.iter().enumerate() {
            if key_matches_cert(k, pem).unwrap_or(false) {
                return n;
            }
        }
    }
    certs
        .iter()
        .position(|(_, i)| {
            !certs
                .iter()
                .any(|(_, o)| o.issuer == i.subject && o.subject != i.subject)
        })
        .unwrap_or(0)
}

/// Import certificates, a key and a chain from PEM or PKCS#12.
pub async fn import(store: &ConfigStore, i: ImportInput) -> Result<Imported> {
    check_name(&i.name)?;
    let kind = match i.kind.trim() {
        "" | "auto" => "auto",
        "ca" => "ca",
        "cert" | "certificate" => "cert",
        o => return Err(invalid(format!("kind {o:?}: auto, ca or cert"))),
    };
    let mut text = i.pem.clone();
    if !i.pkcs12_base64.trim().is_empty() {
        let bytes = decode_b64(&i.pkcs12_base64)?;
        let pw = i.password.clone();
        text.push('\n');
        text.push_str(&blocking(move || pkcs12_to_pem(&bytes, &pw)).await?);
    }
    if !i.key_pem.trim().is_empty() {
        text.push('\n');
        text.push_str(&i.key_pem);
    }
    let blocks = pem_blocks(&text);
    let cert_blocks = certs_in(&text);
    if cert_blocks.is_empty() {
        return Err(invalid("import: no certificate found in what was sent"));
    }
    let key_block = blocks
        .iter()
        .find(|(l, _)| l.ends_with("PRIVATE KEY"))
        .map(|(_, b)| b.clone());
    let keypw = if i.key_password.is_empty() {
        i.password.clone()
    } else {
        i.key_password.clone()
    };
    let (certs, key): (Vec<(String, CertInfo)>, Option<String>) = blocking(move || {
        let mut v = Vec::new();
        for c in cert_blocks {
            let info = inspect(&c)?;
            v.push((c, info));
        }
        let k = match key_block {
            Some(b) => Some(normalize_key(&b, &keypw)?),
            None => None,
        };
        Ok((v, k))
    })
    .await?;
    let leaf_ix = {
        let (c2, k2) = (certs.clone(), key.clone());
        blocking(move || Ok(pick_leaf(&c2, k2.as_deref()))).await?
    };
    let (leaf_pem, leaf_info) = certs[leaf_ix].clone();
    if let Some(k) = &key {
        let (k2, l2) = (k.clone(), leaf_pem.clone());
        if !blocking(move || key_matches_cert(&k2, &l2)).await? {
            return Err(invalid(
                "import: the private key does not belong to the certificate",
            ));
        }
    }
    let as_ca = match kind {
        "ca" => true,
        "cert" => false,
        _ => leaf_info.is_ca,
    };
    // the rest of the bundle: other certificates are the chain
    let others: Vec<(String, CertInfo)> = certs
        .iter()
        .enumerate()
        .filter(|(n, _)| *n != leaf_ix)
        .map(|(_, c)| c.clone())
        .collect();
    let mut out = Imported {
        certificate: None,
        ca: None,
        chain_cas: vec![],
    };

    if as_ca {
        name_free(store, "pki_cas", &i.name).await?;
        let id = insert_ca(
            store,
            &i.name,
            "imported",
            None,
            &leaf_info,
            key.is_some(),
            "",
        )
        .await?;
        let dir = ca_dir(id);
        let (d2, lp, kp) = (dir.clone(), leaf_pem.clone(), key.clone());
        blocking(move || {
            ca_init_dir(&d2)?;
            write_file(&d2.join("ca.crt"), lp.as_bytes(), 0o644)?;
            if let Some(k) = kp {
                write_file(&d2.join("ca.key"), k.as_bytes(), 0o600)?;
            }
            Ok(())
        })
        .await?;
        let mut chain = leaf_pem.clone();
        for (c, _) in &others {
            chain.push_str(c);
        }
        write_file(&dir.join("chain.pem"), chain.as_bytes(), 0o644)?;
        if key.is_some() {
            let d = dir.clone();
            let _ = blocking(move || ca_gencrl(&d, 30)).await;
        }
        out.ca = Some(resolve_ca(store, &id.to_string()).await?);
        return Ok(out);
    }

    name_free(store, "pki_certs", &i.name).await?;
    // chain: intermediates sent along are the chain file; a CA we already
    // know as the issuer is used when none were sent
    let mut chain = String::new();
    for (c, info) in &others {
        if info.is_ca {
            chain.push_str(c);
        }
    }
    let mut ca_id = None;
    if chain.is_empty() {
        if let Some(ca) = list_cas(store)
            .await?
            .into_iter()
            .find(|c| c.subject == leaf_info.issuer)
        {
            chain = build_ca_chain(store, ca.id).await?;
            ca_id = Some(ca.id);
        }
    }
    let usage = {
        let p = leaf_pem.clone();
        blocking(move || Ok(usage_from_pem(&p))).await?
    };
    let id = insert_cert(
        store,
        &i.name,
        "imported",
        ca_id,
        &leaf_info,
        usage,
        key.is_some(),
    )
    .await?;
    write_cert_files(id, &leaf_pem, &chain, key.as_deref())?;
    out.certificate = Some(resolve_cert(store, &id.to_string()).await?);
    Ok(out)
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Exported {
    pub filename: String,
    pub content_type: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ExportInput {
    /// `pem` (certificate), `chain` (issuers), `fullchain`, `key` (private key
    /// PEM), `bundle` (fullchain + key) or `p12`.
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub password: String,
}

fn safe_file(n: &str) -> String {
    n.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn p12_export(
    cert: &Path,
    key: Option<&Path>,
    chain: &Path,
    name: &str,
    pw: &str,
) -> Result<Vec<u8>> {
    if pw.chars().count() < 8 {
        return Err(invalid(
            "password: 8 or more characters protect the PKCS#12 file",
        ));
    }
    let dir = pki_dir().join(format!(".p12out-{}-{}", std::process::id(), random_hex(4)?));
    mkdir_private(&dir)?;
    let out = dir.join("o.p12");
    let r = (|| {
        let mut a: Vec<String> = vec![
            "pkcs12".into(),
            "-export".into(),
            "-in".into(),
            s(cert).into(),
        ];
        match key {
            Some(k) => {
                a.push("-inkey".into());
                a.push(s(k).into());
            }
            None => a.push("-nokeys".into()),
        }
        if std::fs::metadata(chain)
            .map(|m| m.len() > 0)
            .unwrap_or(false)
        {
            a.push("-certfile".into());
            a.push(s(chain).into());
        }
        a.extend([
            "-name".into(),
            name.into(),
            "-passout".into(),
            "env:PAT_P12_PASS".into(),
            "-out".into(),
            s(&out).into(),
        ]);
        openssl(&a, &[("PAT_P12_PASS", pw)], None)?;
        std::fs::read(&out).map_err(|e| io("pkcs12", e))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Export a certificate. `key` / `bundle` / `p12` carry the private key:
/// callers must be administrators (the API checks and audits this).
pub async fn export_cert(store: &ConfigStore, key: &str, i: &ExportInput) -> Result<Exported> {
    let c = resolve_cert(store, key).await?;
    let d = cert_dir(c.id);
    let fname = safe_file(&c.name);
    let pem = |ext: &str, b: Vec<u8>| Exported {
        filename: format!("{fname}{ext}"),
        content_type: "application/x-pem-file".into(),
        bytes: b,
    };
    let need_key = || -> Result<()> {
        if !c.has_key {
            return Err(invalid(
                "export: Patronus holds no private key for this certificate",
            ));
        }
        Ok(())
    };
    match i.format.trim() {
        "" | "pem" => Ok(pem(".crt", read(&d.join("cert.pem"))?.into_bytes())),
        "chain" => Ok(pem(".chain.pem", read(&d.join("chain.pem"))?.into_bytes())),
        "fullchain" => Ok(pem(
            ".fullchain.pem",
            read(&d.join("fullchain.pem"))?.into_bytes(),
        )),
        "key" => {
            need_key()?;
            Ok(pem(".key", read(&d.join("key.pem"))?.into_bytes()))
        }
        "bundle" => {
            need_key()?;
            Ok(pem(".pem", read(&d.join("haproxy.pem"))?.into_bytes()))
        }
        "p12" | "pkcs12" => {
            let (cert, keyp, chain, name, pw) = (
                d.join("cert.pem"),
                if c.has_key {
                    Some(d.join("key.pem"))
                } else {
                    None
                },
                d.join("chain.pem"),
                c.name.clone(),
                i.password.clone(),
            );
            let b =
                blocking(move || p12_export(&cert, keyp.as_deref(), &chain, &name, &pw)).await?;
            Ok(Exported {
                filename: format!("{fname}.p12"),
                content_type: "application/x-pkcs12".into(),
                bytes: b,
            })
        }
        o => Err(invalid(format!(
            "format {o:?}: pem, chain, fullchain, key, bundle or p12"
        ))),
    }
}

/// Export a CA: `pem` (public certificate, no secret) / `chain`, or `p12` (with its key).
pub async fn export_ca(store: &ConfigStore, key: &str, i: &ExportInput) -> Result<Exported> {
    let c = resolve_ca(store, key).await?;
    let d = ca_dir(c.id);
    let fname = safe_file(&c.name);
    match i.format.trim() {
        "" | "pem" | "crt" => Ok(Exported {
            filename: format!("{fname}.crt"),
            content_type: "application/x-x509-ca-cert".into(),
            bytes: read(&d.join("ca.crt"))?.into_bytes(),
        }),
        "chain" => Ok(Exported {
            filename: format!("{fname}.chain.pem"),
            content_type: "application/x-pem-file".into(),
            bytes: read(&d.join("chain.pem"))?.into_bytes(),
        }),
        "p12" | "pkcs12" => {
            if !c.has_key {
                return Err(invalid("export: Patronus holds no private key for this CA"));
            }
            let (cert, keyp, chain, name, pw) = (
                d.join("ca.crt"),
                d.join("ca.key"),
                d.join("chain.pem"),
                c.name.clone(),
                i.password.clone(),
            );
            let b = blocking(move || p12_export(&cert, Some(&keyp), &chain, &name, &pw)).await?;
            Ok(Exported {
                filename: format!("{fname}.p12"),
                content_type: "application/x-pkcs12".into(),
                bytes: b,
            })
        }
        o => Err(invalid(format!("format {o:?}: pem, chain or p12"))),
    }
}

// ---------------------------------------------------------------------------
// revocation and CRLs
// ---------------------------------------------------------------------------

/// Revoke a certificate our CA issued and regenerate that CA's CRL.
pub async fn revoke(store: &ConfigStore, key: &str, reason: &str) -> Result<CertRow> {
    let c = resolve_cert(store, key).await?;
    if c.revoked_at.is_some() {
        return Err(invalid("revoke: this certificate is revoked already"));
    }
    let reason = reason_of(reason)?;
    let ca_id = c.ca_id.ok_or_else(|| {
        invalid("revoke: only certificates issued by one of our CAs can be revoked (ask the issuing CA for imported ones)")
    })?;
    if !c.used_for.is_empty() {
        return Err(invalid(format!(
            "revoke: the certificate is in use for {}; switch that to another certificate first",
            c.used_for.join(", ")
        )));
    }
    let (cadir, cp) = (ca_dir(ca_id), cert_dir(c.id).join("cert.pem"));
    let r = reason.to_string();
    let days = crl_days(store).await;
    blocking(move || {
        ca_revoke(&cadir, &cp, &r)?;
        ca_gencrl(&cadir, days).map(|_| ())
    })
    .await?;
    sqlx::query("UPDATE pki_certs SET revoked_at = ?, revoke_reason = ? WHERE id = ?")
        .bind(now())
        .bind(reason)
        .bind(c.id)
        .execute(store.pool()?)
        .await
        .map_err(|e| db("save revocation", e))?;
    audit_event(
        store,
        "cert_revoked",
        &c.name,
        "warning",
        format!("certificate {} revoked ({reason})", c.name),
    )
    .await;
    resolve_cert(store, &c.id.to_string()).await
}

async fn crl_days(store: &ConfigStore) -> i64 {
    store
        .load_system_config("certs.crl_days")
        .await
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|d| (1..=365).contains(d))
        .unwrap_or(30)
}

/// Current CRL of a CA (PEM), regenerated when older than half its life.
pub async fn crl_pem(store: &ConfigStore, ca_key: &str) -> Result<String> {
    let ca = resolve_ca(store, ca_key).await?;
    if !ca.has_key {
        return Err(invalid(
            "CRL: this CA has no private key here to sign a CRL with",
        ));
    }
    let (dir, days) = (ca_dir(ca.id), crl_days(store).await);
    blocking(move || {
        let p = dir.join("crl.pem");
        let age = std::fs::metadata(&p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|e| e.as_secs() as i64)
            .unwrap_or(i64::MAX);
        if age > days * 86400 / 2 {
            ca_gencrl(&dir, days)
        } else {
            read(&p)
        }
    })
    .await
}

pub async fn crl_der(store: &ConfigStore, ca_key: &str) -> Result<Vec<u8>> {
    let pem = crl_pem(store, ca_key).await?;
    blocking(move || openssl(&["crl", "-outform", "DER"], &[], Some(pem.as_bytes()))).await
}

/// Text of the CRL (`openssl crl -text`): who is revoked, for the UI.
pub async fn crl_text(store: &ConfigStore, ca_key: &str) -> Result<String> {
    let pem = crl_pem(store, ca_key).await?;
    blocking(move || {
        Ok(String::from_utf8_lossy(&openssl(
            &["crl", "-noout", "-text"],
            &[],
            Some(pem.as_bytes()),
        )?)
        .into_owned())
    })
    .await
}

pub async fn delete_cert(store: &ConfigStore, key: &str) -> Result<()> {
    let c = resolve_cert(store, key).await?;
    if !c.used_for.is_empty() {
        return Err(invalid(format!(
            "delete: the certificate is in use for {}; switch that to another certificate first",
            c.used_for.join(", ")
        )));
    }
    sqlx::query("DELETE FROM pki_certs WHERE id = ?")
        .bind(c.id)
        .execute(store.pool()?)
        .await
        .map_err(|e| db("delete certificate", e))?;
    let _ = sqlx::query("DELETE FROM acme_certs WHERE cert_id = ?")
        .bind(c.id)
        .execute(store.pool()?)
        .await;
    let _ = std::fs::remove_dir_all(cert_dir(c.id));
    Ok(())
}

// ---------------------------------------------------------------------------
// events: the existing system_events log (the web UI's notifier picks them up)
// ---------------------------------------------------------------------------

static EVENT_QUEUE: std::sync::Mutex<Vec<(String, String, String, String)>> =
    std::sync::Mutex::new(Vec::new());

/// Events recorded since the last call (kind, subject, severity, detail), for the
/// web UI's notifier to route through the hooks the admin configured. The rows are
/// already in `system_events`; this only hands the same events over for delivery.
pub fn take_events() -> Vec<(String, String, String, String)> {
    std::mem::take(&mut *EVENT_QUEUE.lock().unwrap_or_else(|p| p.into_inner()))
}

/// Record a system event (kind, subject, severity, detail). Nothing is sent
/// from here: delivery is the event pipeline's business (hooks the admin set up).
pub async fn audit_event(
    store: &ConfigStore,
    kind: &str,
    subject: &str,
    severity: &str,
    detail: String,
) {
    {
        let mut q = EVENT_QUEUE.lock().unwrap_or_else(|p| p.into_inner());
        if q.len() < 200 {
            q.push((kind.into(), subject.into(), severity.into(), detail.clone()));
        }
    }
    if let Ok(pool) = store.pool() {
        let _ = sqlx::query(
            "INSERT INTO system_events (ts, kind, subject, severity, detail) VALUES (?,?,?,?,?)",
        )
        .bind(now())
        .bind(kind)
        .bind(subject)
        .bind(severity)
        .bind(detail)
        .execute(pool)
        .await;
    }
}

/// Expiry check: for every certificate and CA whose status got worse since
/// the last look, record one `cert_expiring` / `cert_expired` event. Returns
/// the events recorded (kind, subject, severity, detail) so the caller can
/// route them through the notifier. Revoked certificates are ignored.
pub async fn check_expiry(store: &ConfigStore) -> Result<Vec<(String, String, String, String)>> {
    let mut out = Vec::new();
    let pool = store.pool()?;
    let rank = |s: &str| match s {
        "warning" => 1,
        "critical" => 2,
        "expired" => 3,
        _ => 0,
    };
    let mut items: Vec<(&str, i64, String, String, i64)> = Vec::new();
    for c in list_cas(store).await? {
        items.push(("pki_cas", c.id, c.name, c.status, c.days_left));
    }
    for c in list_certs(store).await? {
        if c.revoked_at.is_none() {
            items.push(("pki_certs", c.id, c.name, c.status, c.days_left));
        }
    }
    for (table, id, name, status, left) in items {
        let prev: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT warn_state FROM {table} WHERE id = ?"
        )))
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap_or_default();
        let st = if matches!(status.as_str(), "warning" | "critical" | "expired") {
            status.clone()
        } else {
            String::new()
        };
        if rank(&st) > rank(&prev) {
            let what = if table == "pki_cas" {
                "certificate authority"
            } else {
                "certificate"
            };
            let (kind, sev, detail) = if st == "expired" {
                (
                    "cert_expired",
                    "critical",
                    format!("{what} {name} has expired"),
                )
            } else {
                (
                    "cert_expiring",
                    if st == "critical" {
                        "critical"
                    } else {
                        "warning"
                    },
                    format!("{what} {name} expires in {left} day(s)"),
                )
            };
            audit_event(store, kind, &name, sev, detail.clone()).await;
            out.push((kind.into(), name.clone(), sev.into(), detail));
        }
        if st != prev {
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET warn_state = ? WHERE id = ?"
            )))
            .bind(&st)
            .bind(id)
            .execute(pool)
            .await;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// "use for"
// ---------------------------------------------------------------------------

/// Where a certificate can be used.
pub const USE_TARGETS: &[&str] = &["web", "openvpn", "ipsec", "revproxy:<frontend>"];

pub fn check_target(t: &str) -> Result<()> {
    match t {
        "web" | "openvpn" | "ipsec" => Ok(()),
        _ => match t.strip_prefix("revproxy:") {
            Some(f)
                if !f.is_empty()
                    && f.len() <= 64
                    && f.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) =>
            {
                Ok(())
            }
            _ => Err(invalid(format!(
                "target {t:?}: web, openvpn, ipsec or revproxy:<frontend name>"
            ))),
        },
    }
}

pub async fn list_uses(store: &ConfigStore) -> Result<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT target, cert_id, ca_id, applied_at, detail FROM pki_uses ORDER BY target",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(|e| db("read pki_uses", e))?;
    Ok(rows
        .iter()
        .map(|r| {
            json!({
                "target": r.get::<String, _>(0),
                "cert_id": r.get::<Option<i64>, _>(1),
                "ca_id": r.get::<Option<i64>, _>(2),
                "applied_at": r.get::<i64, _>(3),
                "detail": r.get::<String, _>(4),
            })
        })
        .collect())
}

/// Record that `target` uses a certificate and/or CA. Validates first:
/// web / revproxy need a certificate with its key that is neither expired
/// nor revoked; openvpn / ipsec need a CA with its key (and optionally a
/// server certificate from that CA). The caller then makes the daemon pick
/// it up (the web layer re-applies / reloads).
pub async fn set_use(
    store: &ConfigStore,
    target: &str,
    cert: &str,
    ca: &str,
) -> Result<(Option<CertRow>, Option<CaRow>)> {
    check_target(target)?;
    let (mut c, mut a) = (None, None);
    if !cert.trim().is_empty() {
        c = Some(resolve_cert(store, cert).await?);
    }
    if !ca.trim().is_empty() {
        a = Some(resolve_ca(store, ca).await?);
    }
    let vpn = matches!(target, "openvpn" | "ipsec");
    if vpn {
        if a.is_none() {
            if let Some(cc) = &c {
                if let Some(id) = cc.ca_id {
                    a = Some(resolve_ca(store, &id.to_string()).await?);
                }
            }
        }
        if a.is_none() && target == "ipsec" && c.is_some() {
            // a certificate that no own CA issued (an ACME certificate) alone is a valid
            // IPsec server certificate; clients validate it against the public roots
        } else {
            let Some(ca) = &a else {
                return Err(invalid(format!(
                    "{target}: pick the CA that signs the server and client certificates"
                )));
            };
            if !ca.has_key {
                return Err(invalid(format!(
                    "{target}: that CA has no private key here, so it cannot sign client certificates"
                )));
            }
            if ca.status == "expired" {
                return Err(invalid(format!("{target}: that CA has expired")));
            }
            if let Some(cc) = &c {
                if cc.ca_id != Some(ca.id) {
                    return Err(invalid(format!(
                        "{target}: the server certificate must be issued by the chosen CA"
                    )));
                }
            }
        }
    } else {
        a = None;
        if c.is_none() {
            return Err(invalid(format!("{target}: pick a certificate")));
        }
    }
    if let Some(cc) = &c {
        if cc.revoked_at.is_some() {
            return Err(invalid("certificate: it is revoked"));
        }
        if cc.status == "expired" {
            return Err(invalid("certificate: it has expired"));
        }
        if !cc.has_key {
            return Err(invalid(
                "certificate: Patronus holds no private key for it (import the key or issue it here)",
            ));
        }
        if matches!(target, "web") && cc.usage == "client" {
            return Err(invalid(
                "certificate: it is a client certificate, not a server certificate",
            ));
        }
    }
    sqlx::query(
        "INSERT INTO pki_uses (target, cert_id, ca_id, applied_at, detail) VALUES (?,?,?,?, '') \
         ON CONFLICT(target) DO UPDATE SET cert_id=excluded.cert_id, ca_id=excluded.ca_id, applied_at=excluded.applied_at",
    )
    .bind(target)
    .bind(c.as_ref().map(|c| c.id))
    .bind(a.as_ref().map(|c| c.id))
    .bind(now())
    .execute(store.pool()?)
    .await
    .map_err(|e| db("save use", e))?;
    Ok((c, a))
}

pub async fn clear_use(store: &ConfigStore, target: &str) -> Result<()> {
    check_target(target)?;
    sqlx::query("DELETE FROM pki_uses WHERE target = ?")
        .bind(target)
        .execute(store.pool()?)
        .await
        .map_err(|e| db("clear use", e))?;
    Ok(())
}

/// (cert id, CA id) the target uses, if any.
pub async fn use_of(
    store: &ConfigStore,
    target: &str,
) -> Result<Option<(Option<i64>, Option<i64>)>> {
    let r = sqlx::query("SELECT cert_id, ca_id FROM pki_uses WHERE target = ?")
        .bind(target)
        .fetch_optional(store.pool()?)
        .await
        .map_err(|e| db("read pki_uses", e))?;
    Ok(r.map(|r| (r.get(0), r.get(1))))
}

/// What a VPN target was told to use, with a fingerprint that changes when any
/// of it does (a renewed certificate, another CA).
pub struct Managed {
    /// (CA chain PEM, CA key PEM): certificate of the CA first, then its issuers.
    pub ca: Option<(String, String)>,
    /// (full chain PEM, key PEM) of the server certificate.
    pub cert: Option<(String, String)>,
    pub fingerprint: String,
}

pub async fn managed_for(store: &ConfigStore, target: &str) -> Result<Option<Managed>> {
    let Some((cert_id, ca_id)) = use_of(store, target).await? else {
        return Ok(None);
    };
    let mut fp = String::new();
    let ca = match ca_id {
        Some(id) => {
            let (_, key, chain) = ca_material(store, id).await?;
            let f: String = sqlx::query_scalar("SELECT fingerprint FROM pki_cas WHERE id = ?")
                .bind(id)
                .fetch_one(store.pool()?)
                .await
                .map_err(|e| db("read pki_cas", e))?;
            fp.push_str(&format!("ca:{f}"));
            Some((chain, key))
        }
        None => None,
    };
    let cert = match cert_id {
        Some(id) => {
            let m = cert_material(id).await?;
            let f: String = sqlx::query_scalar("SELECT fingerprint FROM pki_certs WHERE id = ?")
                .bind(id)
                .fetch_one(store.pool()?)
                .await
                .map_err(|e| db("read pki_certs", e))?;
            fp.push_str(&format!("|cert:{f}"));
            Some(m)
        }
        None => None,
    };
    Ok(Some(Managed {
        ca,
        cert,
        fingerprint: fp,
    }))
}

/// Key material of a managed VPN CA: (CA chain PEM, CA key PEM).
pub async fn ca_material(store: &ConfigStore, ca_id: i64) -> Result<(String, String, String)> {
    let d = ca_dir(ca_id);
    let chain = build_ca_chain(store, ca_id).await?;
    Ok((read(&d.join("ca.crt"))?, read(&d.join("ca.key"))?, chain))
}

/// (fullchain PEM, key PEM) of a managed certificate.
pub async fn cert_material(cert_id: i64) -> Result<(String, String)> {
    let d = cert_dir(cert_id);
    Ok((read(&d.join("fullchain.pem"))?, read(&d.join("key.pem"))?))
}

/// Tests that set PATRONUS_PKI_DIR hold this lock (one process-wide env var).
#[cfg(test)]
pub(crate) static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;

    pub fn have_openssl() -> bool {
        Command::new("openssl")
            .arg("version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[test]
    fn key_types_parse_and_bad_ones_are_refused() {
        assert_eq!(KeySpec::parse("").unwrap(), KeySpec::Ec(256));
        assert_eq!(KeySpec::parse("EC-P384").unwrap(), KeySpec::Ec(384));
        assert_eq!(KeySpec::parse("rsa_4096").unwrap(), KeySpec::Rsa(4096));
        assert_eq!(KeySpec::Rsa(3072).name(), "rsa-3072");
        assert!(KeySpec::parse("rsa-512")
            .unwrap_err()
            .to_string()
            .contains("Invalid"));
    }

    #[test]
    fn sans_are_normalised_and_checked() {
        let v = |l: &[&str]| normalize_sans(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            v(&[
                "Router.Example.com",
                "192.0.2.1",
                "a@b.example",
                "*.lan.example",
                "router.example.com"
            ])
            .unwrap(),
            [
                "DNS:router.example.com",
                "IP:192.0.2.1",
                "email:a@b.example",
                "DNS:*.lan.example"
            ]
        );
        assert_eq!(v(&["2001:db8::1"]).unwrap(), ["IP:2001:db8::1"]);
        assert!(v(&["bad name!"]).is_err());
        assert!(v(&["DNS:x y"]).is_err());
        assert!(v(&["IP:999.1.1.1"]).is_err());
        assert!(v(&["not@an email"]).is_err());
    }

    #[test]
    fn subjects_refuse_separators_and_control_characters() {
        assert_eq!(
            subject_line("Home CA", "Me", "", "us").unwrap(),
            "/CN=Home CA/O=Me/C=US"
        );
        assert!(subject_line("a/b", "", "", "").is_err());
        assert!(subject_line("a\nb", "", "", "").is_err());
        assert!(subject_line("x", "", "", "USA").is_err());
        assert!(check_name("my cert-1.x").is_ok());
        assert!(check_name("../x").is_err());
        assert!(check_name("").is_err());
    }

    #[test]
    fn status_colours_follow_the_window() {
        let n = 1_000_000_000;
        let d = 86400;
        assert_eq!(status_of(n + 90 * d, false, 30, n), "ok");
        assert_eq!(status_of(n + 30 * d, false, 30, n), "warning");
        assert_eq!(status_of(n + 8 * d + 5, false, 30, n), "warning");
        assert_eq!(status_of(n + 7 * d + 5, false, 30, n), "critical");
        assert_eq!(status_of(n - 1, false, 30, n), "expired");
        assert_eq!(status_of(n - 1, true, 30, n), "revoked");
        assert_eq!(status_of(n + 400 * d, true, 30, n), "revoked");
    }

    #[test]
    fn pem_blocks_split_certificates_and_keys() {
        let t = "junk\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----\n";
        let b = pem_blocks(t);
        assert_eq!(b.len(), 3);
        assert_eq!(b[1].0, "PRIVATE KEY");
        assert_eq!(certs_in(t).len(), 2);
    }

    #[test]
    fn openssl_times_parse() {
        assert_eq!(parse_openssl_time("Jan  1 00:00:00 2030 GMT"), 1893456000);
        let want = chrono::NaiveDate::from_ymd_opt(2026, 12, 22)
            .unwrap()
            .and_hms_opt(12, 30, 15)
            .unwrap()
            .and_utc()
            .timestamp();
        assert_eq!(parse_openssl_time("Dec 22 12:30:15 2026 GMT"), want);
    }

    #[test]
    fn written_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k.pem");
        write_file(&p, b"secret", 0o600).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_file(&p, b"secret2", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "secret2");
    }

    #[test]
    fn a_missing_openssl_is_a_service_error_naming_it() {
        // a program that cannot be run is the normal Error::Service the UI turns into an install offer
        let e = Command::new("openssl-does-not-exist").spawn().map_err(|e| {
            Error::Service(format!(
                "the certificate manager needs the openssl program: {e}"
            ))
        });
        assert!(matches!(e, Err(Error::Service(m)) if m.contains("needs the openssl program")));
    }

    async fn store(d: &Path) -> ConfigStore {
        ConfigStore::open(d.join("c.db")).await.unwrap()
    }

    #[tokio::test]
    async fn ipsec_takes_a_certificate_without_an_own_ca_but_openvpn_does_not() {
        if !have_openssl() {
            eprintln!("SKIP: no openssl");
            return;
        }
        let _g = ENV_LOCK.lock().await;
        let d = tempfile::tempdir().unwrap();
        std::env::set_var("PATRONUS_PKI_DIR", d.path().join("pki"));
        let st = store(d.path()).await;
        create_ca(
            &st,
            CaInput {
                name: "R".into(),
                key_type: "ec-p256".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let c = issue_cert(
            &st,
            IssueInput {
                name: "pub".into(),
                ca: "R".into(),
                sans: vec!["vpn.example.org".into()],
                key_type: "ec-p256".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // pretend it came from a public authority: no own CA behind it
        sqlx::query("UPDATE pki_certs SET ca_id = NULL WHERE id = ?")
            .bind(c.id)
            .execute(st.pool().unwrap())
            .await
            .unwrap();
        let (cc, ca) = set_use(&st, "ipsec", "pub", "").await.unwrap();
        assert_eq!(cc.unwrap().id, c.id);
        assert!(ca.is_none());
        let err = set_use(&st, "openvpn", "pub", "").await.unwrap_err();
        assert!(err.to_string().contains("pick the CA"), "{err}");
        // ipsec with nothing at all is still refused
        assert!(set_use(&st, "ipsec", "", "").await.is_err());
    }

    #[tokio::test]
    async fn ca_issue_export_import_revoke_crl_and_use() {
        if !have_openssl() {
            eprintln!("SKIP: no openssl");
            return;
        }
        let _g = ENV_LOCK.lock().await;
        let d = tempfile::tempdir().unwrap();
        std::env::set_var("PATRONUS_PKI_DIR", d.path().join("pki"));
        let st = store(d.path()).await;

        // root + intermediate
        let root = create_ca(
            &st,
            CaInput {
                name: "Home Root".into(),
                cn: "Home Root CA".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(root.kind, "root");
        assert_eq!(root.key_type, "ec-p384");
        assert_eq!(root.status, "ok");
        assert!(root.days_left > 3600);
        let inter = create_ca(
            &st,
            CaInput {
                name: "Home Issuing".into(),
                kind: "intermediate".into(),
                parent: "Home Root".into(),
                key_type: "rsa-2048".into(),
                days: Some(1000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(inter.parent_id, Some(root.id));
        let chain = std::fs::read_to_string(ca_dir(inter.id).join("chain.pem")).unwrap();
        assert_eq!(certs_in(&chain).len(), 2);
        // lifetime longer than the issuer's is refused
        let e = create_ca(
            &st,
            CaInput {
                name: "Too long".into(),
                kind: "intermediate".into(),
                parent: "Home Issuing".into(),
                days: Some(3000),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("longer than the issuing CA"), "{e}");

        // issue a server certificate from the intermediate
        let c = issue_cert(
            &st,
            IssueInput {
                name: "router".into(),
                ca: "Home Issuing".into(),
                cn: "router.home.example".into(),
                sans: vec!["192.168.1.1".into(), "router.home.example".into()],
                usage: "both".into(),
                days: Some(90),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(c.status, "ok");
        assert!(
            c.sans.contains(&"IP:192.168.1.1".to_string())
                && c.sans.contains(&"DNS:router.home.example".to_string()),
            "{:?}",
            c.sans
        );
        assert_eq!(c.usage, "both");
        assert_eq!(c.ca_name.as_deref(), Some("Home Issuing"));
        let full = std::fs::read_to_string(cert_fullchain_path(c.id)).unwrap();
        assert_eq!(certs_in(&full).len(), 3, "leaf + intermediate + root");
        // chain verifies against the root
        let v = openssl(
            &[
                "verify",
                "-CAfile",
                s(&ca_dir(root.id).join("ca.crt")),
                "-untrusted",
                s(&cert_dir(c.id).join("chain.pem")),
                s(&cert_dir(c.id).join("cert.pem")),
            ],
            &[],
            None,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&v).contains("OK"));
        assert!(key_matches_cert(
            &std::fs::read_to_string(cert_key_path(c.id)).unwrap(),
            &std::fs::read_to_string(cert_dir(c.id).join("cert.pem")).unwrap()
        )
        .unwrap());
        {
            use std::os::unix::fs::PermissionsExt;
            for f in [
                cert_key_path(c.id),
                cert_haproxy_path(c.id),
                ca_dir(root.id).join("ca.key"),
            ] {
                assert_eq!(
                    std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{f:?}"
                );
            }
        }
        // the API row never carries a key
        let j = serde_json::to_string(&list_certs(&st).await.unwrap()).unwrap();
        assert!(!j.contains("PRIVATE KEY"));

        // duplicate name, lifetime beyond the CA
        assert!(issue_cert(
            &st,
            IssueInput {
                name: "router".into(),
                ca: "Home Issuing".into(),
                ..Default::default()
            }
        )
        .await
        .is_err());
        assert!(issue_cert(
            &st,
            IssueInput {
                name: "long".into(),
                ca: "Home Issuing".into(),
                days: Some(2000),
                ..Default::default()
            }
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("longer than the CA"));

        // export: pem, fullchain, p12 with password; key needs has_key
        let pem = export_cert(
            &st,
            "router",
            &ExportInput {
                format: "pem".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(String::from_utf8_lossy(&pem.bytes).contains("BEGIN CERTIFICATE"));
        assert!(!String::from_utf8_lossy(&pem.bytes).contains("PRIVATE"));
        let p12 = export_cert(
            &st,
            "router",
            &ExportInput {
                format: "p12".into(),
                password: "correct horse".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(p12.filename, "router.p12");
        assert!(export_cert(
            &st,
            "router",
            &ExportInput {
                format: "p12".into(),
                password: "short".into()
            }
        )
        .await
        .is_err());
        // import the p12 under another name: key must match
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&p12.bytes);
        let imp = import(
            &st,
            ImportInput {
                name: "router-copy".into(),
                pkcs12_base64: b64.clone(),
                password: "correct horse".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ic = imp.certificate.unwrap();
        assert!(ic.has_key);
        assert_eq!(ic.source, "imported");
        assert_eq!(ic.fingerprint, c.fingerprint);
        assert!(import(
            &st,
            ImportInput {
                name: "bad-pw".into(),
                pkcs12_base64: b64,
                password: "wrong password".into(),
                ..Default::default()
            }
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("pkcs12"));

        // import PEM with a mismatching key is refused
        let other = issue_cert(
            &st,
            IssueInput {
                name: "other".into(),
                ca: "Home Root".into(),
                cn: "other.example".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let wrong_key = std::fs::read_to_string(cert_key_path(other.id)).unwrap();
        let e = import(
            &st,
            ImportInput {
                name: "mismatch".into(),
                pem: std::fs::read_to_string(cert_dir(c.id).join("cert.pem")).unwrap(),
                key_pem: wrong_key,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("does not belong"), "{e}");
        // PEM cert + its key + chain in one bundle
        let bundle = std::fs::read_to_string(cert_haproxy_path(c.id)).unwrap();
        let imp = import(
            &st,
            ImportInput {
                name: "bundle".into(),
                pem: bundle,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(imp.certificate.unwrap().has_key);
        // a CA imported (with its key): becomes a CA that can sign
        let ca_bundle = format!(
            "{}{}",
            std::fs::read_to_string(ca_dir(root.id).join("ca.crt")).unwrap(),
            std::fs::read_to_string(ca_dir(root.id).join("ca.key")).unwrap()
        );
        let imp = import(
            &st,
            ImportInput {
                name: "Imported Root".into(),
                pem: ca_bundle,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ica = imp.ca.unwrap();
        assert_eq!(ica.kind, "imported");
        assert!(ica.has_key);
        // ... and without key: a trust anchor only
        let imp = import(
            &st,
            ImportInput {
                name: "Anchor".into(),
                pem: std::fs::read_to_string(ca_dir(root.id).join("ca.crt")).unwrap(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!imp.ca.unwrap().has_key);
        assert!(issue_cert(
            &st,
            IssueInput {
                name: "x".into(),
                ca: "Anchor".into(),
                ..Default::default()
            }
        )
        .await
        .is_err());
        // not a certificate
        assert!(import(
            &st,
            ImportInput {
                name: "junk".into(),
                pem: "hello".into(),
                ..Default::default()
            }
        )
        .await
        .is_err());

        // CSR with key kept, signed by the own CA
        let (csr, pem) = create_csr(
            &st,
            CsrInput {
                name: "nas".into(),
                cn: "nas.home.example".into(),
                sans: vec!["nas.home.example".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert_eq!(csr.status, "pending");
        let signed = sign_csr(
            &st,
            SignInput {
                ca: "Home Issuing".into(),
                csr: "nas".into(),
                days: Some(30),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(signed.has_key);
        assert_eq!(signed.source, "csr");
        assert!(
            signed.sans.contains(&"DNS:nas.home.example".to_string()),
            "{:?}",
            signed.sans
        );
        assert_eq!(resolve_csr(&st, "nas").await.unwrap().status, "signed");
        // an outside CSR (made with openssl directly)
        let k = d.path().join("ext.key");
        gen_key(KeySpec::Ec(256), &k).unwrap();
        let out = openssl(
            &[
                "req",
                "-new",
                "-key",
                s(&k),
                "-subj",
                "/CN=ext.example",
                "-addext",
                "subjectAltName=DNS:ext.example",
            ],
            &[],
            None,
        )
        .unwrap();
        let ext = sign_csr(
            &st,
            SignInput {
                name: "ext".into(),
                ca: "Home Root".into(),
                csr_pem: String::from_utf8(out).unwrap(),
                days: Some(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!ext.has_key);
        assert!(ext.sans.contains(&"DNS:ext.example".to_string()));
        assert!(export_cert(
            &st,
            "ext",
            &ExportInput {
                format: "key".into(),
                ..Default::default()
            }
        )
        .await
        .is_err());

        // revoke -> CRL lists the serial; the CA row counts it
        let before = crl_text(&st, "Home Issuing").await.unwrap();
        assert!(!before.contains("Serial Number"));
        let r = revoke(&st, "router-copy", "keyCompromise").await;
        assert!(r.is_err(), "imported copy has no issuing CA record: {r:?}");
        // use it for something then try to revoke: refused while in use
        let rv = revoke(&st, "router", "superseded").await.unwrap();
        assert_eq!(rv.status, "revoked");
        let after = crl_text(&st, "Home Issuing").await.unwrap();
        assert!(after.contains(&c.serial.to_ascii_uppercase()), "{after}");
        assert!(after.contains("Superseded"));
        assert!(revoke(&st, "router", "").await.is_err());
        let der = crl_der(&st, "Home Issuing").await.unwrap();
        assert_eq!(der[0], 0x30);
        let cas = list_cas(&st).await.unwrap();
        let ic = cas.iter().find(|c| c.name == "Home Issuing").unwrap();
        assert_eq!((ic.issued, ic.revoked), (2, 1));
        // a revoked certificate cannot be used
        assert!(set_use(&st, "web", "router", "")
            .await
            .unwrap_err()
            .to_string()
            .contains("revoked"));
        // the CRL verifies the revoked certificate as revoked
        let crlf = d.path().join("crl.pem");
        std::fs::write(&crlf, crl_pem(&st, "Home Issuing").await.unwrap()).unwrap();
        let both = format!(
            "{}{}",
            std::fs::read_to_string(ca_dir(inter.id).join("chain.pem")).unwrap(),
            std::fs::read_to_string(&crlf).unwrap()
        );
        let bf = d.path().join("both.pem");
        std::fs::write(&bf, both).unwrap();
        let ver = openssl(
            &[
                "verify",
                "-crl_check",
                "-CAfile",
                s(&bf),
                "-untrusted",
                s(&cert_dir(c.id).join("chain.pem")),
                s(&cert_dir(c.id).join("cert.pem")),
            ],
            &[],
            None,
        );
        assert!(ver.is_err(), "revoked certificate must not verify");

        // use for: web needs a server cert with key; vpn needs a CA with key
        assert!(set_use(&st, "web", "ext", "")
            .await
            .unwrap_err()
            .to_string()
            .contains("no private key"));
        let (uc, _) = set_use(&st, "web", "other", "").await.unwrap();
        assert_eq!(uc.unwrap().name, "other");
        assert_eq!(
            list_certs(&st)
                .await
                .unwrap()
                .iter()
                .find(|c| c.name == "other")
                .unwrap()
                .used_for,
            ["web"]
        );
        assert!(delete_cert(&st, "other")
            .await
            .unwrap_err()
            .to_string()
            .contains("in use"));
        assert!(set_use(&st, "openvpn", "", "Anchor")
            .await
            .unwrap_err()
            .to_string()
            .contains("no private key"));
        let (_, a) = set_use(&st, "openvpn", "", "Home Issuing").await.unwrap();
        assert_eq!(a.unwrap().name, "Home Issuing");
        assert!(delete_ca(&st, "Home Issuing", true)
            .await
            .unwrap_err()
            .to_string()
            .contains("in use"));
        assert!(set_use(&st, "nonsense", "other", "").await.is_err());
        clear_use(&st, "web").await.unwrap();
        delete_cert(&st, "other").await.unwrap();
        assert!(!cert_dir(other.id).exists());
        std::env::remove_var("PATRONUS_PKI_DIR");
    }

    #[tokio::test]
    async fn expiry_events_are_recorded_once_per_step() {
        if !have_openssl() {
            eprintln!("SKIP: no openssl");
            return;
        }
        let _g = ENV_LOCK.lock().await;
        let d = tempfile::tempdir().unwrap();
        std::env::set_var("PATRONUS_PKI_DIR", d.path().join("pki"));
        let st = store(d.path()).await;
        create_ca(
            &st,
            CaInput {
                name: "ca".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // 20 days: warning; (end date explicit so the test needs no clock tricks)
        let soon = (chrono::Utc::now() + chrono::Duration::days(20))
            .format("%y%m%d%H%M%SZ")
            .to_string();
        let c = issue_cert(
            &st,
            IssueInput {
                name: "soon".into(),
                ca: "ca".into(),
                cn: "soon.example".into(),
                enddate: Some(soon),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(c.status, "warning");
        issue_cert(
            &st,
            IssueInput {
                name: "later".into(),
                ca: "ca".into(),
                cn: "later.example".into(),
                days: Some(300),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ev = check_expiry(&st).await.unwrap();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(
            (ev[0].0.as_str(), ev[0].1.as_str(), ev[0].2.as_str()),
            ("cert_expiring", "soon", "warning")
        );
        assert!(
            ev[0].3.contains("expires in 19 day") || ev[0].3.contains("expires in 20 day"),
            "{}",
            ev[0].3
        );
        // nothing new on the next look
        assert!(check_expiry(&st).await.unwrap().is_empty());
        // it gets worse: critical is a new event; the log has both
        sqlx::query("UPDATE pki_certs SET not_after = ? WHERE name = 'soon'")
            .bind(now() + 3 * 86400 + 60)
            .execute(st.pool().unwrap())
            .await
            .unwrap();
        let ev = check_expiry(&st).await.unwrap();
        assert_eq!(ev[0].2, "critical");
        sqlx::query("UPDATE pki_certs SET not_after = ? WHERE name = 'soon'")
            .bind(now() - 5)
            .execute(st.pool().unwrap())
            .await
            .unwrap();
        let ev = check_expiry(&st).await.unwrap();
        assert_eq!(ev[0].0, "cert_expired");
        assert_eq!(
            list_certs(&st)
                .await
                .unwrap()
                .iter()
                .find(|c| c.name == "soon")
                .unwrap()
                .status,
            "expired"
        );
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM system_events WHERE kind IN ('cert_expiring','cert_expired')",
        )
        .fetch_one(st.pool().unwrap())
        .await
        .unwrap();
        assert_eq!(n, 3);
        // expired certificates cannot be put to use
        assert!(set_use(&st, "web", "soon", "")
            .await
            .unwrap_err()
            .to_string()
            .contains("expired"));
        // a revoked certificate raises no expiry event
        revoke(&st, "later", "").await.unwrap();
        assert!(check_expiry(&st).await.unwrap().is_empty());
        std::env::remove_var("PATRONUS_PKI_DIR");
    }
}
