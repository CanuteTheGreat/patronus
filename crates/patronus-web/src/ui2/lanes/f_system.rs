//! Lane F (System): General, Updates, Backups & history, Users & access, Certificates, Diagnostics, Logs,
//! Intrusion detection, High availability, Packages and Power. Pages are small server-drawn shells; the page
//! scripts (`ui2/js/sys-*.js`) read the existing `/api/*` routes and draw what the router says right now.
//! The one backend piece here is the readable difference of a configuration revision or backup
//! (`/api/v1/ui/system/diff/...`): the old API returns raw table rows, this turns them into "what will change".
use crate::auth::AdminUser;
use crate::auth::AuthUser;
use crate::state::AppState;
use crate::ui2::assets::Asset;
use crate::ui2::shell::{self, Ctx, Page};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const JS: &str = "application/javascript; charset=utf-8";

macro_rules! script {
    ($n:literal) => {
        Asset {
            name: $n,
            content_type: JS,
            body: include_str!(concat!("../../../ui2/js/", $n)),
        }
    };
}

pub const ASSETS: &[Asset] = &[
    script!("sys-common.js"),
    script!("sys-general.js"),
    script!("sys-updates.js"),
    script!("sys-history.js"),
    script!("sys-access.js"),
    script!("sys-certs.js"),
    script!("sys-diag.js"),
    script!("sys-logs.js"),
    script!("sys-ids.js"),
    script!("sys-ha.js"),
    script!("sys-packages.js"),
    script!("sys-power.js"),
];

/// (route, title, script, old route, features of which one must be built (empty = always), what the feature is)
struct Sys {
    path: &'static str,
    title: &'static str,
    script: &'static str,
    old: &'static str,
    need: &'static [&'static str],
    what: &'static str,
}

const PAGES: &[Sys] = &[
    Sys {
        path: "/system/general",
        title: "General",
        script: "sys-general.js",
        old: "/system",
        need: &[],
        what: "",
    },
    Sys {
        path: "/system/updates",
        title: "Updates",
        script: "sys-updates.js",
        old: "/system",
        need: &[],
        what: "",
    },
    Sys {
        path: "/system/history",
        title: "Backups & history",
        script: "sys-history.js",
        old: "/system",
        need: &[],
        what: "",
    },
    Sys {
        path: "/system/access",
        title: "Users & access",
        script: "sys-access.js",
        old: "/system",
        need: &[],
        what: "",
    },
    Sys {
        path: "/system/certs",
        title: "Certificates",
        script: "sys-certs.js",
        old: "/system",
        need: &[],
        what: "",
    },
    Sys {
        path: "/system/diagnostics",
        title: "Diagnostics",
        script: "sys-diag.js",
        old: "/diagnostics",
        need: &[],
        what: "",
    },
    Sys {
        path: "/system/logs",
        title: "Logs",
        script: "sys-logs.js",
        old: "/logs",
        need: &[],
        what: "",
    },
    Sys {
        path: "/system/ids",
        title: "Intrusion detection",
        script: "sys-ids.js",
        old: "/svc/ids",
        need: &["intrusion-detection"],
        what: "Intrusion detection",
    },
    Sys {
        path: "/system/ha",
        title: "High availability",
        script: "sys-ha.js",
        old: "/ha",
        need: &["ha"],
        what: "High availability",
    },
    Sys {
        path: "/system/packages",
        title: "Packages",
        script: "sys-packages.js",
        old: "/packages",
        need: &["plugins"],
        what: "Packages and plugins",
    },
    Sys {
        path: "/system/power",
        title: "Power",
        script: "sys-power.js",
        old: "/system",
        need: &[],
        what: "",
    },
];

async fn sys_page(
    state: AppState,
    headers: HeaderMap,
    uri: Uri,
    user: AuthUser,
    path: &'static str,
) -> Response {
    let Some(pg) = PAGES.iter().find(|p| p.path == path) else {
        return Redirect::to("/system").into_response();
    };
    if !crate::ui2::wants(&state, &headers, &uri, Some(&user.session)).await {
        // the old UI has these on its own pages; a v2 address opened under the old UI goes to the nearest one
        return Redirect::to(pg.old).into_response();
    }
    let ctx = Ctx::new(&state, &user.session).await;
    let id = path.trim_start_matches('/').replace('/', "-");
    let body = if !pg.need.is_empty() && !pg.need.iter().any(|f| ctx.built.contains(f)) {
        format!(
            r#"<div id="sys" data-testid="{id}"><div class="empty"><h3>{what} is not on this unit</h3><div>This build of Patronus does not include it, so there is nothing to set up here. Everything else under System works as usual.</div><div style="margin-top:14px"><a class="btn" href="/system/general">Back to General</a></div></div></div>"#,
            what = shell::esc(pg.what)
        )
    } else {
        format!(
            r#"<div id="sys" data-testid="{id}" aria-busy="true"><div class="muted" style="padding:24px 4px">Reading the router…</div></div><noscript><div class="banner warn">This page needs JavaScript to show the router's state.</div></noscript>"#
        )
    };
    let mut p = Page::new(pg.title, path, body);
    p.scripts = vec!["sys-common.js", pg.script];
    shell::page(&ctx, p)
}

pub fn routes() -> Router<AppState> {
    let mut r = Router::new();
    macro_rules! sub {
        ($r:expr, $path:literal) => {
            $r.route(
                $path,
                get(
                    |State(s): State<AppState>, h: HeaderMap, u: Uri, user: AuthUser| async move {
                        sys_page(s, h, u, user, $path).await
                    },
                ),
            )
        };
    }
    r = sub!(r, "/system/general");
    r = sub!(r, "/system/updates");
    r = sub!(r, "/system/history");
    r = sub!(r, "/system/access");
    r = sub!(r, "/system/certs");
    r = sub!(r, "/system/diagnostics");
    r = sub!(r, "/system/logs");
    r = sub!(r, "/system/ids");
    r = sub!(r, "/system/ha");
    r = sub!(r, "/system/packages");
    r = sub!(r, "/system/power");
    r.route("/api/v1/ui/system/diff/revision/:id", get(diff_revision))
        .route("/api/v1/ui/system/facts", get(facts))
        .route("/api/v1/ui/system/web-cert", get(web_cert))
        .route(
            "/api/v1/ui/system/capture.pcap",
            axum::routing::post(capture_pcap),
        )
        .route("/api/v1/ui/system/diff/backup/:name", get(diff_backup))
        .route(
            "/api/v1/ui/system/diff/upload",
            axum::routing::post(diff_upload).layer(axum::extract::DefaultBodyLimit::max(32 << 20)),
        )
}

// ---- the web interface certificate -------------------------------------------------------------------------
// Until the certificate manager lands this is the only certificate the router can honestly describe: the file the
// web interface serves. Read with a small DER walker (no new dependency); anything it cannot read is said, not guessed.

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn unb64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for ch in s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=') {
        let v = B64.iter().position(|b| *b == ch)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// One DER element at the start of `d`: (tag, content, whole element length).
fn der(d: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *d.first()?;
    let l0 = *d.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for b in d.get(2..2 + n)? {
            l = (l << 8) | *b as usize;
        }
        (l, 2 + n)
    };
    let content = d.get(hdr..hdr.checked_add(len)?)?;
    Some((tag, content, hdr + len))
}

fn der_children(mut d: &[u8]) -> Vec<(u8, &[u8])> {
    let mut v = Vec::new();
    while let Some((t, c, n)) = der(d) {
        v.push((t, c));
        d = &d[n..];
    }
    v
}

/// `CN` of a distinguished name, else its first value.
fn name_text(name: &[u8]) -> String {
    let mut first = None;
    for (_, set) in der_children(name) {
        for (_, atv) in der_children(set) {
            let kids = der_children(atv);
            if let (Some((_, oid)), Some((_, val))) = (kids.first(), kids.get(1)) {
                let text = String::from_utf8_lossy(val).into_owned();
                if oid == &[0x55, 0x04, 0x03] {
                    return text;
                }
                first.get_or_insert(text);
            }
        }
    }
    first.unwrap_or_default()
}

fn der_time(tag: u8, v: &[u8]) -> Option<i64> {
    let t = std::str::from_utf8(v).ok()?.trim_end_matches('Z');
    let fmt = if tag == 0x17 {
        "%y%m%d%H%M%S"
    } else {
        "%Y%m%d%H%M%S"
    };
    chrono::NaiveDateTime::parse_from_str(t, fmt)
        .ok()
        .map(|d| d.and_utc().timestamp())
}

#[derive(Debug, PartialEq)]
struct CertInfo {
    subject: String,
    issuer: String,
    not_before: i64,
    not_after: i64,
    names: Vec<String>,
    sha256: String,
}

fn cert_info(pem: &str) -> Option<CertInfo> {
    use sha2::{Digest, Sha256};
    let body = pem
        .split("-----BEGIN CERTIFICATE-----")
        .nth(1)?
        .split("-----END CERTIFICATE-----")
        .next()?;
    let raw = unb64(body)?;
    let (_, cert, _) = der(&raw)?;
    let (_, tbs, _) = der(cert)?;
    let mut f = der_children(tbs);
    if f.first().map(|x| x.0) == Some(0xA0) {
        f.remove(0);
    }
    // serial, signature, issuer, validity, subject, public key, then the optional extensions
    let (issuer, validity, subject) = (f.get(2)?.1, f.get(3)?.1, f.get(4)?.1);
    let times = der_children(validity);
    let not_before = der_time(times.first()?.0, times.first()?.1)?;
    let not_after = der_time(times.get(1)?.0, times.get(1)?.1)?;
    let mut names = Vec::new();
    for (t, ext) in f.iter().skip(6) {
        if *t != 0xA3 {
            continue;
        }
        let Some((_, list, _)) = der(ext) else {
            continue;
        };
        for (_, e) in der_children(list) {
            let k = der_children(e);
            if k.first().map(|x| x.1) != Some(&[0x55, 0x1D, 0x11][..]) {
                continue;
            }
            let Some((_, val)) = k.last() else { continue };
            let Some((_, seq, _)) = der(val) else {
                continue;
            };
            for (gt, g) in der_children(seq) {
                match (gt, g.len()) {
                    (0x82, _) => names.push(String::from_utf8_lossy(g).into_owned()),
                    (0x87, 4) => {
                        names.push(std::net::Ipv4Addr::new(g[0], g[1], g[2], g[3]).to_string())
                    }
                    (0x87, 16) => {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(g);
                        names.push(std::net::Ipv6Addr::from(o).to_string());
                    }
                    _ => {}
                }
            }
        }
    }
    let sha256 = Sha256::digest(&raw)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Some(CertInfo {
        subject: name_text(subject),
        issuer: name_text(issuer),
        not_before,
        not_after,
        names,
        sha256,
    })
}

/// GET /api/v1/ui/system/web-cert: the certificate file the web interface serves, described.
async fn web_cert(State(state): State<AppState>, _u: AuthUser) -> Response {
    let eff = match state.lan.web_overview().await {
        Ok(v) => v["effective"].clone(),
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    let named = eff["tls_cert"].as_str().unwrap_or("").to_string();
    let key_named = !eff["tls_key"].as_str().unwrap_or("").is_empty();
    let own = !named.is_empty() && key_named;
    let path = if own {
        std::path::PathBuf::from(&named)
    } else {
        crate::tls::default_tls_dir().join("cert.pem")
    };
    let pem = std::fs::read_to_string(&path).ok();
    let info = pem.as_deref().and_then(cert_info);
    // the pin helper lives in the failover module: a build without failover has no pin to show
    #[cfg(feature = "ha")]
    let pin = pem.as_deref().and_then(crate::state::ha_sync::spki_pin);
    #[cfg(not(feature = "ha"))]
    let pin: Option<String> = None;
    let now = chrono::Utc::now().timestamp();
    Json(json!({
        "source": if own { "own" } else { "generated" },
        "path": path.display().to_string(),
        "readable": pem.is_some(),
        "parsed": info.is_some(),
        "subject": info.as_ref().map(|i| i.subject.clone()),
        "issuer": info.as_ref().map(|i| i.issuer.clone()),
        "self_signed": info.as_ref().map(|i| i.subject == i.issuer),
        "not_before": info.as_ref().map(|i| i.not_before),
        "not_after": info.as_ref().map(|i| i.not_after),
        "days_left": info.as_ref().map(|i| (i.not_after - now).div_euclid(86400)),
        "names": info.as_ref().map(|i| i.names.clone()).unwrap_or_default(),
        "sha256": info.as_ref().map(|i| i.sha256.clone()),
        "pin": pin,
    }))
    .into_response()
}

// ---- packet capture as a file ----------------------------------------------------------------------------------

/// POST /api/v1/ui/system/capture.pcap {interface, count, seconds, proto, host, port}: the same capture the Diagnostics
/// page shows as text, handed over as a standard capture file that Wireshark opens. Administrators only; limits as the text capture.
async fn capture_pcap(_a: AdminUser, Json(req): Json<Value>) -> Response {
    let fail = |code: StatusCode, m: String| (code, Json(json!({"error": m}))).into_response();
    let spec = match patronus_network::sysops::capture_spec(&req) {
        Ok(s) => s,
        Err(e) => return fail(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let out = tokio::task::spawn_blocking(move || {
        let tcpdump = [
            "/usr/sbin/tcpdump",
            "/usr/bin/tcpdump",
            "/sbin/tcpdump",
            "/bin/tcpdump",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists());
        let Some(tcpdump) = tcpdump else {
            return Err(
                "tcpdump is not installed on this router. Install it from Packages.".to_string(),
            );
        };
        std::process::Command::new("timeout")
            .args([
                "-s",
                "INT",
                &spec.seconds.to_string(),
                tcpdump,
                "-nn",
                "-s",
                "0",
                "-c",
                &spec.count.to_string(),
                "-i",
                &spec.iface,
                "-w",
                "-",
            ])
            .args(spec.filter.split_whitespace())
            .output()
            .map_err(|e| format!("cannot run tcpdump: {e}"))
    })
    .await;
    match out {
        Ok(Ok(o)) if o.stdout.len() >= 24 => (
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "application/vnd.tcpdump.pcap",
                ),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"capture.pcap\"",
                ),
            ],
            o.stdout,
        )
            .into_response(),
        Ok(Ok(o)) => {
            let err = String::from_utf8_lossy(&o.stderr);
            fail(
                StatusCode::BAD_GATEWAY,
                format!(
                    "Nothing was captured{}",
                    err.lines()
                        .next()
                        .map(|l| format!(": {l}"))
                        .unwrap_or_default()
                ),
            )
        }
        Ok(Err(m)) => fail(StatusCode::SERVICE_UNAVAILABLE, m),
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// "Model, 8 logical CPUs": the processors the kernel lists, not the share this process may use (a container with a CPU quota
/// would otherwise say 1 on a machine the activity page rightly shows as 8).
fn cpu_summary() -> String {
    let text = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let n = text.lines().filter(|l| l.starts_with("processor")).count();
    let n = if n > 0 {
        n
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0)
    };
    let model = text
        .lines()
        .find(|l| {
            l.starts_with("model name") || l.starts_with("Hardware") || l.starts_with("Model")
        })
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string());
    let cpus = format!("{n} logical CPU{}", if n == 1 { "" } else { "s" });
    match model {
        Some(m) => format!("{m} ({cpus})"),
        None => cpus,
    }
}

// ---- facts about this router (what the General page shows) --------------------------------------------------

async fn facts(State(state): State<AppState>, _u: AuthUser) -> Response {
    use crate::state::host;
    let cfg = state.system.get_config().await.unwrap_or_default();
    let disk = host::disk("/");
    let about = crate::routes::legal::about_links(&state).await;
    Json(json!({
        "hostname": cfg.hostname, "domain": cfg.domain, "timezone": cfg.timezone, "dns_servers": cfg.dns_servers,
        "version": env!("CARGO_PKG_VERSION"), "tier": crate::routes::release_info().1,
        "kernel": host::kernel(), "arch": std::env::consts::ARCH, "cpu": cpu_summary(),
        "uptime_secs": host::uptime_secs(),
        "disk": disk.map(|(u, t)| json!({"used": u, "total": t})),
        "memory_total": host::memory().map(|m| m.1),
        "memory_used_percent": host::memory().map(|m| m.0),
        "boot_archive": std::path::Path::new("/usr/libexec/patronus/boot-logs").is_file(),
        "init": format!("{:?}", patronus_core::ServiceManager::detect_init_system()),
        "site_url": about.site_url, "source_url": about.source_url, "support_url": about.support_url,
    }))
    .into_response()
}

// ---- the readable difference ---------------------------------------------------------------------------------

/// A plain name for a configuration table (what an operator calls it).
fn label(table: &str) -> String {
    let l = match table {
        "firewall_rules" => "Firewall rules",
        "firewall_aliases" => "Firewall aliases",
        "firewall_alias_sources" => "Alias web lists",
        "firewall_schedules" => "Schedules",
        "nat_rules" => "Port forwards and NAT",
        "interfaces" => "Network ports",
        "interface_addresses" => "Port addresses",
        "interface_groups" | "interface_group_members" => "Interface groups",
        "vlans" => "VLANs",
        "l2_bonds" | "l2_bond_members" => "Link aggregation",
        "l2_bridges" | "l2_bridge_members" => "Bridges",
        "pppoe_links" => "PPPoE",
        "routes" => "Static routes",
        "route_gateways" | "route_gateway_groups" | "route_gateway_group_members" => "Gateways",
        "dhcp_pools" => "DHCP pools",
        "dhcp_static_mappings" => "Fixed DHCP addresses",
        "dhcp6_pools" => "DHCPv6 pools",
        "dhcp_relays" => "DHCP relays",
        "dns_host_overrides" => "DNS local names",
        "dns_domain_overrides" => "DNS domain overrides",
        "dns_blocklist" => "DNS block list",
        "dnsf_lists" | "dnsf_allow" | "dnsf_policy" | "dnsf_clientmap" => "DNS filtering",
        "wg_interfaces" => "WireGuard tunnels",
        "wg_peers" => "WireGuard peers",
        "ipsec_tunnels" => "IPsec tunnels",
        "ipsec_pki" => "IPsec certificates",
        "ipsec_rw_profiles" | "ipsec_rw_users" => "IPsec road warriors",
        "openvpn_clients" | "openvpn_pki" => "OpenVPN",
        "l2tp_users" => "L2TP users",
        "web_users" => "Web accounts",
        "rbac_groups" | "rbac_members" => "Groups and privileges",
        "api_keys" => "API keys",
        "auth_servers" => "External login (RADIUS/LDAP)",
        "backup_targets" => "Remote backup targets",
        "event_hooks" => "Notifications",
        "system_config" => "General settings",
        "lan_settings" => "Network service settings",
        "sysctls" => "Kernel tuning",
        "syslog_targets" => "Remote logging",
        "seg_devices" => "Devices",
        "seg_groups" | "seg_segments" | "seg_links" | "seg_services" => {
            "Device groups and isolation"
        }
        "seg_time_policies" | "seg_time_windows" => "Time limits",
        "seg_dns_policies" | "seg_dns_policy_lists" | "seg_dns_rules" => "Device DNS policy",
        "seg_wifi_networks" | "seg_wifi_creds" => "Wi-Fi networks",
        "ids_sources" | "ids_policies" | "ids_rules" | "ids_overrides" | "ids_suppress"
        | "ids_ifaces" => "Intrusion detection",
        "ha_vips" => "High-availability addresses",
        "qos_shapers" => "Traffic shaping",
        "plugins" | "plugin_keys" | "plugin_settings" => "Plugins",
        "wol_hosts" => "Wake-on-LAN hosts",
        "cron_jobs" => "Cron jobs",
        "nic_offload" => "NIC offload settings",
        "dashboard_layouts" => "Overview layout",
        "vrf_instances" | "vrf_members" => "VRFs",
        "revproxy_backends" | "revproxy_frontends" | "revproxy_rules" | "revproxy_servers" => {
            "Reverse proxy"
        }
        _ => "",
    };
    if !l.is_empty() {
        return l.to_string();
    }
    let t = table.replace('_', " ");
    let mut c = t.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

fn show(v: &Value) -> String {
    match v {
        Value::Null => "(none)".into(),
        Value::String(s) if s.is_empty() => "(empty)".into(),
        Value::String(s) => {
            let s: String = s.chars().take(120).collect();
            s
        }
        Value::Bool(b) => if *b { "on" } else { "off" }.into(),
        other => other.to_string(),
    }
}

/// The key that says two rows are the same thing in two versions: `id`, else `name`, else the first column.
fn key_of(row: &Value) -> Option<String> {
    let o = row.as_object()?;
    for k in ["id", "name", "key", "username", "slug"] {
        if let Some(v) = o.get(k) {
            return Some(format!("{k}={v}"));
        }
    }
    o.iter().next().map(|(k, v)| format!("{k}={v}"))
}

/// A short human title for a row.
fn title_of(row: &Value) -> String {
    let Some(o) = row.as_object() else {
        return show(row);
    };
    for k in [
        "name",
        "label",
        "username",
        "hostname",
        "description",
        "comment",
        "interface",
        "iface",
        "slug",
        "key",
        "id",
    ] {
        if let Some(v) = o.get(k) {
            if !v.is_null() && v != &json!("") {
                return show(v);
            }
        }
    }
    o.values().next().map(show).unwrap_or_default()
}

fn fields_of(row: &Value) -> Vec<Value> {
    row.as_object()
        .map(|o| {
            o.iter()
                .filter(|(k, v)| !v.is_null() && !matches!(k.as_str(), "created_at" | "updated_at"))
                .take(8)
                .map(|(k, v)| json!([k, show(v)]))
                .collect()
        })
        .unwrap_or_default()
}

/// A name that may hold a secret: its value is never sent to the browser.
fn secretish(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "hash",
        "token",
        "key",
        "totp",
        "recovery",
        "psk",
        "pin",
        "cred",
        "private",
    ]
    .iter()
    .any(|w| n.contains(w))
}

/// Blank the secrets of one row. A settings row (`key`, `value`) keeps its key, which is a name, and hides the value
/// when the name says it may be a secret; any other row hides the columns whose names say so.
fn redact(row: &Value) -> Value {
    let Some(o) = row.as_object() else {
        return row.clone();
    };
    let kv = o.contains_key("key") && o.contains_key("value");
    let key_secret = kv
        && o.get("key")
            .and_then(|k| k.as_str())
            .map(secretish)
            .unwrap_or(false);
    Value::Object(
        o.iter()
            .map(|(k, v)| {
                let flagged = k == "value"
                    && (key_secret || o.get("secret").and_then(|x| x.as_i64()) == Some(1));
                let col = !(kv && k == "key") && secretish(k);
                if (flagged || col) && !v.is_null() {
                    (k.clone(), json!("(hidden)"))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect(),
    )
}

/// A settings row the router writes about itself (when a list was last updated, the result), not something anyone set.
fn housekeeping(row: &Value) -> bool {
    let Some(k) = row.get("key").and_then(|k| k.as_str()) else {
        return false;
    };
    if row.get("value").is_none() {
        return false;
    }
    let k = k.to_ascii_lowercase();
    [
        "last_", "_last", "checked", "updated", "fetched", "status", "_seen",
    ]
    .iter()
    .any(|w| k.contains(w))
}

/// Rows of two configurations that differ, per table: `restored` (only in `old`) and `removed` (only in `current`).
fn table_diff(old: &Value, current: &Value) -> Vec<Value> {
    let empty = serde_json::Map::new();
    let tables = |d: &Value| {
        d.get("tables")
            .and_then(|t| t.as_object())
            .cloned()
            .unwrap_or_else(|| empty.clone())
    };
    let (ot, ct) = (tables(old), tables(current));
    let mut names: Vec<&String> = ot.keys().chain(ct.keys()).collect();
    names.sort();
    names.dedup();
    let rows = |t: &serde_json::Map<String, Value>, n: &str| {
        t.get(n)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for n in names {
        let (o, c) = (rows(&ot, n), rows(&ct, n));
        let restored: Vec<Value> = o.iter().filter(|r| !c.contains(r)).map(redact).collect();
        let removed: Vec<Value> = c.iter().filter(|r| !o.contains(r)).map(redact).collect();
        if restored.is_empty() && removed.is_empty() {
            continue;
        }
        out.push(json!({"table": n, "restored": restored, "removed": removed}));
    }
    out
}

/// Turn `config_diff` (rows brought back / rows that would go) into: added, removed, changed (same key, other
/// values, with the fields that differ). `restored` = in the old version only; `removed` = in the running one only.
pub(crate) fn readable(raw: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    for t in raw {
        let table = t["table"].as_str().unwrap_or("");
        let empty = vec![];
        // bookkeeping the router writes by itself (update times, last results) is counted, not listed
        let (restored, removed): (Vec<Value>, Vec<Value>) = (
            t["restored"].as_array().unwrap_or(&empty).clone(),
            t["removed"].as_array().unwrap_or(&empty).clone(),
        );
        let is_hidden = |r: &Value| housekeeping(r);
        let hidden = restored
            .iter()
            .chain(removed.iter())
            .filter(|r| is_hidden(r))
            .count();
        let restored: Vec<Value> = restored.into_iter().filter(|r| !is_hidden(r)).collect();
        let removed: Vec<Value> = removed.into_iter().filter(|r| !is_hidden(r)).collect();
        let (restored, removed) = (&restored, &removed);
        let mut by_key: BTreeMap<String, &Value> = BTreeMap::new();
        for r in removed {
            if let Some(k) = key_of(r) {
                by_key.entry(k).or_insert(r);
            }
        }
        let mut added = vec![]; // will exist after the restore, do not exist now
        let mut changed = vec![];
        let mut paired = std::collections::HashSet::new();
        for r in restored {
            match key_of(r).and_then(|k| by_key.get(&k).map(|c| (k, *c))) {
                Some((k, cur)) if !paired.contains(&k) => {
                    paired.insert(k);
                    let (a, b) = (cur.as_object(), r.as_object());
                    let mut diffs = vec![];
                    if let (Some(a), Some(b)) = (a, b) {
                        for (name, newv) in b {
                            let oldv = a.get(name).unwrap_or(&Value::Null);
                            if oldv != newv {
                                diffs.push(
                                    json!({"name": name, "from": show(oldv), "to": show(newv)}),
                                );
                            }
                        }
                        for (name, oldv) in a {
                            if !b.contains_key(name) {
                                diffs.push(
                                    json!({"name": name, "from": show(oldv), "to": "(none)"}),
                                );
                            }
                        }
                    }
                    changed.push(json!({"title": title_of(r), "fields": diffs}));
                }
                _ => added.push(json!({"title": title_of(r), "fields": fields_of(r)})),
            }
        }
        let gone: Vec<Value> = removed
            .iter()
            .filter(|r| key_of(r).map(|k| !paired.contains(&k)).unwrap_or(true))
            .map(|r| json!({"title": title_of(r), "fields": fields_of(r)}))
            .collect();
        if added.is_empty() && gone.is_empty() && changed.is_empty() && hidden == 0 {
            continue;
        }
        out.push(json!({
            "table": table, "label": label(table),
            "added": added, "removed": gone, "changed": changed, "hidden": hidden,
        }));
    }
    out
}

fn summarize(source: Value, doc: &Value, current: &Value) -> Value {
    let raw = table_diff(doc, current);
    let sections = readable(&raw);
    let n = |k: &str| -> usize {
        sections
            .iter()
            .map(|s| s[k].as_array().map(|a| a.len()).unwrap_or(0))
            .sum()
    };
    let (added, removed, changed) = (n("added"), n("removed"), n("changed"));
    let hidden: usize = sections
        .iter()
        .map(|s| s["hidden"].as_u64().unwrap_or(0) as usize)
        .sum();
    // sections that only hold values nobody may see are not "areas that change"
    let sections: Vec<Value> = sections
        .into_iter()
        .filter(|s| {
            ["added", "removed", "changed"]
                .iter()
                .any(|k| s[*k].as_array().map(|a| !a.is_empty()).unwrap_or(false))
        })
        .collect();
    let accounts = crate::state::system::restores_accounts(doc);
    let mut effects = vec![
        "The configuration as it is now is saved as a new revision first, so you can come back here and undo this restore.".to_string(),
        "Every part of the router is then set up again from the restored configuration. If any part refuses it, the restore is undone for you.".to_string(),
    ];
    if accounts {
        effects.push("Everyone else who is signed in is signed out, because the accounts come from the restored version.".into());
    } else if doc.get("tables").and_then(|t| t.get("web_users")).is_some() {
        effects.push("The restored version has no enabled administrator, so the web accounts that exist now are kept.".into());
    }
    json!({
        "source": source,
        "same": sections.is_empty(),
        "hidden": hidden,
        "totals": {"added": added, "removed": removed, "changed": changed, "sections": sections.len()},
        "sections": sections,
        "effects": effects,
        "note": "Passwords, keys and tokens are never shown; a changed secret appears as a changed row.",
    })
}

async fn diff_revision(
    State(state): State<AppState>,
    _a: AdminUser,
    Path(id): Path<i64>,
) -> Response {
    let old = match state.config_store.revision_json(id).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "no such revision"})),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    let cur = match state.config_store.export_json().await {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    Json(summarize(json!({"kind": "revision", "id": id}), &old, &cur)).into_response()
}

async fn diff_backup(
    State(state): State<AppState>,
    _a: AdminUser,
    Path(name): Path<String>,
) -> Response {
    let old = match state.system.backup_doc(&name).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "no such backup"})),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    let cur = match state.config_store.export_json().await {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    Json(summarize(
        json!({"kind": "backup", "name": name}),
        &old,
        &cur,
    ))
    .into_response()
}

/// POST the bytes of a backup file (optionally `X-Backup-Passphrase`): what restoring it would change.
/// Nothing is stored.
async fn diff_upload(
    State(state): State<AppState>,
    _a: AdminUser,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let bad = |m: String| (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response();
    let body = if crate::backup_remote::is_encrypted(&body) {
        let Some(p) = headers
            .get("x-backup-passphrase")
            .and_then(|v| v.to_str().ok())
        else {
            return bad("This backup is encrypted. Enter its passphrase.".into());
        };
        match crate::backup_remote::decrypt(&body, p) {
            Ok(plain) => plain,
            Err(_) => return bad("The passphrase does not open this backup.".into()),
        }
    } else {
        body.to_vec()
    };
    let doc: Value = match serde_json::from_slice(&body) {
        Ok(d) => d,
        Err(_) => return bad("This is not a Patronus backup (it is not readable as one).".into()),
    };
    if doc.get("tables").and_then(|t| t.as_object()).is_none() {
        return bad(
            "This is not a Patronus configuration backup (it has no settings tables).".into(),
        );
    }
    let cur = match state.config_store.export_json().await {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };
    Json(summarize(json!({"kind": "upload"}), &doc, &cur)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_row_is_one_change_with_the_fields_that_differ() {
        let cur = json!({"tables": {"firewall_rules": [
            {"id": 1, "name": "web", "action": "allow", "port": "443"},
            {"id": 2, "name": "old", "action": "allow", "port": "22"}
        ]}});
        let old = json!({"tables": {"firewall_rules": [
            {"id": 1, "name": "web", "action": "block", "port": "443"},
            {"id": 3, "name": "new", "action": "allow", "port": "80"}
        ]}});
        let raw = table_diff(&old, &cur);
        let s = readable(&raw);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0]["label"], "Firewall rules");
        assert_eq!(s[0]["changed"].as_array().unwrap().len(), 1);
        let f = &s[0]["changed"][0]["fields"][0];
        assert_eq!(
            (f["name"].as_str(), f["from"].as_str(), f["to"].as_str()),
            (Some("action"), Some("allow"), Some("block"))
        );
        assert_eq!(
            s[0]["added"].as_array().unwrap().len(),
            1,
            "rule 3 comes back"
        );
        assert_eq!(
            s[0]["removed"].as_array().unwrap().len(),
            1,
            "rule 2 goes away"
        );
    }

    #[test]
    fn secrets_stay_hidden_and_identical_versions_say_so() {
        let a = json!({"tables": {"web_users": [{"id": 1, "username": "a", "role": "admin", "password_hash": "x1"}]}});
        let b = json!({"tables": {"web_users": [{"id": 1, "username": "a", "role": "admin", "password_hash": "x2"}]}});
        let v = summarize(json!({}), &a, &b);
        let t = v.to_string();
        assert!(!t.contains("x1") && !t.contains("x2"), "{t}");
        assert_eq!(v["totals"]["changed"], 1);
        assert_eq!(summarize(json!({}), &a, &a)["same"], true);
    }

    #[test]
    fn a_settings_row_keeps_its_name_and_hides_a_secret_value() {
        let old = json!({"tables": {"system_config": [
            {"key": "general.hostname", "value": "fw-a"},
            {"key": "update.token", "value": "old-secret"},
            {"key": "ipdb.last_update", "value": "100"}
        ]}});
        let cur = json!({"tables": {"system_config": [
            {"key": "general.hostname", "value": "fw-b"},
            {"key": "update.token", "value": "new-secret"},
            {"key": "ipdb.last_update", "value": "200"}
        ]}});
        let v = summarize(json!({}), &old, &cur);
        let t = v.to_string();
        assert!(
            !t.contains("old-secret") && !t.contains("new-secret"),
            "{t}"
        );
        // the host name change is readable: name, from, to
        assert!(
            t.contains("fw-a") && t.contains("fw-b") && t.contains("general.hostname"),
            "{t}"
        );
        // the token changed too (shown as a change, never its value); the update time is bookkeeping, only counted
        assert_eq!(v["totals"]["changed"], 2, "{t}");
        assert_eq!(v["hidden"], 2, "{t}");
        // nothing but bookkeeping differs: nothing you set would change
        let only =
            json!({"tables": {"system_config": [{"key": "ipdb.last_update", "value": "300"}]}});
        let v = summarize(json!({}), &only, &cur);
        assert_eq!(v["same"], false);
        let a = json!({"tables": {"system_config": [{"key": "ipdb.last_update", "value": "1"}]}});
        let b = json!({"tables": {"system_config": [{"key": "ipdb.last_update", "value": "2"}]}});
        let v = summarize(json!({}), &a, &b);
        assert_eq!(v["same"], true);
        assert_eq!(v["hidden"], 2);
    }

    #[test]
    fn plain_labels_not_table_names() {
        assert_eq!(label("wg_peers"), "WireGuard peers");
        assert_eq!(label("some_new_table"), "Some new table");
    }

    // ---- the real router: the old pages with the switch off, the new ones with it on, no sample text ----
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt;

    const PW: &str = "Ui2-Sys-Test-Passw0rd!-31";

    async fn app() -> axum::Router {
        let dir =
            std::env::temp_dir().join(format!("patronus-web-ui2-sys-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = std::sync::Arc::new(
            patronus_config::ConfigStore::open(dir.join("config.db"))
                .await
                .unwrap(),
        );
        let state = crate::AppState::new(
            store,
            std::sync::Arc::new(crate::state::firewall::NoopApplier),
        )
        .await
        .unwrap();
        state
            .auth
            .user_store
            .provision_admin(Some(PW.to_string()), &dir.join("pw"))
            .await
            .unwrap();
        crate::routes::build_router(state, std::sync::Arc::new(crate::WsBroadcaster::new()))
    }

    async fn get(
        app: &axum::Router,
        uri: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut b = Request::builder().method(Method::GET).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        let r = app
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (s, h) = (r.status(), r.headers().clone());
        let bytes = axum::body::to_bytes(r.into_body(), 8 << 20).await.unwrap();
        (s, h, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn login(app: &axum::Router) -> String {
        let body = json!({"username": "admin", "password": PW}).to_string();
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|v| !v.starts_with("patronus_ui"))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    /// What the old pages live at, and the page of the new section that replaces each one.
    const OLD_TO_NEW: &[(&str, &str)] = &[
        ("/system", "/system/general"),
        ("/diagnostics", "/system/diagnostics"),
        ("/logs", "/system/logs"),
        ("/ha", "/system/ha"),
        ("/packages", "/system/packages"),
        ("/svc/ids", "/system/ids"),
        ("/activity", "/system/diagnostics#router"),
    ];

    #[tokio::test]
    async fn switch_off_the_old_system_pages_are_served_unchanged() {
        let app = app().await;
        let c = login(&app).await;
        for (old, _) in OLD_TO_NEW {
            let (s, _, body) = get(&app, old, Some(&c)).await;
            // a feature this build lacks answers 404; every other old page is the old page
            if s == StatusCode::NOT_FOUND {
                continue;
            }
            assert_eq!(s, StatusCode::OK, "{old}");
            assert!(
                !body.contains("id=\"rail\"") && !body.contains("/ui2/a/"),
                "{old} is the old page with the switch off"
            );
        }
        // my addresses with the switch off go back to the old pages instead of showing the new frame
        for p in PAGES {
            let (s, h, body) = get(&app, p.path, Some(&c)).await;
            assert!(s.is_redirection(), "{} -> {s}", p.path);
            assert_eq!(h.get(header::LOCATION).unwrap().to_str().unwrap(), p.old);
            assert!(!body.contains("/ui2/a/"));
        }
    }

    #[tokio::test]
    async fn switch_on_the_old_addresses_lead_to_the_new_pages() {
        let app = app().await;
        let c = login(&app).await;
        let cookie = format!("{c}; patronus_ui=2");
        for (old, new) in OLD_TO_NEW {
            let (s, h, _) = get(&app, old, Some(&cookie)).await;
            if s == StatusCode::NOT_FOUND {
                continue;
            }
            assert!(s.is_redirection(), "{old} -> {s}");
            assert_eq!(h.get(header::LOCATION).unwrap().to_str().unwrap(), *new);
        }
    }

    #[tokio::test]
    async fn the_new_pages_have_their_test_ids_and_no_sample_text() {
        let app = app().await;
        let c = login(&app).await;
        let cookie = format!("{c}; patronus_ui=2");
        for p in PAGES {
            let (s, _, body) = get(&app, p.path, Some(&cookie)).await;
            assert_eq!(s, StatusCode::OK, "{}", p.path);
            let id = p.path.trim_start_matches('/').replace('/', "-");
            assert!(
                body.contains(&format!("data-testid=\"{id}\"")),
                "{} lacks its test id",
                p.path
            );
            assert!(
                body.contains("id=\"rail\"") && body.contains("/ui2/a/sys-common.js"),
                "{}",
                p.path
            );
            for t in SAMPLE {
                assert!(!body.contains(t), "sample text `{t}` in {}", p.path);
            }
        }
        // honesty: the scripts and the data endpoints carry no text that only the mockup has
        for a in ASSETS {
            for t in SAMPLE {
                assert!(!a.body.contains(t), "sample text `{t}` in {}", a.name);
            }
        }
        let (s, _, facts) = get(&app, "/api/v1/ui/system/facts", Some(&cookie)).await;
        assert_eq!(s, StatusCode::OK);
        for t in SAMPLE {
            assert!(!facts.contains(t), "sample text `{t}` in the facts");
        }
    }

    /// Text that exists only in the approved mockup's sample data.
    const SAMPLE: &[&str] = &[
        "Fibre (WAN1)",
        "Living room TV",
        "1,284",
        "gateway-1",
        "Kids tablet",
        "LTE backup",
        "blocked today",
        "203.0.113.18",
        "example-social.test",
    ];

    #[test]
    fn every_page_script_is_registered_and_every_page_names_a_script() {
        for p in PAGES {
            assert!(
                ASSETS.iter().any(|a| a.name == p.script),
                "{} has no script",
                p.path
            );
        }
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn the_certificate_reader_says_what_a_generated_certificate_holds() {
        let mut p =
            rcgen::CertificateParams::new(vec!["fw.example".to_string(), "192.0.2.7".to_string()]);
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "fw.example");
        p.not_before = rcgen::date_time_ymd(2026, 1, 1);
        p.not_after = rcgen::date_time_ymd(2027, 6, 30);
        let c = rcgen::Certificate::from_params(p).unwrap();
        let info = cert_info(&c.serialize_pem().unwrap()).expect("readable");
        assert_eq!(info.subject, "fw.example");
        assert_eq!(info.issuer, "fw.example");
        assert!(
            info.names.contains(&"fw.example".to_string())
                && info.names.contains(&"192.0.2.7".to_string()),
            "{:?}",
            info.names
        );
        assert_eq!(
            chrono::DateTime::from_timestamp(info.not_before, 0)
                .unwrap()
                .format("%Y-%m-%d")
                .to_string(),
            "2026-01-01"
        );
        assert_eq!(
            chrono::DateTime::from_timestamp(info.not_after, 0)
                .unwrap()
                .format("%Y-%m-%d")
                .to_string(),
            "2027-06-30"
        );
        assert_eq!(info.sha256.split(':').count(), 32);
        assert!(cert_info("not a certificate").is_none());
    }
}
