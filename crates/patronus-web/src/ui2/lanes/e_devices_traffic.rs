//! Lane E (Devices & Traffic): the v2 pages `/devices`, `/devices/{groups,time,dns}`, `/traffic`,
//! `/traffic/{live,internet,settings}` and their JSON under `/api/v1/ui/dev/*`.
//!
//! The old routes (`/segmentation`, `/segmentation/time`, `/segmentation/dns`, `/monitoring`, `/insights`)
//! keep serving the old pages; with the switch on, their handlers send the browser to the page here that
//! now holds the same functions. Nothing is drawn that no API can say: every figure is
//! read from the router (leases, neighbour table, Wi-Fi stations, the segmentation model, conntrack,
//! the traffic history table).
//!
//! The one joined device read (`/api/v1/ui/dev/devices`) merges by MAC: DHCP leases, the neighbour table,
//! Wi-Fi stations, segmentation devices and the per-address traffic history, plus a user-set name.
use crate::auth::AuthUser;
use crate::state::AppState;
use crate::ui2::assets::Asset;
use crate::ui2::shell::{self, esc, json_in_script, Ctx, Page};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, put},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const JS: &str = "application/javascript; charset=utf-8";

pub const ASSETS: &[Asset] = &[
    Asset {
        name: "dev-common.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/dev-common.js"),
    },
    Asset {
        name: "dev-list.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/dev-list.js"),
    },
    Asset {
        name: "dev-groups.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/dev-groups.js"),
    },
    Asset {
        name: "dev-time.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/dev-time.js"),
    },
    Asset {
        name: "dev-dns.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/dev-dns.js"),
    },
    Asset {
        name: "trf-main.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/trf-main.js"),
    },
    Asset {
        name: "trf-live.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/trf-live.js"),
    },
    Asset {
        name: "trf-uplink.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/trf-uplink.js"),
    },
    Asset {
        name: "trf-settings.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/trf-settings.js"),
    },
];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/devices", get(p_devices))
        .route("/devices/groups", get(p_groups))
        .route("/devices/time", get(p_time))
        .route("/devices/dns", get(p_dns))
        .route("/traffic", get(p_traffic))
        .route("/traffic/live", get(p_live))
        .route("/traffic/internet", get(p_uplink))
        .route("/traffic/settings", get(p_settings))
        .route("/api/v1/ui/dev/devices", get(api_devices))
        .route("/api/v1/ui/dev/devices/:mac/name", put(api_rename))
        .route("/api/v1/ui/dev/live", get(api_live))
}

// ---- pages --------------------------------------------------------------------------------------------------

fn skeleton(id: &str, what: &str) -> String {
    format!(
        r#"<div id="{id}" aria-busy="true" aria-live="polite"><div class="muted" style="padding:24px 0">Loading {w}...</div><noscript>This page needs JavaScript. The old pages work without it: add ?ui=1 to the address.</noscript></div>"#,
        id = id,
        w = esc(&what.to_lowercase())
    )
}

async fn render(
    state: &AppState,
    me: &AuthUser,
    title: &str,
    path: &str,
    id: &str,
    script: &'static str,
    boot: Value,
) -> Response {
    let ctx = Ctx::new(state, &me.session).await;
    let body = format!(
        "{}{}",
        skeleton(id, title),
        json_in_script_id(&format!("{id}-boot"), &boot)
    );
    let mut p = Page::new(title, path, body);
    p.notree = true;
    p.scripts = vec!["dev-common.js", script];
    shell::page(&ctx, p)
}

fn json_in_script_id(id: &str, v: &Value) -> String {
    format!(
        r#"<script type="application/json" id="{}">{}</script>"#,
        esc(id),
        json_in_script(v)
    )
}

fn boot(me: &AuthUser, extra: Value) -> Value {
    let mut b = json!({
        "can_modify": me.session.role.can_modify(),
        "segmentation": cfg!(feature = "segmentation"),
        "dns": cfg!(feature = "dns"),
        "dhcp": cfg!(feature = "dhcp"),
        "wifi": cfg!(feature = "wifi-ap"),
    });
    if let (Some(a), Some(o)) = (b.as_object_mut(), extra.as_object()) {
        for (k, v) in o {
            a.insert(k.clone(), v.clone());
        }
    }
    b
}

async fn p_devices(State(s): State<AppState>, me: AuthUser) -> Response {
    let data = build_devices(&s).await;
    render(
        &s,
        &me,
        "Devices",
        "/devices",
        "dev",
        "dev-list.js",
        boot(&me, json!({"data": data})),
    )
    .await
}
async fn p_groups(State(s): State<AppState>, me: AuthUser) -> Response {
    render(
        &s,
        &me,
        "Groups & isolation",
        "/devices/groups",
        "grp",
        "dev-groups.js",
        boot(&me, json!({})),
    )
    .await
}
async fn p_time(State(s): State<AppState>, me: AuthUser) -> Response {
    render(
        &s,
        &me,
        "Time limits",
        "/devices/time",
        "tim",
        "dev-time.js",
        boot(&me, json!({})),
    )
    .await
}
async fn p_dns(State(s): State<AppState>, me: AuthUser) -> Response {
    render(
        &s,
        &me,
        "DNS policy",
        "/devices/dns",
        "dns",
        "dev-dns.js",
        boot(&me, json!({})),
    )
    .await
}
async fn p_traffic(State(s): State<AppState>, me: AuthUser) -> Response {
    render(
        &s,
        &me,
        "Traffic",
        "/traffic",
        "trf",
        "trf-main.js",
        boot(&me, json!({"accounting": accounting_state()})),
    )
    .await
}
async fn p_live(State(s): State<AppState>, me: AuthUser) -> Response {
    render(
        &s,
        &me,
        "Live traffic",
        "/traffic/live",
        "live",
        "trf-live.js",
        boot(&me, json!({"accounting": accounting_state()})),
    )
    .await
}
async fn p_uplink(State(s): State<AppState>, me: AuthUser) -> Response {
    render(
        &s,
        &me,
        "Internet quality",
        "/traffic/internet",
        "upl",
        "trf-uplink.js",
        boot(&me, json!({})),
    )
    .await
}
async fn p_settings(State(s): State<AppState>, me: AuthUser) -> Response {
    render(
        &s,
        &me,
        "Traffic settings",
        "/traffic/settings",
        "tset",
        "trf-settings.js",
        boot(&me, json!({"accounting": accounting_state()})),
    )
    .await
}

// ---- accounting ---------------------------------------------------------------------------------------------

/// `"on"`, `"off"` or `"unavailable"` (connection tracking not loaded): read, not guessed.
pub fn accounting_state() -> &'static str {
    match std::fs::read_to_string(crate::state::insight::ACCT_FILE) {
        Ok(v) if v.trim() == "0" => "off",
        Ok(_) => "on",
        Err(_) => "unavailable",
    }
}

// ---- the joined device read ----------------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Dev {
    mac: String,
    ips: Vec<String>,
    iface: Option<String>,
    nb_state: Option<String>,
    hostname: Option<String>,
    lease_expires: Option<i64>,
    lease_static: bool,
    station: Option<String>,
    seg: Option<Value>,
}

fn norm_mac(m: &str) -> String {
    m.trim().to_ascii_lowercase().replace('-', ":")
}

fn valid_mac(m: &str) -> bool {
    let p: Vec<&str> = m.split(':').collect();
    p.len() == 6
        && p.iter()
            .all(|x| x.len() == 2 && u8::from_str_radix(x, 16).is_ok())
}

/// `ip -o neigh show` lines: `10.0.0.5 dev br-lan lladdr aa:bb:cc:dd:ee:ff REACHABLE`.
pub fn parse_neigh(text: &str) -> Vec<(String, String, String, String)> {
    let mut out = vec![];
    for l in text.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        let (Some(ip), Some(di), Some(li)) = (
            w.first(),
            w.iter().position(|x| *x == "dev"),
            w.iter().position(|x| *x == "lladdr"),
        ) else {
            continue;
        };
        let (Some(dev), Some(mac)) = (w.get(di + 1), w.get(li + 1)) else {
            continue;
        };
        let st = w.last().copied().unwrap_or("");
        if ip.starts_with("fe80") || st == "FAILED" || st == "INCOMPLETE" {
            continue;
        }
        let mac = norm_mac(mac);
        if valid_mac(&mac) {
            out.push((ip.to_string(), dev.to_string(), mac, st.to_string()));
        }
    }
    out
}

fn short_mac(mac: &str) -> String {
    let p: Vec<&str> = mac.split(':').collect();
    p[p.len().saturating_sub(2)..].join(":")
}

/// What the router can call a device, best first, and where the name came from.
fn pick_name(
    user: Option<&str>,
    seg: Option<&str>,
    host: Option<&str>,
    mac: &str,
) -> (String, &'static str) {
    fn ok(s: Option<&str>) -> Option<&str> {
        s.map(str::trim).filter(|s| !s.is_empty() && *s != "*")
    }
    if let Some(n) = ok(user) {
        return (n.to_string(), "you");
    }
    // adoption names a device without a host name "dev-" + the last six hex digits of its MAC: that is not a name anyone chose
    let auto = format!(
        "dev-{}",
        &mac.replace(':', "")[mac.replace(':', "").len().saturating_sub(6)..]
    );
    if let Some(n) = ok(seg).filter(|n| !n.eq_ignore_ascii_case(&auto)) {
        return (n.to_string(), "device record");
    }
    if let Some(n) = ok(host) {
        return (n.to_string(), "its own name (DHCP)");
    }
    (format!("Unknown device {}", short_mac(mac)), "none")
}

pub async fn build_devices(s: &AppState) -> Value {
    let store = &*s.config_store;
    let now = chrono::Utc::now().timestamp();
    let mut by: BTreeMap<String, Dev> = BTreeMap::new();
    let mut sources = json!({"leases": false, "neighbours": false, "stations": false, "segmentation": false, "history": false});
    let add_ip = |d: &mut Dev, ip: &str| {
        if !ip.is_empty() && !d.ips.iter().any(|x| x == ip) {
            d.ips.push(ip.to_string());
        }
    };
    #[cfg(feature = "dhcp")]
    if let Ok(ls) =
        patronus_network::dhcp::leases(store, &patronus_network::lan::LanEnv::system()).await
    {
        sources["leases"] = json!(true);
        for l in ls {
            if l.family != "ipv4" || l.state == "declined" || l.state == "released" {
                continue;
            }
            let mac = norm_mac(&l.mac);
            if !valid_mac(&mac) {
                continue;
            }
            let d = by.entry(mac.clone()).or_default();
            d.mac = mac;
            // an expired lease still names the device, but only fills in an address nothing else gave
            if l.state == "active" || d.ips.is_empty() {
                add_ip(d, &l.ip);
            }
            if d.hostname.is_none() {
                d.hostname = l.hostname.clone();
            }
            d.lease_expires = Some(l.expires);
            d.lease_static |= l.is_static;
        }
    }
    let roles = s.interfaces.roles().await;
    if let Ok(o) = tokio::process::Command::new("ip")
        .args(["-o", "neigh", "show"])
        .output()
        .await
    {
        sources["neighbours"] = json!(o.status.success());
        for (ip, dev, mac, st) in parse_neigh(&String::from_utf8_lossy(&o.stdout)) {
            // the provider's router on the WAN side is not a device of this network
            if roles.get(&dev).is_some_and(|r| r.starts_with("wan")) {
                continue;
            }
            let d = by.entry(mac.clone()).or_default();
            d.mac = mac;
            add_ip(d, &ip);
            d.iface = Some(dev);
            // the freshest word wins: REACHABLE beats STALE
            let rank = |x: &str| match x {
                "REACHABLE" | "PERMANENT" => 3,
                "DELAY" | "PROBE" => 2,
                _ => 1,
            };
            if d.nb_state.as_deref().map(rank).unwrap_or(0) <= rank(&st) {
                d.nb_state = Some(st);
            }
        }
    }
    #[cfg(feature = "segmentation")]
    {
        #[cfg(feature = "wifi-ap")]
        {
            if let Ok(st) = s.lan.wifi_stations().await {
                sources["stations"] = json!(true);
                for x in st.as_array().into_iter().flatten() {
                    let mac = norm_mac(x["mac"].as_str().unwrap_or(""));
                    if valid_mac(&mac) {
                        let d = by.entry(mac.clone()).or_default();
                        d.mac = mac;
                        d.station = x["network"]
                            .as_str()
                            .map(String::from)
                            .or(Some("Wi-Fi".into()));
                    }
                }
            }
        }
        if let Ok(ds) = patronus_config::seg::list_devices(store).await {
            sources["segmentation"] = json!(true);
            for x in ds {
                if x.state == "revoked" {
                    // still listed: a blocked device is a device
                }
                let Some(mac) = x.mac.as_deref().map(norm_mac).filter(|m| valid_mac(m)) else {
                    continue;
                };
                let d = by.entry(mac.clone()).or_default();
                d.mac = mac;
                for ip in [x.ip4.as_deref(), x.last_ip.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    if d.ips.is_empty() {
                        add_ip(d, ip);
                    }
                }
                d.seg = Some(
                    json!({"id": x.id, "name": x.name, "group": x.group, "group_id": x.group_id,
                    "kind": x.kind, "segment": x.segment, "state": x.state, "last_seen": x.last_seen,
                    "note": x.note}),
                );
            }
        }
    }
    // names set here, by MAC
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(pool) = store.pool() {
        use sqlx::Row;
        if let Ok(rows) =
            sqlx::query("SELECT key, value FROM system_config WHERE key LIKE 'dev.name.%'")
                .fetch_all(pool)
                .await
        {
            for r in rows {
                let k: String = r.get(0);
                names.insert(k.trim_start_matches("dev.name.").to_string(), r.get(1));
            }
        }
    }
    for mac in names.keys() {
        if valid_mac(mac) {
            let d = by.entry(mac.clone()).or_default();
            d.mac = mac.clone();
        }
    }
    // 24 h of bytes per address (only when the history table holds measured rows)
    let mut usage: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    if let Ok(rows) = crate::state::insight::device_totals(store, now, 86400, 5000).await {
        sources["history"] = json!(true);
        for r in rows {
            if let Some(ip) = r["ip"].as_str() {
                usage.insert(
                    ip.to_string(),
                    (
                        r["up_bytes"].as_i64().unwrap_or(0),
                        r["down_bytes"].as_i64().unwrap_or(0),
                    ),
                );
            }
        }
    }
    let known_nets = roles;
    let mut list = vec![];
    for (mac, d) in &by {
        let seg_name = d.seg.as_ref().and_then(|v| v["name"].as_str());
        let (name, from) = pick_name(
            names.get(mac).map(String::as_str),
            seg_name,
            d.hostname.as_deref(),
            mac,
        );
        let online = d.station.is_some()
            || matches!(
                d.nb_state.as_deref(),
                Some("REACHABLE" | "DELAY" | "PROBE" | "PERMANENT")
            );
        let present = online || matches!(d.nb_state.as_deref(), Some("STALE"));
        let (mut up, mut down, mut have) = (0i64, 0i64, false);
        for ip in &d.ips {
            if let Some((u, dn)) = usage.get(ip) {
                up += u;
                down += dn;
                have = true;
            }
        }
        let network = d
            .iface
            .as_ref()
            .map(|i| known_nets.get(i).cloned().unwrap_or_else(|| i.clone()));
        let kind = if d.station.is_some() {
            "wifi"
        } else {
            d.seg
                .as_ref()
                .and_then(|v| v["kind"].as_str())
                .unwrap_or("")
        };
        let unnamed = from == "none";
        list.push(json!({
            "mac": mac, "name": name, "name_from": from, "ips": d.ips, "ip": d.ips.first(),
            "iface": d.iface, "network": network, "kind": kind,
            "online": online, "present": present, "state": d.nb_state,
            "hostname": d.hostname, "wifi": d.station,
            "fixed": d.lease_static, "lease_expires": d.lease_expires,
            "seg": d.seg, "new": unnamed && d.seg.is_none(),
            "up_24h": if have { json!(up) } else { Value::Null },
            "down_24h": if have { json!(down) } else { Value::Null },
        }));
    }
    list.sort_by(|a, b| {
        let k = |v: &Value| {
            (
                !v["online"].as_bool().unwrap_or(false),
                v["name"].as_str().unwrap_or("").to_lowercase(),
            )
        };
        k(a).cmp(&k(b))
    });
    let acct = accounting_state();
    json!({"now": now, "devices": list, "sources": sources, "accounting": acct,
           "online": list.iter().filter(|d| d["online"] == true).count()})
}

async fn api_devices(State(s): State<AppState>, _u: AuthUser) -> Response {
    Json(build_devices(&s).await).into_response()
}

#[derive(serde::Deserialize)]
struct Rename {
    name: String,
}

/// PUT /api/v1/ui/dev/devices/<mac>/name {name}: rename in place. A device that is in the segmentation
/// model is renamed there (one name everywhere); any other device keeps its name by MAC. An empty name
/// goes back to the name the router learns by itself.
async fn api_rename(
    State(s): State<AppState>,
    u: AuthUser,
    Path(mac): Path<String>,
    Json(r): Json<Rename>,
) -> Response {
    if !u.session.role.can_modify() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "your account can look but not change"})),
        )
            .into_response();
    }
    let mac = norm_mac(&mac);
    if !valid_mac(&mac) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "that is not a MAC address (aa:bb:cc:dd:ee:ff)"})),
        )
            .into_response();
    }
    let name = r.name.trim().to_string();
    if name.chars().count() > 60 || name.chars().any(|c| c.is_control()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "a name is at most 60 characters, no control characters"})),
        )
            .into_response();
    }
    let key = format!("dev.name.{mac}");
    #[cfg(feature = "segmentation")]
    if !name.is_empty() {
        if let Ok(ds) = patronus_config::seg::list_devices(&s.config_store).await {
            if let Some(d) = ds
                .iter()
                .find(|d| d.mac.as_deref().map(norm_mac).as_deref() == Some(&mac))
            {
                return match s
                    .lan
                    .seg_device_update(d.id, Some(name.clone()), None, None)
                    .await
                {
                    Ok(_) => {
                        let _ = sqlx::query("DELETE FROM system_config WHERE key = ?")
                            .bind(&key)
                            .execute(s.config_store.pool().expect("store open"))
                            .await;
                        Json(json!({"ok": true, "name": name, "stored": "device record"}))
                            .into_response()
                    }
                    Err(e) => (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": e.to_string()})),
                    )
                        .into_response(),
                };
            }
        }
    }
    let res = if name.is_empty() {
        sqlx::query("DELETE FROM system_config WHERE key = ?")
            .bind(&key)
            .execute(s.config_store.pool().expect("store open"))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    } else {
        s.config_store
            .save_system_config(&key, &name)
            .await
            .map_err(|e| e.to_string())
    };
    match res {
        Ok(()) => Json(json!({"ok": true, "name": name, "stored": "router"})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("could not save the name: {e}")})),
        )
            .into_response(),
    }
}

// ---- live rates ---------------------------------------------------------------------------------------------

struct LiveState {
    c: crate::state::insight::Collector,
    at: i64,
    last: Value,
}

static LIVE: std::sync::Mutex<Option<LiveState>> = std::sync::Mutex::new(None);

/// GET /api/v1/ui/dev/live: bytes per second per internal address, from the change of the conntrack byte
/// counters since the previous call (the first call has nothing to compare with and says so).
async fn api_live(State(s): State<AppState>, _u: AuthUser) -> Response {
    use crate::state::insight as ins;
    let text = tokio::task::spawn_blocking(ins::read_conntrack_text)
        .await
        .ok()
        .flatten();
    let acct = accounting_state();
    let now = chrono::Utc::now().timestamp_millis();
    let flows = text.as_deref().map(ins::parse_dir_flows);
    let accounted = flows.as_ref().map(|f| f.iter().any(|x| x.accounted));
    let devs = build_devices(&s).await;
    let mut names: BTreeMap<String, (String, String)> = BTreeMap::new();
    for d in devs["devices"].as_array().into_iter().flatten() {
        for ip in d["ips"].as_array().into_iter().flatten() {
            if let Some(ip) = ip.as_str() {
                names.insert(
                    ip.into(),
                    (
                        d["name"].as_str().unwrap_or("").into(),
                        d["mac"].as_str().unwrap_or("").into(),
                    ),
                );
            }
        }
    }
    let out = {
        let mut g = LIVE.lock().unwrap();
        let st = g.get_or_insert_with(|| LiveState {
            c: {
                let mut c = ins::Collector::new(Default::default());
                c.router_ips = ins::local_addresses();
                c
            },
            at: 0,
            last: Value::Null,
        });
        let dt = (now - st.at) as f64 / 1000.0;
        if st.at != 0 && dt < 1.0 && !st.last.is_null() {
            st.last.clone()
        } else {
            let first = st.at == 0;
            if let Some(f) = &flows {
                st.c.ingest(f, now / 1000);
            }
            let rows = st.c.take();
            let mut per: BTreeMap<String, (u64, u64)> = BTreeMap::new();
            for r in rows {
                let e = per.entry(r.key.1.clone()).or_default();
                if r.key.2 == "up" {
                    e.0 += r.agg.bytes;
                } else {
                    e.1 += r.agg.bytes;
                }
            }
            let ready = !first && st.at != 0 && accounted == Some(true);
            let mut list: Vec<Value> = per
                .into_iter()
                .map(|(ip, (u, d))| {
                    let (name, mac) = names.get(&ip).cloned().unwrap_or_default();
                    json!({"ip": ip, "name": if name.is_empty() { Value::Null } else { json!(name) }, "mac": mac,
                           "up_bps": (u as f64 / dt.max(1.0)).round(), "down_bps": (d as f64 / dt.max(1.0)).round()})
                })
                .collect();
            list.sort_by(|a, b| {
                let t = |v: &Value| {
                    v["up_bps"].as_f64().unwrap_or(0.0) + v["down_bps"].as_f64().unwrap_or(0.0)
                };
                t(b).partial_cmp(&t(a)).unwrap()
            });
            let v = json!({"now": now, "interval_secs": dt, "accounting": acct,
                "conntrack": text.is_some(), "flows": flows.as_ref().map(|f| f.len()),
                "ready": ready, "devices": if ready { json!(list) } else { json!([]) }});
            st.at = now;
            st.last = v.clone();
            v
        }
    };
    Json(out).into_response()
}

#[allow(dead_code)]
fn _ctx_unused(_: &Ctx) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbour_lines_are_read_and_the_dead_ones_skipped() {
        let t = "192.168.1.20 dev br-lan lladdr AA:BB:CC:00:11:22 REACHABLE\n192.168.1.21 dev br-lan  FAILED\n\
                 fe80::1 dev br-lan lladdr aa:bb:cc:00:11:22 STALE\n10.0.0.9 dev eth2 lladdr aa-bb-cc-00-11-33 STALE\n";
        let n = parse_neigh(t);
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].2, "aa:bb:cc:00:11:22");
        assert_eq!(n[1].2, "aa:bb:cc:00:11:33");
    }

    #[test]
    fn a_device_is_named_by_you_first_then_the_record_then_its_own_name() {
        let m = "aa:bb:cc:00:7c:2e";
        assert_eq!(
            pick_name(Some("Kitchen"), Some("x"), Some("y"), m),
            ("Kitchen".into(), "you")
        );
        assert_eq!(
            pick_name(None, Some("Tablet"), Some("y"), m).1,
            "device record"
        );
        assert_eq!(
            pick_name(None, None, Some("pixel-7"), m),
            ("pixel-7".into(), "its own name (DHCP)")
        );
        assert_eq!(
            pick_name(None, None, Some("*"), m),
            ("Unknown device 7c:2e".into(), "none")
        );
        // the name adoption makes up from the MAC is not a name: the DHCP name wins over it
        let auto = format!(
            "dev-{}",
            &m.replace(':', "")[m.replace(':', "").len() - 6..]
        );
        assert_eq!(
            pick_name(None, Some(&auto), Some("pixel-7"), m),
            ("pixel-7".into(), "its own name (DHCP)")
        );
        assert_eq!(pick_name(None, Some(&auto), None, m).1, "none");
    }

    // ---- through the real router -------------------------------------------------------------------------

    use axum::body::Body;
    use axum::http::{header, Method, Request};
    use std::sync::Arc;
    use tower::ServiceExt;

    const PW: &str = "Ui2-Dev-Passw0rd!-91";

    async fn app() -> axum::Router {
        let dir = std::env::temp_dir().join(format!("patronus-web-ui2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            patronus_config::ConfigStore::open(dir.join("config.db"))
                .await
                .unwrap(),
        );
        let state = crate::AppState::new(store, Arc::new(crate::state::firewall::NoopApplier))
            .await
            .unwrap();
        state
            .auth
            .user_store
            .provision_admin(Some(PW.to_string()), &dir.join("pw"))
            .await
            .unwrap();
        crate::routes::build_router(state, Arc::new(crate::WsBroadcaster::new()))
    }

    async fn call(
        app: &axum::Router,
        m: Method,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut b = Request::builder().method(m).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let r = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
        let (s, h) = (r.status(), r.headers().clone());
        let bytes = axum::body::to_bytes(r.into_body(), 4 << 20).await.unwrap();
        (s, h, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn login(app: &axum::Router) -> String {
        let (s, h, _) = call(
            app,
            Method::POST,
            "/api/auth/login",
            None,
            Some(json!({"username": "admin", "password": PW})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        h.get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|v| !v.starts_with("patronus_ui"))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    /// The old pages of this lane, with the switch off: byte for byte the old page (no v2 markers).
    #[tokio::test]
    async fn old_pages_are_served_when_the_switch_is_off() {
        let app = app().await;
        let c = login(&app).await;
        for p in [
            "/segmentation",
            "/segmentation/time",
            "/segmentation/dns",
            "/monitoring",
            "/insights",
        ] {
            let (s, _, b) = call(&app, Method::GET, p, Some(&c), None).await;
            assert_eq!(s, StatusCode::OK, "{p}");
            assert!(
                !b.contains("/ui2/a/") && !b.contains("id=\"rail\""),
                "{p} must be the old page"
            );
        }
    }

    /// With the switch on, each old address leads to the page that holds its functions.
    #[tokio::test]
    async fn old_addresses_lead_to_the_new_pages() {
        let app = app().await;
        let c = login(&app).await;
        let ck = format!("{c}; patronus_ui=2");
        for (old, new) in [
            ("/segmentation", "/devices/groups"),
            ("/segmentation/time", "/devices/time"),
            ("/segmentation/dns", "/devices/dns"),
            ("/monitoring", "/traffic/live"),
            ("/insights", "/traffic"),
        ] {
            let (s, h, _) = call(&app, Method::GET, old, Some(&ck), None).await;
            assert!(s.is_redirection(), "{old}: {s}");
            assert_eq!(h.get(header::LOCATION).unwrap(), new);
        }
    }

    /// Every new page has its frame, its script and its boot data; none carries the mockup's sample text.
    #[tokio::test]
    async fn new_pages_have_their_scripts_and_no_sample_data() {
        let app = app().await;
        let c = login(&app).await;
        let ck = format!("{c}; patronus_ui=2");
        let pages = [
            ("/devices", "dev-list.js", "id=\"dev\""),
            ("/devices/groups", "dev-groups.js", "id=\"grp\""),
            ("/devices/time", "dev-time.js", "id=\"tim\""),
            ("/devices/dns", "dev-dns.js", "id=\"dns\""),
            ("/traffic", "trf-main.js", "id=\"trf\""),
            ("/traffic/live", "trf-live.js", "id=\"live\""),
            ("/traffic/internet", "trf-uplink.js", "id=\"upl\""),
            ("/traffic/settings", "trf-settings.js", "id=\"tset\""),
        ];
        let sample = [
            "Kids tablet",
            "Living room TV",
            "Fibre (WAN1)",
            "LTE backup",
            "gateway-1",
            "1,284",
            "blocked today",
            "devices online",
        ];
        for (p, js, mark) in pages {
            let (s, _, b) = call(&app, Method::GET, p, Some(&ck), None).await;
            assert_eq!(s, StatusCode::OK, "{p}");
            assert!(
                b.contains(&format!("/ui2/a/{js}"))
                    && b.contains(mark)
                    && b.contains("id=\"rail\""),
                "{p}"
            );
            let src = ASSETS.iter().find(|a| a.name == js).unwrap().body;
            for t in sample {
                assert!(
                    !b.contains(t) && !src.contains(t),
                    "sample text `{t}` in {p}"
                );
            }
        }
        for a in ASSETS {
            assert!(
                !a.body.is_empty() && a.body.contains("(function"),
                "{}",
                a.name
            );
        }
    }

    /// Rename in place: the name is kept by MAC, shows in the joined read, and an empty name takes it back.
    #[tokio::test]
    async fn a_device_can_be_renamed_in_place_and_the_name_comes_back_in_the_joined_read() {
        let app = app().await;
        let c = login(&app).await;
        let mac = "aa:bb:cc:00:7c:2e";
        let (s, _, b) = call(
            &app,
            Method::PUT,
            &format!("/api/v1/ui/dev/devices/{mac}/name"),
            Some(&c),
            Some(json!({"name": "  Kitchen tablet "})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let (s, _, b) = call(&app, Method::GET, "/api/v1/ui/dev/devices", Some(&c), None).await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&b).unwrap();
        let d = v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["mac"] == mac)
            .expect("renamed device is listed");
        assert_eq!(d["name"], "Kitchen tablet");
        assert_eq!(d["name_from"], "you");
        // clearing the name leaves the entry without a user name (it falls back to what the router learns)
        let (s, _, _) = call(
            &app,
            Method::PUT,
            &format!("/api/v1/ui/dev/devices/{mac}/name"),
            Some(&c),
            Some(json!({"name": ""})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (_, _, b) = call(&app, Method::GET, "/api/v1/ui/dev/devices", Some(&c), None).await;
        let v: Value = serde_json::from_str(&b).unwrap();
        assert!(!v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["mac"] == mac && d["name_from"] == "you"));
        // bad input says what is wrong
        let (s, _, b) = call(
            &app,
            Method::PUT,
            "/api/v1/ui/dev/devices/not-a-mac/name",
            Some(&c),
            Some(json!({"name": "x"})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(b.contains("MAC address"));
        let (s, _, _) = call(
            &app,
            Method::PUT,
            &format!("/api/v1/ui/dev/devices/{mac}/name"),
            Some(&c),
            Some(json!({"name": "x".repeat(61)})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}
