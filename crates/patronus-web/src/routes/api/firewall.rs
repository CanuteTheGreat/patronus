//! Firewall API endpoints

use crate::state::firewall::FirewallManager;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};

/// Map an error coming out of `FirewallManager::add_rule`/`add_nat_rule`
/// into the right HTTP status: the rule-validation layer (nftables
/// ruleset-injection checks in `patronus_firewall::nftables`, and the
/// NAT-type/target parsing in `patronus_web::state`) always prefixes its
/// rejections with "Invalid " -- those are client-input problems (400), not
/// server/backend failures (500, e.g. the `nft` binary itself erroring or
/// being unreachable).
fn status_for_apply_error(e: &anyhow::Error) -> StatusCode {
    if e.to_string().contains("Invalid ") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: Option<u32>,
    /// Display name (defaults to `description`).
    #[serde(default)]
    pub name: Option<String>,
    /// input (default), forward or output.
    #[serde(default)]
    pub chain: Option<String>,
    /// accept, drop (silently discard) or reject (TCP reset / ICMP
    /// unreachable).
    pub action: String,
    /// Inbound interface (outbound for the output chain): `any`, a role
    /// (`@wan`, `@lan`, `@optN`, `@mgmt`), a device name, an interface group
    /// (`@group:NAME`) or a comma separated list of those (`@lan,@wan,@group:trusted`).
    pub interface: String,
    /// Forward chain only: the outbound interface (`any` by default).
    #[serde(default)]
    pub interface_out: Option<String>,
    /// Floating rules: which side of the packet `interface` names: `in` (default; the output
    /// chain always means out), `out`, or `any` (inbound or outbound interface).
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub protocol: String,
    /// IPv4/IPv6 address or CIDR, `any`, or `$alias` (host alias).
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    /// Destination port(s): `80`, `8000-8010`, `22,443`, `$alias`, `any`.
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Log matching packets.
    #[serde(default)]
    pub log: bool,
    /// Name of a schedule; the rule is enforced only while it is active.
    #[serde(default)]
    pub schedule: Option<String>,
    /// `ipv4`, `ipv6` or `any` (default: implied by the addresses).
    #[serde(default)]
    pub ip_version: Option<String>,
    /// ICMP rules: `ping` (echo request), `ping-reply` (echo reply) or `any` (every message except
    /// the ones the network needs, which a drop/reject never touches).
    #[serde(default)]
    pub icmp_type: Option<String>,
    /// Policy routing: a gateway or gateway group (Routing page) that
    /// traffic this accept rule matches is sent through.
    #[serde(default)]
    pub gateway: Option<String>,
    /// Create only: place the new rule just before rule `before`.
    #[serde(default)]
    pub before: Option<u32>,
    /// The rule removes itself after this long: seconds, or `30m`, `2h`, `1d`.
    #[serde(default)]
    pub expires_in: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatRule {
    pub id: Option<u32>,
    #[serde(default)]
    pub name: Option<String>,
    /// MASQUERADE, SNAT, DNAT (port forward) or 1:1.
    pub rule_type: String,
    /// Outbound interface for MASQUERADE/SNAT; inbound interface for a
    /// port forward or 1:1 NAT (`@wan`, a device, or `any`).
    pub interface: String,
    #[serde(default)]
    pub source: String,
    /// Port forward: the external address to match (default: any
    /// address on the interface).
    #[serde(default)]
    pub destination: String,
    /// `masquerade`, the SNAT address, the port-forward target
    /// `address[:port]` (`[v6]:port`), or the internal address of a 1:1.
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// tcp or udp (port forwards / port-limited outbound rules).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Port forward: external port(s) (`8022`, `8000-8010`).
    #[serde(default)]
    pub external_port: Option<String>,
    /// 1:1 NAT: the external (WAN-side) address.
    #[serde(default)]
    pub external_address: Option<String>,
    /// Port forward: NAT reflection (LAN clients may use the WAN address).
    #[serde(default)]
    pub reflection: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasBody {
    /// Required on create (the path names it on update).
    #[serde(default)]
    pub name: Option<String>,
    /// `host` or `port`.
    #[serde(rename = "type", alias = "alias_type")]
    pub alias_type: String,
    /// Entries; each string may hold several separated by commas,
    /// spaces or newlines.
    #[serde(default)]
    pub entries: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// URL table / GeoIP / threat-feed source (type `geoip`, `urltable`
    /// and `urltable_ports` fill it from `entries` when omitted).
    #[serde(default)]
    pub source: Option<patronus_firewall::aliases::AliasSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleBody {
    /// `mon`..`sun` (each string may hold a comma list).
    #[serde(default)]
    pub days: Vec<String>,
    /// HH:MM
    pub start: String,
    /// HH:MM (end <= start wraps past midnight)
    pub end: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedScheduleBody {
    pub name: String,
    #[serde(flatten)]
    pub body: ScheduleBody,
}

#[derive(Debug, Deserialize)]
pub struct MoveBody {
    /// up, down, top or bottom
    pub direction: String,
}

#[derive(Debug, Deserialize)]
pub struct OrderBody {
    /// Every non-system rule id, in the new order.
    pub ids: Vec<u64>,
}

#[derive(Debug, Deserialize)]
pub struct ModeBody {
    /// automatic, hybrid, manual or disabled
    pub mode: String,
}

/// JSON error with the right status ("Invalid ..." -> 400, "not found" ->
/// 404, else 500).
fn err(what: &str, e: anyhow::Error) -> Response {
    let m = e.to_string();
    let code = if m.contains("not found") {
        StatusCode::NOT_FOUND
    } else {
        status_for_apply_error(&e)
    };
    tracing::error!("{what}: {m}");
    (
        code,
        Json(serde_json::json!({ "error": format!("{what}: {m}") })),
    )
        .into_response()
}

fn ok(msg: &str) -> Response {
    Json(serde_json::json!({ "message": msg })).into_response()
}

/// GET /api/firewall/rules
pub async fn list_rules(State(state): State<AppState>) -> Response {
    match state.firewall.list_rules().await {
        Ok(rules) => {
            let hits = crate::state::fwhits::read(&state.config_store)
                .await
                .unwrap_or_default();
            let exp = crate::state::fwexpiry::all(&state.config_store).await;
            Json(crate::state::fwexpiry::annotate(
                with_hits(&rules, &hits, false),
                &exp,
                chrono::Utc::now().timestamp(),
            ))
            .into_response()
        }
        Err(e) => {
            tracing::error!("Failed to list firewall rules: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "Failed to list firewall rules"
                })),
            )
                .into_response()
        }
    }
}

/// Each rule as JSON with a `hits` object (packets, bytes, last_hit, since)
/// when the counters know it; absent otherwise (the UI shows a dash).
fn with_hits<T: serde::Serialize>(
    rules: &[T],
    hits: &std::collections::BTreeMap<String, crate::state::fwhits::Hit>,
    nat: bool,
) -> Vec<serde_json::Value> {
    rules
        .iter()
        .map(|r| {
            let mut v = serde_json::to_value(r).unwrap_or(serde_json::Value::Null);
            let id = v.get("id").and_then(|i| i.as_u64());
            if let (Some(id), Some(o)) = (id, v.as_object_mut()) {
                if let Some(h) = crate::state::fwhits::for_rule(hits, id, nat) {
                    o.insert("hits".into(), serde_json::to_value(h).unwrap_or_default());
                }
            }
            v
        })
        .collect()
}

/// GET /api/firewall/rules/hits: counters of every rule, NAT rule and the
/// default policy, keyed `12` (filter), `n3` / `n3f` (NAT, forward accept),
/// `default:input` / `default:forward`.
pub async fn rule_hits(State(state): State<AppState>) -> Response {
    match crate::state::fwhits::read(&state.config_store).await {
        Ok(all) => {
            let since = all.values().map(|h| h.since).min();
            Json(serde_json::json!({ "since": since, "rules": all })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Could not read the hit counters: {e}") })),
        )
            .into_response(),
    }
}

/// POST /api/firewall/rules/hits/reset
pub async fn reset_rule_hits(State(state): State<AppState>) -> Response {
    match crate::state::fwhits::reset(&state.config_store).await {
        Ok(()) => Json(serde_json::json!({ "reset": true })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Could not reset the counters: {e}") })),
        )
            .into_response(),
    }
}

/// POST /api/firewall/trace  {"src":..,"dst":..,"proto":"tcp","dport":443,"in":"auto"}
/// Which rule decides this connection? Nothing is sent: the running ruleset is
/// evaluated by a model of the nft engine.
pub async fn trace_flow(
    State(state): State<AppState>,
    Json(req): Json<crate::state::fwtrace::Request>,
) -> Response {
    let rules = state.firewall.list_rules().await.unwrap_or_default();
    let nat = state.firewall.list_nat_rules().await.unwrap_or_default();
    // device names: the DHCP lease table (name -> address); without the dhcp feature a name is not known
    #[cfg(feature = "dhcp")]
    let leases: std::collections::HashMap<String, std::net::IpAddr> =
        patronus_network::dhcp::leases(
            &state.config_store,
            &patronus_network::lan::LanEnv::system(),
        )
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|l| l.state == "active")
        .filter_map(|l| Some((l.hostname?.to_ascii_lowercase(), l.ip.parse().ok()?)))
        .collect();
    #[cfg(not(feature = "dhcp"))]
    let leases: std::collections::HashMap<String, std::net::IpAddr> = Default::default();
    let lookup = move |n: &str| leases.get(&n.to_ascii_lowercase()).copied();
    let r = tokio::task::spawn_blocking(move || {
        crate::state::fwtrace::run_live(&req, &lookup, &rules, &nat)
    })
    .await;
    match r {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("trace failed: {e}") })),
        )
            .into_response(),
    }
}

/// GET /api/firewall/rules/:id
pub async fn get_rule(State(state): State<AppState>, Path(id): Path<u32>) -> Response {
    match state.firewall.get_rule(id).await {
        Ok(Some(rule)) => Json(rule).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "Rule not found"
            })),
        )
            .into_response(),
        Err(e) => {
            tracing::error!("Failed to get firewall rule {}: {}", id, e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "Failed to get firewall rule"
                })),
            )
                .into_response()
        }
    }
}

/// The JSON fields a rule body may carry (the fields of [`FirewallRule`]).
const RULE_FIELDS: &[&str] = &[
    "id",
    "name",
    "chain",
    "action",
    "interface",
    "interface_out",
    "direction",
    "protocol",
    "source",
    "destination",
    "port",
    "description",
    "enabled",
    "log",
    "schedule",
    "ip_version",
    "icmp_type",
    "gateway",
    "before",
    "expires_in",
];

/// Rule options other firewalls have and Patronus cannot enforce yet. Said by name, so the message tells the admin what to do.
fn unsupported_option(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace(['-', ' '], "_");
    [
        "tcp_flags",
        "tcpflags",
        "flags",
        "icmptype",
        "icmp_code",
        "icmp6_type",
        "dscp",
        "tos",
        "vlan_pcp",
        "ttl",
        "state",
        "states",
        "state_type",
        "statetype",
        "keep_state",
        "max_states",
        "max_src_nodes",
        "max_src_conn",
        "max_src_states",
        "synproxy",
        "sloppy",
        "adaptive_timeouts",
        "source_port",
        "sport",
        "negate",
        "not",
        "quick",
    ]
    .contains(&k.as_str())
}

/// Parse a rule body and refuse any field that is not one of ours. serde drops unknown fields silently, which stored a rule that did
/// something other than it said: `tcp_flags: "syn"`, an ICMP type, a DSCP or state options were accepted and ignored, so the rule
/// matched far more traffic than the admin wrote (audit 2026-12-22, FW-017/019/020).
fn strict_rule(body: serde_json::Value) -> Result<FirewallRule, Response> {
    let bad = |msg: String| {
        Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response())
    };
    if let Some(o) = body.as_object() {
        let unknown: Vec<&String> = o
            .keys()
            .filter(|k| !RULE_FIELDS.contains(&k.as_str()))
            .collect();
        if !unknown.is_empty() {
            let (opts, other): (Vec<&String>, Vec<&String>) =
                unknown.into_iter().partition(|k| unsupported_option(k));
            let mut msg = String::from("Invalid rule: ");
            if !opts.is_empty() {
                let names: Vec<&str> = opts.iter().map(|k| k.as_str()).collect();
                msg.push_str(&format!(
                    "the rule option{} {} {} not supported. Patronus cannot match on {} yet, so the rule would match more traffic than you wrote. Remove {}",
                    if names.len() > 1 { "s" } else { "" },
                    names.join(", "),
                    if names.len() > 1 { "are" } else { "is" },
                    if names.len() > 1 { "them" } else { "it" },
                    if names.len() > 1 { "them" } else { "it" },
                ));
                msg.push_str(". ");
            }
            if !other.is_empty() {
                let names: Vec<&str> = other.iter().map(|k| k.as_str()).collect();
                msg.push_str(&format!(
                    "unknown field{} {} (a rule has: {})",
                    if names.len() > 1 { "s" } else { "" },
                    names.join(", "),
                    RULE_FIELDS.join(", ")
                ));
            }
            return bad(msg.trim_end().to_string());
        }
    }
    serde_json::from_value(body).or_else(|e| bad(format!("Invalid rule: {e}")))
}

/// POST /api/firewall/rules
pub async fn add_rule(
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let rule = match strict_rule(body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let secs = match rule
        .expires_in
        .as_ref()
        .map(crate::state::fwexpiry::parse_duration)
    {
        Some(Err(e)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response()
        }
        Some(Ok(s)) => Some(s),
        None => None,
    };
    match state.firewall.add_rule(rule).await {
        Ok(id) => {
            let mut at = None;
            if let Some(secs) = secs {
                let t = chrono::Utc::now().timestamp() + secs;
                if let Err(e) =
                    crate::state::fwexpiry::set(&state.config_store, u64::from(id), Some(t)).await
                {
                    tracing::warn!("rule {id}: could not set its expiry: {e}");
                } else {
                    at = Some(t);
                }
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": id,
                    "expires_at": at,
                    "message": "Rule created successfully"
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!("Failed to add firewall rule: {}", e);
            (
                status_for_apply_error(&e),
                Json(serde_json::json!({
                    "error": format!("Failed to add rule: {}", e)
                })),
            )
                .into_response()
        }
    }
}

/// PUT /api/firewall/rules/:id
pub async fn update_rule(
    State(state): State<AppState>,
    Path(id): Path<u32>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let rule = match strict_rule(body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    match state.firewall.update_rule(id, rule).await {
        Ok(_) => Json(serde_json::json!({
            "message": "Rule updated successfully"
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("Failed to update firewall rule {}: {}", id, e);
            (
                if e.to_string().contains("not found") {
                    StatusCode::NOT_FOUND
                } else {
                    status_for_apply_error(&e)
                },
                Json(serde_json::json!({
                    "error": format!("Failed to update rule: {}", e)
                })),
            )
                .into_response()
        }
    }
}

/// DELETE /api/firewall/rules/:id
pub async fn delete_rule(State(state): State<AppState>, Path(id): Path<u32>) -> Response {
    match state.firewall.delete_rule(id).await {
        Ok(_) => Json(serde_json::json!({
            "message": "Rule deleted successfully"
        }))
        .into_response(),
        Err(e) => err("Failed to delete rule", e),
    }
}

/// POST /api/firewall/rules/apply
pub async fn apply_rules(State(state): State<AppState>) -> Response {
    match state.firewall.apply_rules().await {
        Ok(_) => Json(serde_json::json!({
            "message": "Rules applied successfully"
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("Failed to apply firewall rules: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("Failed to apply rules: {}", e)
                })),
            )
                .into_response()
        }
    }
}

/// GET /api/firewall/nat
pub async fn list_nat_rules(State(state): State<AppState>) -> Response {
    match state.firewall.list_nat_rules().await {
        Ok(rules) => {
            let hits = crate::state::fwhits::read(&state.config_store)
                .await
                .unwrap_or_default();
            Json(with_hits(&rules, &hits, true)).into_response()
        }
        Err(e) => {
            tracing::error!("Failed to list NAT rules: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "Failed to list NAT rules"
                })),
            )
                .into_response()
        }
    }
}

/// POST /api/firewall/nat
pub async fn add_nat_rule(State(state): State<AppState>, Json(rule): Json<NatRule>) -> Response {
    match state.firewall.add_nat_rule(rule).await {
        Ok(id) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "id": id,
                "message": "NAT rule created successfully"
            })),
        )
            .into_response(),
        Err(e) => {
            tracing::error!("Failed to add NAT rule: {}", e);
            (
                status_for_apply_error(&e),
                Json(serde_json::json!({
                    "error": format!("Failed to add NAT rule: {}", e)
                })),
            )
                .into_response()
        }
    }
}

/// DELETE /api/firewall/nat/:id
pub async fn delete_nat_rule(State(state): State<AppState>, Path(id): Path<u32>) -> Response {
    match state.firewall.delete_nat_rule(id).await {
        Ok(_) => Json(serde_json::json!({
            "message": "NAT rule deleted successfully"
        }))
        .into_response(),
        Err(e) => err("Failed to delete NAT rule", e),
    }
}

/// GET /api/firewall/nat/:id
pub async fn get_nat_rule(State(state): State<AppState>, Path(id): Path<u32>) -> Response {
    match state.firewall.get_nat_rule(id).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => err("NAT rule", anyhow::anyhow!("NAT rule {id} not found")),
        Err(e) => err("Failed to get NAT rule", e),
    }
}

/// PUT /api/firewall/nat/:id
pub async fn update_nat_rule(
    State(state): State<AppState>,
    Path(id): Path<u32>,
    Json(rule): Json<NatRule>,
) -> Response {
    match state.firewall.update_nat_rule(id, rule).await {
        Ok(_) => ok("NAT rule updated successfully"),
        Err(e) => err("Failed to update NAT rule", e),
    }
}

/// POST /api/firewall/rules/:id/move  {"direction": "up"|"down"|"top"|"bottom"}
pub async fn move_rule(
    State(state): State<AppState>,
    Path(id): Path<u32>,
    Json(b): Json<MoveBody>,
) -> Response {
    let dir = match crate::state::firewall::Move::parse(&b.direction) {
        Ok(d) => d,
        Err(e) => return err("Failed to move rule", e),
    };
    match state.firewall.move_rule(id, dir).await {
        Ok(_) => ok("Rule moved"),
        Err(e) => err("Failed to move rule", e),
    }
}

/// PUT /api/firewall/rules/order  {"ids": [..every non-system rule..]}
pub async fn reorder_rules(State(state): State<AppState>, Json(b): Json<OrderBody>) -> Response {
    match state.firewall.reorder(b.ids).await {
        Ok(_) => ok("Rules reordered"),
        Err(e) => err("Failed to reorder rules", e),
    }
}

/// GET /api/firewall/nat/outbound
pub async fn get_outbound(State(state): State<AppState>) -> Response {
    match (
        state.firewall.outbound_mode().await,
        state.firewall.auto_nat_interfaces().await,
    ) {
        (Ok(m), Ok(ifs)) => Json(serde_json::json!({
            "mode": m.as_str(),
            "automatic_interfaces": ifs,
        }))
        .into_response(),
        (Err(e), _) | (_, Err(e)) => err("Failed to read outbound NAT mode", e),
    }
}

/// PUT /api/firewall/nat/outbound  {"mode": "automatic"|"hybrid"|"manual"|"disabled"}
pub async fn set_outbound(State(state): State<AppState>, Json(b): Json<ModeBody>) -> Response {
    match state.firewall.set_outbound_mode(&b.mode).await {
        Ok(_) => ok("Outbound NAT mode updated"),
        Err(e) => err("Failed to set outbound NAT mode", e),
    }
}

/// GET /api/firewall/mgmt-only  {"enabled": bool}
pub async fn get_mgmt_only(State(state): State<AppState>) -> Response {
    Json(serde_json::json!({ "enabled": state.firewall.mgmt_only().await })).into_response()
}

#[derive(serde::Deserialize)]
pub struct MgmtOnlyBody {
    pub enabled: bool,
}

/// PUT /api/firewall/mgmt-only  {"enabled": true|false}: with a management
/// network (interface role `mgmt`), SSH and the web UI answer only there.
pub async fn set_mgmt_only(State(state): State<AppState>, Json(b): Json<MgmtOnlyBody>) -> Response {
    match state.firewall.set_mgmt_only(b.enabled).await {
        Ok(_) => ok("Management network setting updated"),
        Err(e) => err("Failed to change the management network setting", e),
    }
}

/// GET /api/firewall/ipv6  {"enabled": bool}
pub async fn get_ipv6(State(state): State<AppState>) -> Response {
    Json(serde_json::json!({ "enabled": state.firewall.ipv6_allow().await })).into_response()
}

/// PUT /api/firewall/ipv6  {"enabled": true|false}: off = no IPv6 traffic passes. An admin who is
/// connected over IPv6 cannot switch it off (the answer would never arrive): use IPv4 or the console.
pub async fn set_ipv6(
    State(state): State<AppState>,
    connect_info: Option<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    Json(b): Json<MgmtOnlyBody>,
) -> Response {
    let peer = connect_info.map(|axum::extract::ConnectInfo(a)| a.ip());
    if !b.enabled && patronus_firewall::ipv6::cuts_this_admin(peer) {
        return (
            axum::http::StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "you are connected over IPv6: switching IPv6 off would cut this session; \
                          connect over IPv4 (or the console) to switch it off"
            })),
        )
            .into_response();
    }
    match state.firewall.set_ipv6_allow(b.enabled).await {
        Ok(_) => ok("IPv6 setting updated"),
        Err(e) => err("Failed to change the IPv6 setting", e),
    }
}

/// GET /api/firewall/aliases
pub async fn list_aliases(State(state): State<AppState>) -> Response {
    match state.firewall.list_alias_objects().await {
        Ok(a) => Json(a).into_response(),
        Err(e) => err("Failed to list aliases", e),
    }
}

/// POST /api/firewall/aliases
pub async fn create_alias(State(state): State<AppState>, Json(b): Json<AliasBody>) -> Response {
    let name = b.name.clone().unwrap_or_default().trim().to_string();
    match state.firewall.create_alias(b).await {
        Ok(_) => {
            FirewallManager::spawn_refresh(state.firewall.clone(), name);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "message": "Alias created" })),
            )
                .into_response()
        }
        Err(e) => err("Failed to create alias", e),
    }
}

/// GET /api/firewall/aliases/:name
pub async fn get_alias(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    match state.firewall.list_alias_objects().await {
        Ok(a) => match a.into_iter().find(|a| a.name == name) {
            Some(a) => Json(a).into_response(),
            None => err("Alias", anyhow::anyhow!("Alias {name} not found")),
        },
        Err(e) => err("Failed to get alias", e),
    }
}

/// PUT /api/firewall/aliases/:name -- swaps the nft set elements live.
pub async fn update_alias(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(b): Json<AliasBody>,
) -> Response {
    match state.firewall.update_alias(&name, b).await {
        Ok(live) => {
            FirewallManager::spawn_refresh(state.firewall.clone(), name.clone());
            Json(serde_json::json!({
                "message": "Alias updated",
                "live": live,
            }))
            .into_response()
        }
        Err(e) => err("Failed to update alias", e),
    }
}

/// DELETE /api/firewall/aliases/:name
pub async fn delete_alias(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    match state.firewall.delete_alias(&name).await {
        Ok(_) => ok("Alias deleted"),
        Err(e) => err("Failed to delete alias", e),
    }
}

/// POST /api/firewall/aliases/refresh  {"names": [..]} (empty = every
/// URL table, GeoIP and threat alias)
pub async fn refresh_aliases(
    State(state): State<AppState>,
    body: Option<Json<RefreshBody>>,
) -> Response {
    let names = body.map(|Json(b)| b.names).unwrap_or_default();
    let all = match state.firewall.list_alias_objects().await {
        Ok(a) => a,
        Err(e) => return err("Failed to refresh aliases", e),
    };
    let pick = |f: &dyn Fn(&patronus_firewall::aliases::Alias) -> bool| -> Vec<String> {
        if names.is_empty() {
            all.iter()
                .filter(|a| f(a))
                .map(|a| a.name.clone())
                .collect()
        } else {
            names.clone()
        }
    };
    let feeds_only = pick(&|a| a.source.is_some());
    let fqdn_only = pick(&|a| !patronus_firewall::fqdn::names_of(&a.entries).is_empty());
    let mut results: Vec<serde_json::Value> = Vec::new();
    match state.firewall.refresh_feeds(Some(feeds_only)).await {
        Ok(o) => results.extend(o.iter().map(|x| {
            serde_json::json!({ "alias": x.alias, "ok": x.ok, "status": x.status, "count": x.count })
        })),
        Err(e) => return err("Failed to refresh aliases", e),
    }
    match state.firewall.refresh_fqdn(Some(fqdn_only), true).await {
        Ok(o) => results.extend(o.iter().map(|x| {
            serde_json::json!({ "alias": x.alias, "ok": x.ok, "status": x.lines.join("; "), "count": x.lines.len() })
        })),
        Err(e) => return err("Failed to refresh aliases", e),
    }
    Json(serde_json::json!({ "results": results })).into_response()
}

/// GET /api/firewall/fqdn -- resolver settings of host-name alias entries
pub async fn get_fqdn(State(state): State<AppState>) -> Response {
    match patronus_firewall::fqdn::load_settings(&state.firewall.store).await {
        Ok(s) => Json(serde_json::json!({
            "min_secs": s.min_secs, "max_secs": s.max_secs, "resolvers": s.resolvers,
            "max_names_per_alias": patronus_firewall::fqdn::MAX_NAMES_PER_ALIAS,
            "max_names_total": patronus_firewall::fqdn::MAX_NAMES_TOTAL,
            "max_addresses_per_name": patronus_firewall::fqdn::MAX_ADDRS_PER_NAME,
        }))
        .into_response(),
        Err(e) => err(
            "Failed to read the name lookup settings",
            anyhow::anyhow!("{e}"),
        ),
    }
}

/// PUT /api/firewall/fqdn {"min_secs":..,"max_secs":..,"resolvers":[..]}
pub async fn put_fqdn(
    State(state): State<AppState>,
    Json(b): Json<patronus_firewall::fqdn::FqdnSettings>,
) -> Response {
    match patronus_firewall::fqdn::save_settings(&state.firewall.store, b).await {
        Ok(s) => Json(serde_json::json!({ "message": "Saved", "min_secs": s.min_secs, "max_secs": s.max_secs, "resolvers": s.resolvers }))
            .into_response(),
        Err(e) => err("Failed to save the name lookup settings", anyhow::anyhow!("{e}")),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RefreshBody {
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct GeoConfigBody {
    #[serde(default)]
    pub db_url: String,
    #[serde(default = "thirty")]
    pub refresh_days: u64,
}

fn thirty() -> u64 {
    30
}

/// GET /api/firewall/geoip
pub async fn get_geoip(State(state): State<AppState>) -> Response {
    match state.firewall.geoip_overview().await {
        Ok(o) => Json(o).into_response(),
        Err(e) => err("Failed to read the GeoIP settings", e),
    }
}

/// PUT /api/firewall/geoip  {"db_url": "", "refresh_days": 30}
pub async fn put_geoip(State(state): State<AppState>, Json(b): Json<GeoConfigBody>) -> Response {
    match state
        .firewall
        .set_geoip_config(&b.db_url, b.refresh_days)
        .await
    {
        Ok(_) => ok("GeoIP database settings saved"),
        Err(e) => err("Failed to save the GeoIP settings", e),
    }
}

/// POST /api/firewall/geoip/refresh -- download the database now
pub async fn refresh_geoip(State(state): State<AppState>) -> Response {
    match state.firewall.refresh_geoip().await {
        Ok(o) => Json(serde_json::json!({
            "results": o.iter().map(|x| serde_json::json!({
                "alias": x.alias, "ok": x.ok, "status": x.status, "count": x.count,
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => err("Failed to refresh the GeoIP database", e),
    }
}

#[derive(Debug, Deserialize)]
pub struct IpQuery {
    pub ip: String,
}

/// GET /api/firewall/geoip/lookup?ip=1.2.3.4
pub async fn geoip_lookup(State(state): State<AppState>, Query(q): Query<IpQuery>) -> Response {
    let Ok(ip) = q.ip.trim().parse::<std::net::IpAddr>() else {
        return err(
            "Invalid request",
            anyhow::anyhow!("Invalid request: not an IP address"),
        );
    };
    match state.firewall.geoip_lookup(ip).await {
        Ok(c) => Json(serde_json::json!({ "ip": ip.to_string(), "country": c })).into_response(),
        Err(e) => err("GeoIP lookup failed", e),
    }
}

/// GET /api/firewall/threatintel
pub async fn get_threat(State(state): State<AppState>) -> Response {
    match state.firewall.threat_overview().await {
        Ok(o) => Json(o).into_response(),
        Err(e) => err("Failed to read the threat feeds", e),
    }
}

/// PUT /api/firewall/threatintel/:id -- enable/configure a feed
pub async fn put_threat(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(b): Json<crate::state::fwfeeds::ThreatBody>,
) -> Response {
    match state.firewall.set_threat_feed(&id, b).await {
        Ok(_) => {
            FirewallManager::spawn_refresh(
                state.firewall.clone(),
                patronus_firewall::feeds::threat_alias_name(&id),
            );
            ok("Threat feed saved")
        }
        Err(e) => err("Failed to save the threat feed", e),
    }
}

/// DELETE /api/firewall/threatintel/:id
pub async fn delete_threat(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.firewall.delete_threat_feed(&id).await {
        Ok(_) => ok("Threat feed removed"),
        Err(e) => err("Failed to remove the threat feed", e),
    }
}

#[derive(Debug, Deserialize)]
pub struct BudgetBody {
    pub max_total: u64,
}

/// PUT /api/firewall/threatintel-budget  {"max_total": 400000}
pub async fn put_threat_budget(
    State(state): State<AppState>,
    Json(b): Json<BudgetBody>,
) -> Response {
    match state.firewall.set_threat_max_total(b.max_total).await {
        Ok(_) => ok("Threat-feed budget saved"),
        Err(e) => err("Failed to save the budget", e),
    }
}

/// GET /api/firewall/logs?rule=&action=&src=&dst=&proto=&port=&iface=&q=&minutes=&since_id=&limit=
pub async fn get_logs(
    State(state): State<AppState>,
    Query(q): Query<crate::state::fwlog::LogQuery>,
) -> Response {
    match crate::state::fwlog::search(&state.firewall.store, &q).await {
        Ok((entries, last_id)) => Json(serde_json::json!({
            "entries": entries,
            "last_id": last_id,
            "collector": crate::state::fwlog::collector_status(),
            "log_default_deny": state.firewall.log_default_deny().await.unwrap_or(false),
        }))
        .into_response(),
        Err(e) => err("Failed to read the firewall log", e),
    }
}

/// GET /api/firewall/logs/stats: how much is stored and the limits that bound it.
pub async fn log_stats(State(state): State<AppState>) -> Response {
    match crate::state::fwlog::stats(&state.firewall.store).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err("Failed to read the log statistics", e),
    }
}

/// DELETE /api/firewall/logs
pub async fn clear_logs(State(state): State<AppState>) -> Response {
    match crate::state::fwlog::clear(&state.firewall.store).await {
        Ok(_) => ok("Firewall log cleared"),
        Err(e) => err("Failed to clear the firewall log", e),
    }
}

#[derive(Debug, Deserialize)]
pub struct DefaultDenyBody {
    pub enabled: bool,
    /// Packets per second that reach the log (default 5).
    #[serde(default)]
    pub rate: Option<u32>,
}

/// GET /api/firewall/logs/default-deny -> {"enabled": true, "rate": 5}
pub async fn get_default_deny(State(state): State<AppState>) -> Response {
    match (
        state.firewall.log_default_deny().await,
        state.firewall.log_default_deny_rate().await,
    ) {
        (Ok(enabled), Ok(rate)) => {
            Json(serde_json::json!({ "enabled": enabled, "rate": rate })).into_response()
        }
        (Err(e), _) | (_, Err(e)) => err("Failed to read the default-deny logging setting", e),
    }
}

/// PUT /api/firewall/logs/default-deny  {"enabled": true, "rate": 5}
/// `rate` is packets per second (1 to 1000); the burst is four times that.
pub async fn put_default_deny(
    State(state): State<AppState>,
    Json(b): Json<DefaultDenyBody>,
) -> Response {
    if let Some(r) = b.rate {
        if !(1..=1000).contains(&r) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "The log rate must be between 1 and 1000 packets per second." })),
            )
                .into_response();
        }
    }
    match state.firewall.set_log_default_deny(b.enabled, b.rate).await {
        Ok(_) => ok("Default-deny logging updated"),
        Err(e) => err("Failed to change default-deny logging", e),
    }
}

/// GET /api/firewall/wan-guard
pub async fn get_wan_guard(State(state): State<AppState>) -> Response {
    match state.firewall.wan_guard().await {
        Ok(g) => Json(g).into_response(),
        Err(e) => err("Failed to read the WAN source guard", e),
    }
}

/// PUT /api/firewall/wan-guard  {"block_private": bool, "block_bogons": bool}
pub async fn put_wan_guard(
    State(state): State<AppState>,
    Json(b): Json<patronus_firewall::wanguard::WanGuard>,
) -> Response {
    match state.firewall.set_wan_guard(b).await {
        Ok(_) => ok("WAN source guard updated"),
        Err(e) => err("Failed to change the WAN source guard", e),
    }
}

/// GET /api/firewall/hardening
pub async fn get_hardening(State(state): State<AppState>) -> Response {
    match state.firewall.hardening().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err("Failed to read the hardening settings", e),
    }
}

/// PUT /api/firewall/hardening  {"inbound_action":"reject","synflood_protect":true,
/// "synflood_rate":"25/second","synflood_burst":50,"mss_clamp":"@wan","drop_ipv4_options":true}
pub async fn put_hardening(
    State(state): State<AppState>,
    Json(b): Json<crate::state::fwfeeds::HardeningBody>,
) -> Response {
    match state.firewall.set_hardening(b).await {
        Ok(_) => ok("Hardening settings updated"),
        Err(e) => err("Failed to change the hardening settings", e),
    }
}

/// GET /api/firewall/schedules
pub async fn list_schedules(State(state): State<AppState>) -> Response {
    match state.firewall.list_schedules().await {
        Ok(s) => Json(s).into_response(),
        Err(e) => err("Failed to list schedules", e),
    }
}

/// POST /api/firewall/schedules
pub async fn create_schedule(
    State(state): State<AppState>,
    Json(b): Json<NamedScheduleBody>,
) -> Response {
    match state.firewall.save_schedule(&b.name, b.body, true).await {
        Ok(_) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "message": "Schedule created" })),
        )
            .into_response(),
        Err(e) => err("Failed to create schedule", e),
    }
}

/// PUT /api/firewall/schedules/:name
pub async fn update_schedule(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(b): Json<ScheduleBody>,
) -> Response {
    match state.firewall.save_schedule(&name, b, false).await {
        Ok(_) => ok("Schedule updated"),
        Err(e) => err("Failed to update schedule", e),
    }
}

/// DELETE /api/firewall/schedules/:name
pub async fn delete_schedule(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    match state.firewall.delete_schedule(&name).await {
        Ok(_) => ok("Schedule deleted"),
        Err(e) => err("Failed to delete schedule", e),
    }
}

/// GET /api/firewall/interfaces -- choices for the rule/NAT forms.
pub async fn list_interfaces(State(state): State<AppState>) -> Response {
    match state.firewall.interface_options().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err("Failed to list interfaces", e),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceGroupBody {
    /// Create only (the path names the group on update).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Device names or role tokens (`@lan`, `@opt1`, `vlan10`).
    #[serde(default)]
    pub members: Vec<String>,
}

/// GET /api/firewall/interface-groups
pub async fn list_interface_groups(State(state): State<AppState>) -> Response {
    match state.firewall.list_groups().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err("Failed to list interface groups", e),
    }
}

/// GET /api/firewall/interface-groups/:name
pub async fn get_interface_group(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response {
    match state.firewall.list_groups().await {
        Ok(v) => match v.into_iter().find(|g| g["name"] == name.as_str()) {
            Some(g) => Json(g).into_response(),
            None => err(
                "Interface group",
                anyhow::anyhow!("Interface group {name} not found"),
            ),
        },
        Err(e) => err("Failed to get interface group", e),
    }
}

/// POST /api/firewall/interface-groups  {name, description, members: [..]}
pub async fn create_interface_group(
    State(state): State<AppState>,
    Json(b): Json<InterfaceGroupBody>,
) -> Response {
    let name = b.name.clone().unwrap_or_default().trim().to_string();
    match state
        .firewall
        .save_group(&name, b.description, b.members, true)
        .await
    {
        Ok(_) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "message": "Interface group created", "name": name })),
        )
            .into_response(),
        Err(e) => err("Failed to create interface group", e),
    }
}

/// PUT /api/firewall/interface-groups/:name  {description, members: [..]}
pub async fn update_interface_group(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(b): Json<InterfaceGroupBody>,
) -> Response {
    match state
        .firewall
        .save_group(&name, b.description, b.members, false)
        .await
    {
        Ok(_) => ok("Interface group updated"),
        Err(e) => err("Failed to update interface group", e),
    }
}

/// DELETE /api/firewall/interface-groups/:name (refused while a rule uses it)
pub async fn delete_interface_group(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response {
    match state.firewall.delete_group(&name).await {
        Ok(_) => ok("Interface group deleted"),
        Err(e) => err("Failed to delete interface group", e),
    }
}

/// This lane's API routes, mounted under `/api` by `routes::api_routes`
/// with one `.merge(firewall::router())` line.
pub fn router() -> axum::Router<AppState> {
    use axum::routing::{get, post, put};
    axum::Router::new()
        .route("/firewall/rules", get(list_rules).post(add_rule))
        .route("/firewall/rules/order", put(reorder_rules))
        .route("/firewall/trace", post(trace_flow))
        .route("/firewall/rules/allow-above", post(allow_above))
        .route("/firewall/rules/:id/expiry", put(set_expiry))
        .route("/firewall/rules/hits", get(rule_hits))
        .route("/firewall/rules/hits/reset", post(reset_rule_hits))
        .route("/firewall/rules/apply", post(apply_rules))
        .route(
            "/firewall/rules/:id",
            get(get_rule).put(update_rule).delete(delete_rule),
        )
        .route("/firewall/rules/:id/move", post(move_rule))
        .route("/firewall/nat", get(list_nat_rules).post(add_nat_rule))
        .route(
            "/firewall/nat/outbound",
            get(get_outbound).put(set_outbound),
        )
        .route("/firewall/mgmt-only", get(get_mgmt_only).put(set_mgmt_only))
        .route("/firewall/ipv6", get(get_ipv6).put(set_ipv6))
        .route(
            "/firewall/nat/:id",
            get(get_nat_rule)
                .put(update_nat_rule)
                .delete(delete_nat_rule),
        )
        .route("/firewall/aliases", get(list_aliases).post(create_alias))
        .route("/firewall/aliases/refresh", post(refresh_aliases))
        .route("/firewall/fqdn", get(get_fqdn).put(put_fqdn))
        .route("/firewall/logs", get(get_logs).delete(clear_logs))
        .route(
            "/firewall/logs/default-deny",
            get(get_default_deny).put(put_default_deny),
        )
        .route("/firewall/logs/stats", get(log_stats))
        .route("/firewall/wan-guard", get(get_wan_guard).put(put_wan_guard))
        .route("/firewall/hardening", get(get_hardening).put(put_hardening))
        .route("/firewall/geoip", get(get_geoip).put(put_geoip))
        .route("/firewall/geoip/refresh", post(refresh_geoip))
        .route("/firewall/geoip/lookup", get(geoip_lookup))
        .route("/firewall/threatintel", get(get_threat))
        .route("/firewall/threatintel-budget", put(put_threat_budget))
        .route(
            "/firewall/threatintel/:id",
            put(put_threat).delete(delete_threat),
        )
        .route(
            "/firewall/aliases/:name",
            get(get_alias).put(update_alias).delete(delete_alias),
        )
        .route(
            "/firewall/schedules",
            get(list_schedules).post(create_schedule),
        )
        .route(
            "/firewall/schedules/:name",
            put(update_schedule).delete(delete_schedule),
        )
        .route("/firewall/interfaces", get(list_interfaces))
        .route(
            "/firewall/interface-groups",
            get(list_interface_groups).post(create_interface_group),
        )
        .route(
            "/firewall/interface-groups/:name",
            get(get_interface_group)
                .put(update_interface_group)
                .delete(delete_interface_group),
        )
}

/// PUT /api/firewall/rules/:id/expiry `{"expires_in": "2h"}` or `{"expires_in": null}`:
/// the rule removes itself after that long (or keeps forever again).
pub async fn set_expiry(
    State(state): State<AppState>,
    Path(id): Path<u32>,
    Json(b): Json<serde_json::Value>,
) -> Response {
    if !matches!(state.firewall.get_rule(id).await, Ok(Some(_))) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": format!("Rule {id} not found")})),
        )
            .into_response();
    }
    let at = match b.get("expires_in") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => match crate::state::fwexpiry::parse_duration(v) {
            Ok(s) => Some(chrono::Utc::now().timestamp() + s),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e })),
                )
                    .into_response()
            }
        },
    };
    if let Err(e) = state
        .config_store
        .snapshot("web", &format!("set expiry of firewall rule {id}"))
        .await
    {
        return err("Failed to set the expiry", anyhow::anyhow!("{e}"));
    }
    match crate::state::fwexpiry::set(&state.config_store, u64::from(id), at).await {
        Ok(()) => Json(serde_json::json!({ "id": id, "expires_at": at })).into_response(),
        Err(e) => err("Failed to set the expiry", anyhow::anyhow!("{e}")),
    }
}

#[derive(Debug, Deserialize)]
pub struct AllowAboveBody {
    /// The rule the new one goes just above (the rule that decides now).
    pub above: u32,
    #[serde(default)]
    pub name: Option<String>,
    /// Source address / CIDR / `$alias` (default any).
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub port: Option<String>,
    /// Defaults to the chain / interface of rule `above`.
    #[serde(default)]
    pub chain: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub expires_in: Option<serde_json::Value>,
}

/// POST /api/firewall/rules/allow-above: "allow this, just above rule N". Creates an accept
/// rule at that spot (chain and interface from rule N unless named), so it wins over rule N
/// and over every rule below it, and reports where it landed.
pub async fn allow_above(State(state): State<AppState>, Json(b): Json<AllowAboveBody>) -> Response {
    let Some(target) = state
        .firewall
        .list_rules()
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|r| r.id == b.above)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": format!("Rule {} not found", b.above)})),
        )
            .into_response();
    };
    let proto = b.protocol.clone().unwrap_or_else(|| "any".into());
    let port = b.port.clone().unwrap_or_else(|| "any".into());
    let name = b.name.clone().unwrap_or_else(|| {
        format!(
            "Allow {} to {}{}",
            b.source.as_deref().unwrap_or("any"),
            b.destination.as_deref().unwrap_or("any"),
            if port == "any" {
                String::new()
            } else {
                format!(" port {port}")
            }
        )
    });
    let chain = b.chain.clone().unwrap_or_else(|| target.chain.clone());
    let rule = FirewallRule {
        id: None,
        name: Some(name),
        chain: Some(chain.clone()),
        action: "accept".into(),
        interface: b
            .interface
            .clone()
            .unwrap_or_else(|| target.interface.clone()),
        interface_out: None,
        direction: None,
        protocol: proto,
        source: b.source.clone().unwrap_or_else(|| "any".into()),
        destination: b.destination.clone().unwrap_or_else(|| "any".into()),
        port,
        description: format!("allowed above rule {}", b.above),
        enabled: true,
        log: false,
        schedule: None,
        ip_version: None,
        icmp_type: None,
        gateway: None,
        before: Some(b.above),
        expires_in: b.expires_in.clone(),
    };
    let r = add_rule(
        State(state.clone()),
        Json(serde_json::to_value(&rule).unwrap_or_default()),
    )
    .await;
    if r.status() != StatusCode::CREATED {
        return r;
    }
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 16)
        .await
        .unwrap_or_default();
    let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    let order: Vec<u32> = state
        .firewall
        .list_rules()
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| r.id)
        .collect();
    let id = v.get("id").and_then(|i| i.as_u64()).unwrap_or(0) as u32;
    let pos = order.iter().position(|i| *i == id).map(|p| p + 1);
    v["above"] = b.above.into();
    v["position"] = serde_json::json!(pos);
    v["chain"] = chain.into();
    v["message"] = format!("Allowed, placed just above rule {}", b.above).into();
    (StatusCode::CREATED, Json(v)).into_response()
}

#[cfg(test)]
mod strict_rule_tests {
    use super::*;

    fn body(extra: &str) -> serde_json::Value {
        serde_json::from_str(&format!(
            r#"{{"name":"r","action":"drop","interface":"@lan","chain":"forward","protocol":"tcp","port":"80"{extra}}}"#
        ))
        .unwrap()
    }

    async fn msg(r: Response) -> (StatusCode, String) {
        let st = r.status();
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (st, String::from_utf8_lossy(&b).into_owned())
    }

    #[test]
    fn a_plain_rule_is_accepted() {
        assert!(strict_rule(body("")).is_ok());
        assert!(strict_rule(body(r#","log":true,"before":3,"ip_version":"ipv4""#)).is_ok());
    }

    #[tokio::test]
    async fn options_patronus_cannot_enforce_are_refused_by_name() {
        for opt in [
            r#","tcp_flags":"syn""#,
            r#","icmp_code":"3""#,
            r#","dscp":"cs1""#,
            r#","max_states":100"#,
            r#","state_type":"synproxy""#,
        ] {
            let Err(r) = strict_rule(body(opt)) else {
                panic!("{opt} was accepted")
            };
            let (st, m) = msg(r).await;
            let key = opt.split('"').nth(1).unwrap();
            assert_eq!(st, StatusCode::BAD_REQUEST);
            assert!(m.contains(key) && m.contains("not supported"), "{m}");
        }
    }

    #[tokio::test]
    async fn a_misspelt_field_is_refused_too() {
        let Err(r) = strict_rule(body(r#","dport":"443""#)) else {
            panic!("accepted")
        };
        let (st, m) = msg(r).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(m.contains("unknown field") && m.contains("dport"), "{m}");
    }
}
