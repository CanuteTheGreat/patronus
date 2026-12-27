//! Lane D (VPN) owns this file: the VPN pages of the new UI and the small JSON API they need under
//! `/api/v1/ui/vpn/*`. Existing `/api/vpn/*` routes are unchanged; this file only adds the job
//! "add a phone or laptop" as ONE step (tunnel if there is none, keys, address, firewall rules, apply) and
//! the read model that joins configuration with live `wg show` state.
use crate::auth::AuthUser;
use crate::state::AppState;
use crate::ui2::assets::Asset;
use crate::ui2::shell::{self, Ctx, Page};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

const JS: &str = "application/javascript; charset=utf-8";

pub const ASSETS: &[Asset] = &[
    Asset {
        name: "vpn-common.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/vpn-common.js"),
    },
    Asset {
        name: "vpn-phones.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/vpn-phones.js"),
    },
    Asset {
        name: "vpn-add.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/vpn-add.js"),
    },
    Asset {
        name: "vpn-sites.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/vpn-sites.js"),
    },
    Asset {
        name: "vpn-other.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/vpn-other.js"),
    },
    Asset {
        name: "vpn-relay.js",
        content_type: JS,
        body: include_str!("../../../ui2/js/vpn-relay.js"),
    },
];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/vpn/add", get(page_add))
        .route("/api/v1/ui/vpn/overview", get(api_overview))
        .route("/api/v1/ui/vpn/phones", post(api_add_phone))
        .route("/vpn/sites", get(page_sites))
        .route("/vpn/other", get(page_other))
        .route("/vpn/relay", get(page_relay))
        .route("/api/v1/ui/vpn/sites/wireguard", post(api_add_site))
        .route(
            "/api/v1/ui/vpn/phones/:id",
            put(api_edit_phone).delete(api_del_phone),
        )
        .route("/api/v1/ui/vpn/phones/:id/config", get(api_config))
        .route("/api/v1/ui/vpn/phones/:id/qr", get(api_qr))
        .route("/api/v1/ui/vpn/phones/:id/qr.png", get(api_qr_png))
}

// ---- pages ------------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn v2_page(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
    user: &AuthUser,
    title: &str,
    path: &str,
    mount: &str,
    script: &'static str,
) -> Response {
    if !crate::ui2::wants(state, headers, uri, Some(&user.session)).await {
        return Redirect::to("/vpn").into_response();
    }
    let ctx = Ctx::new(state, &user.session).await;
    let body = format!(
        r#"<div id="vpn" data-page="{mount}" data-can-modify="{}" aria-busy="true"><div class="muted">Reading the VPN state…</div></div>"#,
        ctx.can_modify
    );
    let mut p = Page::new(title, path, body);
    p.scripts = vec!["vpn-common.js", script];
    shell::page(&ctx, p)
}

async fn page_sites(State(s): State<AppState>, h: HeaderMap, u: Uri, user: AuthUser) -> Response {
    v2_page(
        &s,
        &h,
        &u,
        &user,
        "Site-to-site",
        "/vpn/sites",
        "sites",
        "vpn-sites.js",
    )
    .await
}

async fn page_other(State(s): State<AppState>, h: HeaderMap, u: Uri, user: AuthUser) -> Response {
    v2_page(
        &s,
        &h,
        &u,
        &user,
        "Other clients",
        "/vpn/other",
        "other",
        "vpn-other.js",
    )
    .await
}

async fn page_relay(State(s): State<AppState>, h: HeaderMap, u: Uri, user: AuthUser) -> Response {
    v2_page(
        &s,
        &h,
        &u,
        &user,
        "Relay",
        "/vpn/relay",
        "relay",
        "vpn-relay.js",
    )
    .await
}

async fn page_add(State(s): State<AppState>, h: HeaderMap, u: Uri, user: AuthUser) -> Response {
    v2_page(
        &s,
        &h,
        &u,
        &user,
        "Add a phone or laptop",
        "/vpn/add",
        "add",
        "vpn-add.js",
    )
    .await
}
// ---- helpers ----------------------------------------------------------------------------------------------

fn bad(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

fn need_modify(user: &AuthUser) -> Option<Response> {
    if user.session.role.can_modify() {
        None
    } else {
        Some(bad(
            StatusCode::FORBIDDEN,
            "Your account can look at the VPN but not change it. Ask an administrator or operator.",
        ))
    }
}

/// Description prefix of every firewall rule made for one device; the rest of the description says what it allows.
fn rule_prefix(name: &str) -> String {
    format!("VPN device: {name} (")
}

fn is_private_v4(a: &std::net::Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || (o[0] == 100 && (64..128).contains(&o[1]))
}

/// `192.168.1.1/24` -> `192.168.1.0/24` (IPv4 only).
fn v4_net(a: &str) -> Option<String> {
    let (ip, len) = a.trim().split_once('/')?;
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let len: u32 = len.parse().ok().filter(|l| *l <= 32)?;
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Some(format!(
        "{}/{}",
        std::net::Ipv4Addr::from(u32::from(ip) & mask),
        len
    ))
}

/// The interfaces that carry "home": every non-WAN port that has a role (`@lan`, `@opt1`, ..), and their networks.
async fn home_roles(state: &AppState) -> (Vec<String>, Vec<String>) {
    let roles = state.interfaces.roles().await;
    let list = state.interfaces.list_template().await.unwrap_or_default();
    let mut toks = vec![];
    let mut nets = vec![];
    for (dev, role) in roles {
        if role == "wan" || role.is_empty() {
            continue;
        }
        toks.push(format!("@{role}"));
        if let Some(i) = list.iter().find(|i| i.name == dev) {
            for a in &i.ip_addresses {
                if let Some(n) = v4_net(a) {
                    nets.push(n);
                }
            }
        }
    }
    toks.sort();
    toks.dedup();
    nets.sort();
    nets.dedup();
    (toks, nets)
}

/// The router's internet address (first global-looking IPv4 of the WAN port) and whether it is private.
async fn wan_address(state: &AppState) -> Option<(String, String, bool)> {
    let roles = state.interfaces.roles().await;
    let list = state.interfaces.list_template().await.unwrap_or_default();
    for (dev, role) in roles {
        if role != "wan" {
            continue;
        }
        if let Some(i) = list.iter().find(|i| i.name == dev) {
            for a in &i.ip_addresses {
                let ip = a.split('/').next().unwrap_or(a);
                if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
                    return Some((ip.to_string(), dev.clone(), is_private_v4(&v4)));
                }
            }
        }
    }
    None
}

fn host_of(headers: &HeaderMap) -> Option<String> {
    let h = headers.get(header::HOST)?.to_str().ok()?;
    let h = h
        .rsplit_once(':')
        .filter(|(a, _)| !a.contains(']') || a.ends_with(']'))
        .map(|x| x.0)
        .unwrap_or(h);
    let h = h.trim_matches(|c| c == '[' || c == ']');
    (!h.is_empty() && h != "localhost").then(|| h.to_string())
}

/// What a device may reach, read back from the firewall rules made for it.
fn reach_of(rules: &[crate::templates::FirewallRule], name: &str) -> &'static str {
    let pre = rule_prefix(name);
    let (mut home, mut net) = (false, false);
    for r in rules
        .iter()
        .filter(|r| r.description.starts_with(&pre) && r.enabled)
    {
        if r.description.ends_with("(home)") {
            home = true;
        }
        if r.description.ends_with("(internet)") {
            net = true;
        }
    }
    match (home, net) {
        (true, true) => "home+internet",
        (true, false) => "home",
        (false, true) => "internet",
        _ => "none",
    }
}

#[cfg(feature = "wireguard")]
mod wg {
    use super::*;
    use crate::routes::api::firewall::FirewallRule as ApiRule;
    use crate::state::tunnels::Kind;
    use patronus_network::wireguard as w;

    fn e(x: patronus_core::Error) -> anyhow::Error {
        anyhow::anyhow!("{x}")
    }

    fn allowed_for(reach: &str, tunnel_net: &str, home_nets: &[String]) -> String {
        match reach {
            "home" => {
                let mut v = vec![tunnel_net.to_string()];
                v.extend(home_nets.iter().cloned());
                v.join(", ")
            }
            _ => "0.0.0.0/0, ::/0".to_string(),
        }
    }

    /// First 10.99.N.0/24 that no port and no tunnel uses.
    async fn free_subnet(state: &AppState, tunnels: &[w::WgInterface]) -> String {
        let list = state.interfaces.list_template().await.unwrap_or_default();
        let used: Vec<String> = list
            .iter()
            .flat_map(|i| i.ip_addresses.clone())
            .chain(tunnels.iter().map(|t| t.addresses.clone()))
            .collect();
        for n in 0..=255u8 {
            let pre = format!("10.99.{n}.");
            if !used.iter().any(|a| a.contains(&pre)) {
                return format!("10.99.{n}.1/24");
            }
        }
        "10.99.0.1/24".into()
    }

    pub fn tunnel_net(addresses: &str) -> String {
        addresses.split(',').find_map(v4_net).unwrap_or_default()
    }

    /// The tunnel phones go on: the first one that exists, or a new one made for them.
    async fn ensure_tunnel(
        state: &AppState,
        endpoint: &str,
    ) -> anyhow::Result<(w::WgInterface, bool)> {
        let s = state.tunnels.store();
        let tunnels = w::list_interfaces(s).await.map_err(e)?;
        if let Some(t) = tunnels.iter().find(|t| t.enabled) {
            let mut t = t.clone();
            // a tunnel made by hand may lack the address phones are told to dial: fill it in
            if t.endpoint.as_deref().unwrap_or("").is_empty() {
                let input = w::InterfaceInput {
                    endpoint: Some(endpoint.to_string()),
                    ..Default::default()
                };
                let n = t.name.clone();
                state
                    .tunnels
                    .change(
                        Kind::WireGuard,
                        "set the VPN address phones dial",
                        |s| async move { w::save_interface(&s, Some(&n), &input).await },
                    )
                    .await?;
                t.endpoint = Some(endpoint.to_string());
            }
            return Ok((t, false));
        }
        let mut n = 0;
        while tunnels.iter().any(|t| t.name == format!("wg{n}")) {
            n += 1;
        }
        let port = (51820..51900)
            .find(|p| !tunnels.iter().any(|t| t.listen_port == *p))
            .unwrap_or(51820);
        let addr = free_subnet(state, &tunnels).await;
        let router_ip = addr.split('/').next().unwrap_or("").to_string();
        let input = w::InterfaceInput {
            name: Some(format!("wg{n}")),
            enabled: Some(true),
            listen_port: Some(port),
            addresses: Some(addr),
            endpoint: Some(endpoint.to_string()),
            client_dns: Some(router_ip),
            client_allowed_ips: Some("0.0.0.0/0, ::/0".into()),
            description: Some("Phones and laptops".into()),
            ..Default::default()
        };
        let name = state
            .tunnels
            .change(Kind::WireGuard, "add the phones VPN", |s| async move {
                w::save_interface(&s, None, &input).await
            })
            .await?;
        let t = w::list_interfaces(s)
            .await
            .map_err(e)?
            .into_iter()
            .find(|t| t.name == name)
            .ok_or_else(|| anyhow::anyhow!("the new tunnel was not saved"))?;
        Ok((t, true))
    }

    #[allow(clippy::too_many_arguments)]
    async fn rule(
        state: &AppState,
        description: String,
        chain: &str,
        iface: &str,
        iface_out: Option<String>,
        proto: &str,
        source: String,
        port: &str,
    ) -> anyhow::Result<()> {
        let r = ApiRule {
            id: None,
            name: Some(description.clone()),
            chain: Some(chain.into()),
            action: "accept".into(),
            interface: iface.into(),
            interface_out: iface_out,
            direction: None,
            protocol: proto.into(),
            source,
            destination: "any".into(),
            port: port.into(),
            description,
            enabled: true,
            log: false,
            schedule: None,
            ip_version: Some("ipv4".into()),
            icmp_type: None,
            gateway: None,
            before: None,
            expires_in: None,
        };
        state.firewall.add_rule(r).await?;
        Ok(())
    }

    /// The rules that make `reach` real for one device, and the tunnel's own DNS rule (once).
    async fn make_rules(
        state: &AppState,
        tunnel: &w::WgInterface,
        name: &str,
        address: &str,
        reach: &str,
    ) -> anyhow::Result<usize> {
        let mut n = 0;
        let existing = state.firewall.list_rules().await.unwrap_or_default();
        let dns = format!("VPN: {} may ask this router for DNS", tunnel.name);
        if !existing.iter().any(|r| r.description == dns) {
            for proto in ["udp", "tcp"] {
                rule(
                    state,
                    dns.clone(),
                    "input",
                    &tunnel.name,
                    None,
                    proto,
                    "any".into(),
                    "53",
                )
                .await?;
                n += 1;
            }
        }
        let (toks, _) = home_roles(state).await;
        if reach == "home" || reach == "home+internet" {
            for t in toks {
                rule(
                    state,
                    format!("{}home)", rule_prefix(name)),
                    "forward",
                    &tunnel.name,
                    Some(t),
                    "any",
                    address.to_string(),
                    "",
                )
                .await?;
                n += 1;
            }
        }
        if reach == "internet" || reach == "home+internet" {
            rule(
                state,
                format!("{}internet)", rule_prefix(name)),
                "forward",
                &tunnel.name,
                Some("@wan".into()),
                "any",
                address.to_string(),
                "",
            )
            .await?;
            n += 1;
            ensure_nat(state, tunnel).await?;
        }
        Ok(n)
    }

    /// Phones that use the internet through home leave it from the router's own address.
    async fn ensure_nat(state: &AppState, tunnel: &w::WgInterface) -> anyhow::Result<()> {
        let desc = format!("VPN: {} to the internet", tunnel.name);
        let have = state.firewall.list_nat_rules().await.unwrap_or_default();
        if have.iter().any(|n| n.name == desc) {
            return Ok(());
        }
        let net = tunnel_net(&tunnel.addresses);
        let r = crate::routes::api::firewall::NatRule {
            id: None,
            name: Some(desc.clone()),
            rule_type: "MASQUERADE".into(),
            interface: "@wan".into(),
            source: net,
            destination: String::new(),
            target: "masquerade".into(),
            description: desc,
            enabled: true,
            protocol: None,
            external_port: None,
            external_address: None,
            reflection: false,
        };
        state.firewall.add_nat_rule(r).await?;
        Ok(())
    }

    pub async fn drop_rules(state: &AppState, name: &str) -> anyhow::Result<()> {
        let pre = rule_prefix(name);
        let site = format!("VPN site: {name} (");
        let ids: Vec<u32> = state
            .firewall
            .list_rules()
            .await?
            .into_iter()
            .filter(|r| r.description.starts_with(&pre) || r.description.starts_with(&site))
            .map(|r| r.id)
            .collect();
        for id in ids {
            state.firewall.delete_rule(id).await?;
        }
        Ok(())
    }

    pub async fn overview(state: &AppState, headers: &HeaderMap) -> Value {
        let s = state.tunnels.store();
        let live = state.vpn.snapshot().await;
        let rules = state.firewall.list_rules().await.unwrap_or_default();
        let tunnels = w::list_interfaces(s).await;
        let peers = w::list_peers(s).await;
        let (Ok(tunnels), Ok(peers)) = (tunnels, peers) else {
            return json!({"error": "Cannot read the VPN configuration."});
        };
        let (_, home_nets) = home_roles(state).await;
        let mut devices = vec![];
        let mut sites = vec![];
        for p in &peers {
            let l = live
                .wg_peers
                .iter()
                .find(|l| l.interface == p.interface && l.public_key == p.public_key);
            let t = tunnels.iter().find(|t| t.name == p.interface);
            let (sent, recv) = l
                .map(|l| {
                    let mut it = l.transfer.split(" in / ");
                    let rx = it.next().unwrap_or("").to_string();
                    let tx = it.next().unwrap_or("").trim_end_matches(" out").to_string();
                    (rx, tx)
                })
                .unwrap_or_default();
            let status = match l {
                Some(l) if l.connected => "connected",
                Some(l) if l.handshake_age_secs.is_some() => "idle",
                _ => "waiting",
            };
            let item = json!({
                "id": p.id, "tunnel": p.interface, "name": p.name, "enabled": p.enabled,
                "address": p.allowed_ips, "keepalive": p.persistent_keepalive, "status": status,
                "last_secs": l.and_then(|l| l.handshake_age_secs),
                "from_device": sent, "to_device": recv,
                "live_endpoint": l.and_then(|l| l.endpoint.clone()),
                "public_key": p.public_key, "endpoint": p.endpoint,
                "reach": reach_of(&rules, &p.name),
                "has_config": p.exportable,
                "in_kernel": l.is_some(),
                "tunnel_enabled": t.map(|t| t.enabled).unwrap_or(false),
            });
            if p.exportable {
                devices.push(item)
            } else {
                sites.push(item)
            }
        }
        let wan = wan_address(state).await;
        let host = host_of(headers);
        json!({
            "tunnels": tunnels.iter().map(|t| json!({
                "name": t.name, "enabled": t.enabled, "port": t.listen_port, "addresses": t.addresses,
                "endpoint": t.endpoint, "dns": t.client_dns, "allowed": t.client_allowed_ips,
                "public_key": t.public_key, "description": t.description, "mtu": t.mtu,
                "peers": peers.iter().filter(|p| p.interface == t.name).count(),
                "up": live.wg_peers.iter().any(|l| l.interface == t.name) || false,
            })).collect::<Vec<_>>(),
            "devices": devices,
            "wg_sites": sites,
            "wg_error": live.wg_error,
            "wan": wan.as_ref().map(|(a, d, p)| json!({"address": a, "dev": d, "private": p})),
            "dial_default": wan.as_ref().filter(|w| !w.2).map(|w| w.0.clone()).or(host),
            "home_networks": home_nets,
        })
    }

    /// The name or address the other end dials: what the admin typed, else the router's public WAN address, else
    /// the host name the admin used to open this page.
    async fn pick_endpoint(
        state: &AppState,
        headers: &HeaderMap,
        given: Option<&str>,
    ) -> Option<String> {
        let wan = wan_address(state).await;
        given
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(String::from)
            .or_else(|| wan.as_ref().filter(|w| !w.2).map(|w| w.0.clone()))
            .or_else(|| host_of(headers))
            .or_else(|| wan.map(|w| w.0))
    }

    #[derive(Deserialize)]
    pub struct NewSite {
        pub name: String,
        pub public_key: String,
        #[serde(default)]
        pub endpoint: Option<String>,
        pub networks: String,
        #[serde(default)]
        pub our_endpoint: Option<String>,
    }

    /// A site-to-site WireGuard peer: the other router's key and networks, routes to them, and firewall rules that let
    /// its networks reach home. Returns what the other router needs from this one.
    pub async fn add_site(state: &AppState, headers: &HeaderMap, b: NewSite) -> Response {
        let name = b.name.trim().to_string();
        if name.is_empty() || name.len() > 48 {
            return bad(
                StatusCode::BAD_REQUEST,
                "Give the site a name of 1 to 48 characters, like \"Cabin\".",
            );
        }
        let nets: Vec<String> = b
            .networks
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect();
        if nets.is_empty() || nets.iter().any(|n| v4_net(n).is_none()) {
            return bad(
                StatusCode::BAD_REQUEST,
                "Write the other site's networks as addresses with a length, like 192.168.7.0/24 (separate several with commas).",
            );
        }
        let Some(ours) = pick_endpoint(state, headers, b.our_endpoint.as_deref()).await else {
            return bad(StatusCode::BAD_REQUEST, "This router has no internet address to give the other site. Fill in \"Our address\".");
        };
        let (tunnel, _) = match ensure_tunnel(state, &ours).await {
            Ok(x) => x,
            Err(x) => return bad(StatusCode::BAD_REQUEST, x.to_string()),
        };
        let input = w::PeerInput {
            interface: Some(tunnel.name.clone()),
            name: Some(name.clone()),
            enabled: Some(true),
            public_key: Some(b.public_key.trim().to_string()),
            allowed_ips: Some(nets.join(", ")),
            endpoint: b
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(String::from),
            persistent_keepalive: Some(25),
            description: Some("Site-to-site, made by the Site-to-site page".into()),
            ..Default::default()
        };
        let id = match state
            .tunnels
            .change(
                Kind::WireGuard,
                "add a site-to-site WireGuard peer",
                |s| async move { w::save_peer(&s, None, &input).await },
            )
            .await
        {
            Ok(id) => id,
            Err(x) => return bad(StatusCode::BAD_REQUEST, x.to_string()),
        };
        let (toks, home_nets) = home_roles(state).await;
        let mut rules = 0;
        for n in &nets {
            for t in &toks {
                let r = rule(
                    state,
                    format!("VPN site: {name} (reaches home)"),
                    "forward",
                    &tunnel.name,
                    Some(t.clone()),
                    "any",
                    n.clone(),
                    "",
                )
                .await;
                if let Err(x) = r {
                    let _ = state
                        .tunnels
                        .change(Kind::WireGuard, "undo adding a site", |s| async move {
                            w::delete_peer(&s, id).await
                        })
                        .await;
                    let _ = drop_rules(state, &name).await;
                    return bad(
                        StatusCode::BAD_REQUEST,
                        format!("The firewall rules could not be made, so nothing was added: {x}"),
                    );
                }
                rules += 1;
            }
        }
        (
            StatusCode::CREATED,
            Json(json!({
                "id": id, "name": name, "tunnel": tunnel.name, "rules": rules,
                "our_public_key": tunnel.public_key, "our_endpoint": format!("{}:{}", ours, tunnel.listen_port),
                "our_networks": home_nets, "tunnel_address": tunnel.addresses,
            })),
        )
            .into_response()
    }

    #[derive(Deserialize)]
    pub struct NewPhone {
        pub name: String,
        #[serde(default)]
        pub reach: Option<String>,
        #[serde(default)]
        pub endpoint: Option<String>,
    }

    pub async fn add(state: &AppState, headers: &HeaderMap, b: NewPhone) -> Response {
        let name = b.name.trim().to_string();
        if name.is_empty() || name.len() > 48 {
            return bad(
                StatusCode::BAD_REQUEST,
                "Give the device a name of 1 to 48 characters, like \"Alex phone\".",
            );
        }
        let reach = match b.reach.as_deref().unwrap_or("home+internet") {
            r @ ("home+internet" | "home" | "internet") => r.to_string(),
            _ => {
                return bad(
                    StatusCode::BAD_REQUEST,
                    "reach must be home+internet, home or internet",
                )
            }
        };
        let Some(endpoint) = pick_endpoint(state, headers, b.endpoint.as_deref()).await else {
            return bad(
                StatusCode::BAD_REQUEST,
                "This router has no internet address to give the phone. Fill in \"Reach it at\" (a name or address).",
            );
        };
        let (tunnel, created) = match ensure_tunnel(state, &endpoint).await {
            Ok(x) => x,
            Err(x) => return bad(StatusCode::BAD_REQUEST, x.to_string()),
        };
        let s = state.tunnels.store();
        let input = w::PeerInput {
            interface: Some(tunnel.name.clone()),
            name: Some(name.clone()),
            enabled: Some(true),
            preshared_key: Some(true),
            persistent_keepalive: Some(25),
            description: Some("Made by the Add a phone page".into()),
            ..Default::default()
        };
        let id = match state
            .tunnels
            .change(Kind::WireGuard, "add a phone to the VPN", |s| async move {
                w::save_peer(&s, None, &input).await
            })
            .await
        {
            Ok(id) => id,
            Err(x) => return bad(StatusCode::BAD_REQUEST, x.to_string()),
        };
        let address = w::list_peers(s)
            .await
            .ok()
            .and_then(|v| v.into_iter().find(|p| p.id == id))
            .and_then(|p| {
                p.allowed_ips
                    .split(',')
                    .map(|a| a.trim().to_string())
                    .find(|a| a.contains('.'))
            })
            .unwrap_or_default();
        let addr_host = address.split('/').next().unwrap_or("").to_string();
        let rules = match make_rules(state, &tunnel, &name, &addr_host, &reach).await {
            Ok(n) => n,
            Err(x) => {
                // all or nothing: take the device back out
                let _ = state
                    .tunnels
                    .change(Kind::WireGuard, "undo adding a phone", |s| async move {
                        w::delete_peer(&s, id).await
                    })
                    .await;
                let _ = drop_rules(state, &name).await;
                return bad(
                    StatusCode::BAD_REQUEST,
                    format!("The firewall rules could not be made, so nothing was added: {x}"),
                );
            }
        };
        (
            StatusCode::CREATED,
            Json(json!({
                "id": id, "name": name, "address": address, "tunnel": tunnel.name,
                "created_tunnel": created, "rules": rules, "reach": reach, "endpoint": endpoint,
                "port": tunnel.listen_port,
            })),
        )
            .into_response()
    }

    pub async fn edit(state: &AppState, id: i64, b: Value) -> Response {
        let s = state.tunnels.store();
        let Some(peer) = w::list_peers(s)
            .await
            .ok()
            .and_then(|v| v.into_iter().find(|p| p.id == id))
        else {
            return bad(
                StatusCode::NOT_FOUND,
                "That device does not exist any more.",
            );
        };
        let mut name = peer.name.clone();
        if let Some(n) = b.get("name").and_then(|v| v.as_str()) {
            let n = n.trim();
            if n != name {
                if n.is_empty() || n.len() > 48 {
                    return bad(
                        StatusCode::BAD_REQUEST,
                        "Give the device a name of 1 to 48 characters.",
                    );
                }
                let rules = state.firewall.list_rules().await.unwrap_or_default();
                let reach = reach_of(&rules, &peer.name);
                let input = w::PeerInput {
                    name: Some(n.to_string()),
                    ..Default::default()
                };
                if let Err(x) = state
                    .tunnels
                    .change(Kind::WireGuard, "rename a VPN device", |s| async move {
                        w::save_peer(&s, Some(id), &input).await
                    })
                    .await
                {
                    return bad(StatusCode::BAD_REQUEST, x.to_string());
                }
                let _ = drop_rules(state, &peer.name).await;
                name = n.to_string();
                if reach != "none" {
                    if let Some(t) = w::list_interfaces(s)
                        .await
                        .ok()
                        .and_then(|v| v.into_iter().find(|t| t.name == peer.interface))
                    {
                        let a = peer.allowed_ips.split('/').next().unwrap_or("").to_string();
                        let _ = make_rules(state, &t, &name, &a, reach).await;
                    }
                }
            }
        }
        if let Some(en) = b.get("enabled").and_then(|v| v.as_bool()) {
            if en != peer.enabled {
                let input = w::PeerInput {
                    enabled: Some(en),
                    ..Default::default()
                };
                if let Err(x) = state
                    .tunnels
                    .change(
                        Kind::WireGuard,
                        "switch a VPN device on or off",
                        |s| async move { w::save_peer(&s, Some(id), &input).await },
                    )
                    .await
                {
                    return bad(StatusCode::BAD_REQUEST, x.to_string());
                }
            }
        }
        if let Some(reach) = b.get("reach").and_then(|v| v.as_str()) {
            if !matches!(reach, "home+internet" | "home" | "internet") {
                return bad(
                    StatusCode::BAD_REQUEST,
                    "reach must be home+internet, home or internet",
                );
            }
            let Some(t) = w::list_interfaces(s)
                .await
                .ok()
                .and_then(|v| v.into_iter().find(|t| t.name == peer.interface))
            else {
                return bad(StatusCode::NOT_FOUND, "The device's tunnel is gone.");
            };
            let _ = drop_rules(state, &name).await;
            let a = peer.allowed_ips.split('/').next().unwrap_or("").to_string();
            if let Err(x) = make_rules(state, &t, &name, &a, reach).await {
                return bad(
                    StatusCode::BAD_REQUEST,
                    format!("The firewall rules could not be changed: {x}"),
                );
            }
        }
        Json(json!({"ok": true, "name": name})).into_response()
    }

    pub async fn del(state: &AppState, id: i64) -> Response {
        let s = state.tunnels.store();
        let Some(peer) = w::list_peers(s)
            .await
            .ok()
            .and_then(|v| v.into_iter().find(|p| p.id == id))
        else {
            return bad(
                StatusCode::NOT_FOUND,
                "That device does not exist any more.",
            );
        };
        match state
            .tunnels
            .change(Kind::WireGuard, "remove a VPN device", |s| async move {
                w::delete_peer(&s, id).await
            })
            .await
        {
            Ok(_) => {
                let _ = drop_rules(state, &peer.name).await;
                Json(json!({"ok": true})).into_response()
            }
            Err(x) => bad(StatusCode::BAD_REQUEST, x.to_string()),
        }
    }

    /// The wg-quick text for a device. AllowedIPs follow what the device may reach.
    pub async fn config(state: &AppState, id: i64) -> Result<(String, String), Response> {
        let s = state.tunnels.store();
        let peers = w::list_peers(s)
            .await
            .map_err(|x| bad(StatusCode::INTERNAL_SERVER_ERROR, x.to_string()))?;
        let peer = peers.into_iter().find(|p| p.id == id).ok_or_else(|| {
            bad(
                StatusCode::NOT_FOUND,
                "That device does not exist any more.",
            )
        })?;
        let mut iface = w::list_interfaces(s)
            .await
            .map_err(|x| bad(StatusCode::INTERNAL_SERVER_ERROR, x.to_string()))?
            .into_iter()
            .find(|t| t.name == peer.interface)
            .ok_or_else(|| bad(StatusCode::NOT_FOUND, "The device's tunnel is gone."))?;
        let rules = state.firewall.list_rules().await.unwrap_or_default();
        let reach = reach_of(&rules, &peer.name);
        let (_, home_nets) = home_roles(state).await;
        if reach != "none" {
            iface.client_allowed_ips =
                allowed_for(reach, &tunnel_net(&iface.addresses), &home_nets);
        }
        match w::client_config(&iface, &peer) {
            Ok(Some(c)) => Ok((peer.name, c)),
            Ok(None) => Err(bad(
                StatusCode::CONFLICT,
                "This device was added with its own key, so its configuration only exists on the device.",
            )),
            Err(x) => Err(bad(StatusCode::BAD_REQUEST, x.to_string())),
        }
    }
}

// ---- API --------------------------------------------------------------------------------------------------

async fn api_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: AuthUser,
) -> Response {
    let built = json!({
        "wireguard": cfg!(feature = "wireguard"), "ipsec": cfg!(feature = "ipsec"),
        "openvpn": cfg!(feature = "openvpn"), "l2tp": cfg!(feature = "l2tp"),
    });
    #[cfg(feature = "wireguard")]
    let mut v = wg::overview(&state, &headers).await;
    #[cfg(not(feature = "wireguard"))]
    let mut v = {
        let _ = &headers;
        json!({"tunnels": [], "devices": [], "wg_sites": []})
    };
    v["built"] = built;
    v["can_modify"] = json!(user.session.role.can_modify());
    v["now"] = json!(chrono::Utc::now().timestamp_millis());
    #[cfg(feature = "ipsec")]
    {
        use patronus_network::ipsec as x;
        let snap = state.vpn.snapshot().await;
        let conns = x::list_tunnels(state.tunnels.store())
            .await
            .unwrap_or_default();
        v["ipsec"] = json!({
            "unavailable": state.tunnels.ipsec_unavailable(),
            "read_error": snap.ipsec_error,
            "not_running": snap.ipsec_not_running,
            "connections": conns.iter().map(|c| {
                let sa = format!("{}{}", x::CONN_PREFIX, c.name);
                let live = snap.ipsec_tunnels.iter().find(|l| l.name == sa);
                json!({
                    "id": c.id, "name": c.name, "enabled": c.enabled, "remote": c.remote_address,
                    "local": c.local_address, "local_ts": c.local_ts, "remote_ts": c.remote_ts,
                    "state": live.map(|l| l.status.clone()).unwrap_or_else(|| "no SA".into()),
                    "established": live.is_some_and(|l| l.status == "ESTABLISHED"),
                    "description": c.description,
                })
            }).collect::<Vec<_>>(),
        });
    }
    let mut r = Json(v).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    r
}

#[cfg(feature = "wireguard")]
async fn api_add_phone(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: AuthUser,
    Json(b): Json<wg::NewPhone>,
) -> Response {
    if let Some(r) = need_modify(&user) {
        return r;
    }
    wg::add(&state, &headers, b).await
}
#[cfg(not(feature = "wireguard"))]
async fn api_add_phone(user: AuthUser) -> Response {
    let _ = user;
    bad(
        StatusCode::NOT_IMPLEMENTED,
        "WireGuard is not built into this Patronus.",
    )
}

#[cfg(feature = "wireguard")]
async fn api_add_site(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: AuthUser,
    Json(b): Json<wg::NewSite>,
) -> Response {
    if let Some(r) = need_modify(&user) {
        return r;
    }
    wg::add_site(&state, &headers, b).await
}
#[cfg(not(feature = "wireguard"))]
async fn api_add_site(user: AuthUser) -> Response {
    let _ = user;
    bad(
        StatusCode::NOT_IMPLEMENTED,
        "WireGuard is not built into this Patronus.",
    )
}

async fn api_edit_phone(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    Json(b): Json<Value>,
) -> Response {
    if let Some(r) = need_modify(&user) {
        return r;
    }
    #[cfg(feature = "wireguard")]
    {
        wg::edit(&state, id, b).await
    }
    #[cfg(not(feature = "wireguard"))]
    {
        let _ = (&state, id, b);
        bad(
            StatusCode::NOT_IMPLEMENTED,
            "WireGuard is not built into this Patronus.",
        )
    }
}

async fn api_del_phone(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    if let Some(r) = need_modify(&user) {
        return r;
    }
    #[cfg(feature = "wireguard")]
    {
        wg::del(&state, id).await
    }
    #[cfg(not(feature = "wireguard"))]
    {
        let _ = (&state, id);
        bad(
            StatusCode::NOT_IMPLEMENTED,
            "WireGuard is not built into this Patronus.",
        )
    }
}

async fn api_config(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    if let Some(r) = need_modify(&user) {
        return r;
    }
    #[cfg(feature = "wireguard")]
    {
        match wg::config(&state, id).await {
            Ok((name, c)) => {
                let file: String = name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect();
                (
                    [
                        (
                            header::CONTENT_TYPE,
                            "text/plain; charset=utf-8".to_string(),
                        ),
                        (
                            header::CONTENT_DISPOSITION,
                            format!("attachment; filename=\"{file}.conf\""),
                        ),
                        (header::CACHE_CONTROL, "no-store".to_string()),
                    ],
                    c,
                )
                    .into_response()
            }
            Err(r) => r,
        }
    }
    #[cfg(not(feature = "wireguard"))]
    {
        let _ = (&state, id);
        bad(
            StatusCode::NOT_IMPLEMENTED,
            "WireGuard is not built into this Patronus.",
        )
    }
}

async fn api_qr_png(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    qr(state, user, id, true).await
}

async fn api_qr(State(state): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> Response {
    qr(state, user, id, false).await
}

async fn qr(state: AppState, user: AuthUser, id: i64, png: bool) -> Response {
    if let Some(r) = need_modify(&user) {
        return r;
    }
    #[cfg(feature = "wireguard")]
    {
        match wg::config(&state, id).await {
            Ok((_, c)) => {
                let r = if png {
                    crate::qrcode::generate_qr_code_png(&c).map(|b| ("image/png", b))
                } else {
                    crate::qrcode::generate_qr_code_svg(&c)
                        .map(|s| ("image/svg+xml", s.into_bytes()))
                };
                match r {
                    Ok((ct, body)) => (
                        [
                            (header::CONTENT_TYPE, ct),
                            (header::CACHE_CONTROL, "no-store"),
                        ],
                        body,
                    )
                        .into_response(),
                    Err(x) => bad(StatusCode::INTERNAL_SERVER_ERROR, x.to_string()),
                }
            }
            Err(r) => r,
        }
    }
    #[cfg(not(feature = "wireguard"))]
    {
        let _ = (&state, id);
        bad(
            StatusCode::NOT_IMPLEMENTED,
            "WireGuard is not built into this Patronus.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use std::sync::Arc;
    use tower::ServiceExt;

    const PW: &str = "Ui2-Vpn-Passw0rd!-31";
    /// Text that exists only in the approved mockup's sample data (see docs/design/ui2-lanes.md, "Honest data").
    const SAMPLE: &[&str] = &[
        "Alex phone",
        "Sam phone",
        "Work laptop (travel)",
        "Alex tablet",
        "198.18.60",
        "vpn.example.test",
        "3.2 GB",
    ];

    async fn app() -> axum::Router {
        let dir =
            std::env::temp_dir().join(format!("patronus-web-ui2-vpn-{}", uuid::Uuid::new_v4()));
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

    async fn get(app: &axum::Router, uri: &str, cookie: Option<&str>) -> (StatusCode, String) {
        let mut b = Request::builder().method(Method::GET).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        let r = app
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let s = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), 4 << 20).await.unwrap();
        (s, String::from_utf8_lossy(&bytes).into_owned())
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

    #[tokio::test]
    async fn switch_off_serves_the_old_vpn_page() {
        let app = app().await;
        let c = login(&app).await;
        let (s, body) = get(&app, "/vpn", Some(&c)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            !body.contains("/ui2/a/") && !body.contains("id=\"rail\""),
            "old page expected"
        );
        // the new sub-pages are not there for someone on the old UI: they go back to /vpn
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/vpn/add")
                    .header(header::COOKIE, c.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(r.status().is_redirection(), "{}", r.status());
    }

    #[tokio::test]
    async fn new_pages_have_their_test_ids_and_no_sample_data() {
        let app = app().await;
        let c = format!("{}; patronus_ui=2", login(&app).await);
        for (path, mount) in [
            ("/vpn", "phones"),
            ("/vpn/add", "add"),
            ("/vpn/sites", "sites"),
        ] {
            let (s, body) = get(&app, path, Some(&c)).await;
            assert_eq!(s, StatusCode::OK, "{path}");
            assert!(
                body.contains("id=\"rail\"") && body.contains("/ui2/a/vpn-common.js"),
                "{path}"
            );
            assert!(body.contains(&format!("data-page=\"{mount}\"")), "{path}");
            for t in SAMPLE {
                assert!(!body.contains(t), "sample text `{t}` shipped on {path}");
            }
        }
        for a in ASSETS {
            for t in SAMPLE {
                assert!(!a.body.contains(t), "sample text `{t}` in {}", a.name);
            }
        }
        for id in [
            "add-phone",
            "devices",
            "device-row",
            "qr-btn",
            "edit-btn",
            "del-btn",
            "last-contact",
            "connected-now",
        ] {
            assert!(
                ASSETS
                    .iter()
                    .any(|a| a.body.contains(&format!("data-testid=\"{id}\""))),
                "missing testid {id}"
            );
        }
        for id in [
            "name",
            "create",
            "qr",
            "scanned",
            "waiting",
            "connected",
            "plan",
        ] {
            assert!(
                ASSETS
                    .iter()
                    .any(|a| a.body.contains(&format!("data-testid=\"{id}\""))),
                "missing testid {id}"
            );
        }
    }

    #[tokio::test]
    async fn overview_is_real_and_empty_on_a_new_router() {
        let app = app().await;
        let c = login(&app).await;
        let (s, body) = get(&app, "/api/v1/ui/vpn/overview", Some(&c)).await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["devices"].as_array().unwrap().len(), 0);
        assert_eq!(v["tunnels"].as_array().unwrap().len(), 0);
        assert!(v["can_modify"].as_bool().unwrap());
        let (s, _) = get(&app, "/api/v1/ui/vpn/overview", None).await;
        assert!(
            s == StatusCode::UNAUTHORIZED || s == StatusCode::FORBIDDEN || s.is_redirection(),
            "{s}"
        );
    }

    #[test]
    fn reach_is_read_back_from_the_rules() {
        let r = |d: &str| crate::templates::FirewallRule {
            id: 1,
            name: d.into(),
            action: "accept".into(),
            interface: "wg0".into(),
            protocol: String::new(),
            source: String::new(),
            destination: String::new(),
            port: String::new(),
            description: d.into(),
            enabled: true,
            chain: "forward".into(),
            protocol_display: String::new(),
            source_display: String::new(),
            destination_display: String::new(),
            port_display: String::new(),
            interface_display: String::new(),
            origin: "user".into(),
            interface_out: String::new(),
            log: false,
            schedule: String::new(),
            ip_version: String::new(),
            family_display: String::new(),
            icmp_type: String::new(),
            can_add_ipv6: false,
            direction: String::new(),
            gateway: String::new(),
        };
        let none: Vec<crate::templates::FirewallRule> = vec![];
        assert_eq!(reach_of(&none, "Alex"), "none");
        let rules = vec![
            r("VPN device: Alex (home)"),
            r("VPN device: Alex (internet)"),
            r("VPN device: Alexa (home)"),
        ];
        assert_eq!(reach_of(&rules, "Alex"), "home+internet");
        assert_eq!(reach_of(&rules, "Alexa"), "home");
        assert_eq!(reach_of(&rules[..1], "Alex"), "home");
    }

    #[test]
    fn v4_networks_and_private_addresses() {
        assert_eq!(v4_net("192.168.1.1/24").as_deref(), Some("192.168.1.0/24"));
        assert_eq!(v4_net("10.99.0.1/24").as_deref(), Some("10.99.0.0/24"));
        assert_eq!(v4_net("fe80::1/64"), None);
        assert!(is_private_v4(&"10.1.2.3".parse().unwrap()));
        assert!(is_private_v4(&"100.64.0.9".parse().unwrap()));
        assert!(!is_private_v4(&"192.0.2.1".parse().unwrap()));
    }
}
